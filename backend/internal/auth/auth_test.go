package auth_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

type spyAlerts struct {
	mu     sync.Mutex
	alerts []protocol.AlertEnvelope
}

func (s *spyAlerts) Dispatch(_ context.Context, a protocol.AlertEnvelope) (protocol.AlertEnvelope, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts = append(s.alerts, a)
	return a, nil
}

func (s *spyAlerts) list() []protocol.AlertEnvelope {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]protocol.AlertEnvelope, len(s.alerts))
	copy(cp, s.alerts)
	return cp
}

type spyBumper struct {
	mu      sync.Mutex
	bumped  []string
}

func (b *spyBumper) BumpPolicyForGroup(_ context.Context, gid string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.bumped = append(b.bumped, gid)
	return nil
}

func newAuthTestHarness(t *testing.T) (*http.ServeMux, store.Store, *auth.Middleware, *spyAlerts, *spyBumper, *time.Time) {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	cfg := config.Default()
	cfg.Argon2MemoryKB = 4096 // fast in unit tests while running genuine Argon2id
	cfg.AllowPublicRegistration = true
	alerts := &spyAlerts{}
	bumper := &spyBumper{}

	mw := auth.NewMiddleware(st, cfg.JWTSecret, clock)
	svc := auth.NewService(cfg, st, alerts, bumper, clock)
	mux := http.NewServeMux()
	auth.NewHandlers(svc, mw).RegisterRoutes(mux)
	// Test-only route to verify RequireAdmin RBAC directly.
	mux.HandleFunc("GET /api/v1/admin/ping", mw.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		protocol.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	return mux, st, mw, alerts, bumper, &now
}

func doJSON(t *testing.T, h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestArgon2idPHCHashAndVerify(t *testing.T) {
	hash, err := auth.HashSecret("my-secret-pass", 4096)
	if err != nil {
		t.Fatalf("HashSecret: %v", err)
	}
	ok, err := auth.VerifySecret("my-secret-pass", hash)
	if !ok {
		t.Fatalf("VerifySecret valid failed: ok=%v err=%v", ok, err)
	}
	ok, err = auth.VerifySecret("wrong-pass", hash)
	if err != nil || ok {
		t.Fatalf("VerifySecret wrong should be false: ok=%v err=%v", ok, err)
	}
}

func TestPublicRegistrationDisabledByDefault(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	cfg := config.Default()
	cfg.Argon2MemoryKB = 4096
	mw := auth.NewMiddleware(st, cfg.JWTSecret, nil)
	svc := auth.NewService(cfg, st, nil, nil, nil)
	mux := http.NewServeMux()
	auth.NewHandlers(svc, mw).RegisterRoutes(mux)

	rec := doJSON(t, mux, "POST", "/api/v1/auth/register", "", map[string]any{
		"email":        "blocked@example.com",
		"password":     "pass1234",
		"display_name": "Blocked User",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("register with default config status=%d, want 403 body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "REGISTRATION_DISABLED") {
		t.Fatalf("expected REGISTRATION_DISABLED code, got %s", rec.Body.String())
	}
	// Malformed PHC must safely return false, nil.
	for _, bad := range []string{"", "plain", "$argon2id$v=99$m=4096,t=2,p=1$a$b", "$argon2id$v=19$bad$a$b"} {
		ok, err := auth.VerifySecret("x", bad)
		if err != nil || ok {
			t.Fatalf("expected (false, nil) for malformed hash %q, got (%v, %v)", bad, ok, err)
		}
	}
}

func TestAuthLifecycleRefreshReuseAndRoleIsolation(t *testing.T) {
	mux, st, _, _, _, now := newAuthTestHarness(t)
	ctx := context.Background()

	// 1. Register first user -> is_admin: true.
	rec := doJSON(t, mux, "POST", "/api/v1/auth/register", "", map[string]any{
		"email": "Alice@Example.com", "password": "password123", "display_name": "Alice",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register #1 status=%d body=%s", rec.Code, rec.Body.String())
	}
	var reg1 auth.AuthResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &reg1)
	if !reg1.User.IsAdmin || reg1.User.Role != "OWNER" || reg1.User.Email != "alice@example.com" {
		t.Fatalf("unexpected first user: %+v", reg1.User)
	}

	// Empty / whitespace / missing / oversized display_name -> 400 INVALID_REQUEST.
	for _, badBody := range []map[string]any{
		{"email": "noname1@example.com", "password": "password123"},
		{"email": "noname2@example.com", "password": "password123", "display_name": ""},
		{"email": "noname3@example.com", "password": "password123", "display_name": "   \t  "},
		{"email": "noname4@example.com", "password": "password123", "display_name": strings.Repeat("a", 101)},
	} {
		rec = doJSON(t, mux, "POST", "/api/v1/auth/register", "", badBody)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad display_name %+v status=%d body=%s, want 400", badBody, rec.Code, rec.Body.String())
		}
	}

	// Duplicate email (case-insensitive) -> 409.
	rec = doJSON(t, mux, "POST", "/api/v1/auth/register", "", map[string]any{
		"email": "alice@example.com", "password": "password123", "display_name": "Alice Duplicate",
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate email status=%d, want 409", rec.Code)
	}

	// 2. Register second user -> is_admin: false.
	rec = doJSON(t, mux, "POST", "/api/v1/auth/register", "", map[string]any{
		"email": "bob@example.com", "password": "password456", "display_name": "Bob",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register #2 status=%d body=%s", rec.Code, rec.Body.String())
	}
	var reg2 auth.AuthResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &reg2)
	if reg2.User.IsAdmin {
		t.Fatalf("second user must NOT be admin")
	}

	// Admin route checks: Alice (200), Bob (403), unauthenticated (401).
	if r := doJSON(t, mux, "GET", "/api/v1/admin/ping", reg1.AccessToken, nil); r.Code != http.StatusOK {
		t.Fatalf("admin user ping=%d, want 200", r.Code)
	}
	if r := doJSON(t, mux, "GET", "/api/v1/admin/ping", reg2.AccessToken, nil); r.Code != http.StatusForbidden {
		t.Fatalf("non-admin ping=%d, want 403", r.Code)
	}
	if r := doJSON(t, mux, "GET", "/api/v1/admin/ping", "", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauth ping=%d, want 401", r.Code)
	}

	// Cross-group access -> 403.
	if r := doJSON(t, mux, "GET", "/api/v1/groups/"+reg1.Group.ID, reg2.AccessToken, nil); r.Code != http.StatusForbidden {
		t.Fatalf("cross-group access=%d, want 403", r.Code)
	}

	// Multi-guardian: Alice (OWNER) adds Bob as GUARDIAN -> Bob can now GET group1, but cannot add members (403).
	if r := doJSON(t, mux, "POST", "/api/v1/groups/"+reg1.Group.ID+"/members", reg1.AccessToken, map[string]any{
		"email": "bob@example.com", "role": "GUARDIAN",
	}); r.Code != http.StatusCreated {
		t.Fatalf("add member status=%d body=%s", r.Code, r.Body.String())
	}
	if r := doJSON(t, mux, "GET", "/api/v1/groups/"+reg1.Group.ID, reg2.AccessToken, nil); r.Code != http.StatusOK {
		t.Fatalf("added guardian get group=%d, want 200", r.Code)
	}
	if r := doJSON(t, mux, "POST", "/api/v1/groups/"+reg1.Group.ID+"/members", reg2.AccessToken, map[string]any{
		"email": "alice@example.com", "role": "GUARDIAN",
	}); r.Code != http.StatusForbidden {
		t.Fatalf("non-owner adding member=%d, want 403", r.Code)
	}

	// Refresh rotation & reuse family revocation!
	rec = doJSON(t, mux, "POST", "/api/v1/auth/refresh", "", map[string]any{"refresh_token": reg1.RefreshToken})
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh #1 status=%d body=%s", rec.Code, rec.Body.String())
	}
	var rot auth.TokenPairResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &rot)
	if rot.RefreshToken == reg1.RefreshToken {
		t.Fatalf("refresh token did not rotate")
	}

	// Replay old revoked refresh token -> 401 AND revokes entire family (so rot.RefreshToken also fails!).
	if r := doJSON(t, mux, "POST", "/api/v1/auth/refresh", "", map[string]any{"refresh_token": reg1.RefreshToken}); r.Code != http.StatusUnauthorized {
		t.Fatalf("replayed refresh status=%d, want 401", r.Code)
	}
	if r := doJSON(t, mux, "POST", "/api/v1/auth/refresh", "", map[string]any{"refresh_token": rot.RefreshToken}); r.Code != http.StatusUnauthorized {
		t.Fatalf("family-revoked descendant refresh status=%d, want 401", r.Code)
	}

	// Login + /auth/me + logout (204)
	rec = doJSON(t, mux, "POST", "/api/v1/auth/login", "", map[string]any{"email": "alice@example.com", "password": "password123"})
	if rec.Code != http.StatusOK {
		t.Fatalf("login status=%d", rec.Code)
	}
	var loginResp auth.AuthResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &loginResp)
	if r := doJSON(t, mux, "GET", "/api/v1/auth/me", loginResp.AccessToken, nil); r.Code != http.StatusOK {
		t.Fatalf("/auth/me status=%d", r.Code)
	}
	if r := doJSON(t, mux, "POST", "/api/v1/auth/logout", loginResp.AccessToken, map[string]any{"refresh_token": loginResp.RefreshToken}); r.Code != http.StatusNoContent {
		t.Fatalf("/auth/logout status=%d, want 204", r.Code)
	}
	if r := doJSON(t, mux, "POST", "/api/v1/auth/refresh", "", map[string]any{"refresh_token": loginResp.RefreshToken}); r.Code != http.StatusUnauthorized {
		t.Fatalf("logged-out refresh status=%d, want 401", r.Code)
	}

	// Valid device_token calling Guardian/Admin routes MUST return 403 (NOT 401!), while revoked device_token returns 401!
	rawDevTok := "ygd_valid_device_token_123456"
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_dev", GroupID: reg1.Group.ID, Code: "YUE-AAAA-BB", CreatedBy: reg1.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: *now,
	})
	dev, _, err := st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-AAAA-BB", DeviceID: "dev_1", DeviceName: "Phone", Platform: "android",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawDevTok), OfflineUnlockSecret: "sec", Now: *now,
	})
	if err != nil {
		t.Fatalf("RedeemPairingToken: %v", err)
	}

	if r := doJSON(t, mux, "GET", "/api/v1/auth/me", rawDevTok, nil); r.Code != http.StatusForbidden {
		t.Fatalf("device_token on guardian route=%d, want 403", r.Code)
	}
	if r := doJSON(t, mux, "GET", "/api/v1/admin/ping", rawDevTok, nil); r.Code != http.StatusForbidden {
		t.Fatalf("device_token on admin route=%d, want 403", r.Code)
	}
	if r := doJSON(t, mux, "PUT", "/api/v1/groups/"+reg1.Group.ID+"/protection-pin", rawDevTok, map[string]any{"pin": "123456"}); r.Code != http.StatusForbidden {
		t.Fatalf("device_token setting group PIN=%d, want 403", r.Code)
	}

	// Revoke device -> token must now return 401 UNAUTHORIZED.
	if _, err := st.RevokeDevice(ctx, dev.ID, *now); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if r := doJSON(t, mux, "GET", "/api/v1/auth/me", rawDevTok, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("revoked device_token status=%d, want 401", r.Code)
	}
}

func TestProtectionPINBoundsAndThreeStrikeExponentialLockout(t *testing.T) {
	mux, st, _, alerts, bumper, now := newAuthTestHarness(t)
	ctx := context.Background()

	rec := doJSON(t, mux, "POST", "/api/v1/auth/register", "", map[string]any{
		"email": "pinowner@example.com", "password": "password123", "display_name": "PinOwner",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("pinowner register status=%d body=%s", rec.Code, rec.Body.String())
	}
	var reg auth.AuthResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &reg)

	rawDevTok := "ygd_pin_dev_token"
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_pin", GroupID: reg.Group.ID, Code: "YUE-PIN1-23", CreatedBy: reg.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: *now,
	})
	dev, _, err := st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-PIN1-23", DeviceID: "dev_pin", DeviceName: "KidPhone", Platform: "android",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawDevTok), OfflineUnlockSecret: "sec", Now: *now,
	})
	if err != nil {
		t.Fatalf("RedeemPairingToken: %v", err)
	}

	// Bounds: <4, >12, whitespace rejected with 400.
	for _, badPIN := range []string{"123", "1234567890123", " 1234", "1234 "} {
		if r := doJSON(t, mux, "PUT", "/api/v1/groups/"+reg.Group.ID+"/protection-pin", reg.AccessToken, map[string]any{"pin": badPIN}); r.Code != http.StatusBadRequest {
			t.Fatalf("bad PIN %q status=%d, want 400", badPIN, r.Code)
		}
	}

	// Set valid PIN -> bumps group policies.
	if r := doJSON(t, mux, "PUT", "/api/v1/groups/"+reg.Group.ID+"/protection-pin", reg.AccessToken, map[string]any{"pin": "258099"}); r.Code != http.StatusOK {
		t.Fatalf("set PIN status=%d body=%s", r.Code, r.Body.String())
	}
	if len(bumper.bumped) != 1 || bumper.bumped[0] != reg.Group.ID {
		t.Fatalf("expected BumpPolicyForGroup to be invoked, got %v", bumper.bumped)
	}

	// Wrong attempt #1 -> 401, attempts_remaining=2
	r1 := doJSON(t, mux, "POST", "/api/v1/devices/"+dev.ID+"/verify-pin", rawDevTok, map[string]any{"pin": "000000"})
	var body1 map[string]any
	_ = json.Unmarshal(r1.Body.Bytes(), &body1)
	if r1.Code != http.StatusUnauthorized || body1["attempts_remaining"] != float64(2) {
		t.Fatalf("attempt #1 status=%d body=%s", r1.Code, r1.Body.String())
	}

	// Wrong attempt #2 -> 401, attempts_remaining=1
	r2 := doJSON(t, mux, "POST", "/api/v1/devices/"+dev.ID+"/verify-pin", rawDevTok, map[string]any{"pin": "000001"})
	var body2 map[string]any
	_ = json.Unmarshal(r2.Body.Bytes(), &body2)
	if r2.Code != http.StatusUnauthorized || body2["attempts_remaining"] != float64(1) {
		t.Fatalf("attempt #2 status=%d body=%s", r2.Code, r2.Body.String())
	}

	// Wrong attempt #3 -> 429 PIN_LOCKED, retry_after_sec=30 + critical tamper.auth_failed alert!
	r3 := doJSON(t, mux, "POST", "/api/v1/devices/"+dev.ID+"/verify-pin", rawDevTok, map[string]any{"pin": "000002"})
	var body3 map[string]any
	_ = json.Unmarshal(r3.Body.Bytes(), &body3)
	if r3.Code != http.StatusTooManyRequests || body3["retry_after_sec"] != float64(30) {
		t.Fatalf("attempt #3 status=%d body=%s", r3.Code, r3.Body.String())
	}
	emitted := alerts.list()
	if len(emitted) != 1 || emitted[0].AlertType != "tamper.auth_failed" || emitted[0].Severity != protocol.SeverityCritical || emitted[0].GroupID != reg.Group.ID {
		t.Fatalf("expected critical tamper.auth_failed alert, got %+v", emitted)
	}

	// Attempt #4 during lockout -> still 429, no duplicate alert.
	r4 := doJSON(t, mux, "POST", "/api/v1/devices/"+dev.ID+"/verify-pin", rawDevTok, map[string]any{"pin": "258099"})
	if r4.Code != http.StatusTooManyRequests || len(alerts.list()) != 1 {
		t.Fatalf("locked attempt #4 status=%d alerts=%d", r4.Code, len(alerts.list()))
	}

	// Advance clock past 30s lockout -> 3 more failures escalate to 120s!
	*now = now.Add(31 * time.Second)
	for i := 0; i < 2; i++ {
		if r := doJSON(t, mux, "POST", "/api/v1/devices/"+dev.ID+"/verify-pin", rawDevTok, map[string]any{"pin": "999999"}); r.Code != http.StatusUnauthorized {
			t.Fatalf("level 2 attempt %d status=%d", i+1, r.Code)
		}
	}
	rEsc := doJSON(t, mux, "POST", "/api/v1/devices/"+dev.ID+"/verify-pin", rawDevTok, map[string]any{"pin": "999999"})
	var bodyEsc map[string]any
	_ = json.Unmarshal(rEsc.Body.Bytes(), &bodyEsc)
	if rEsc.Code != http.StatusTooManyRequests || bodyEsc["retry_after_sec"] != float64(120) {
		t.Fatalf("expected 120s escalation, status=%d body=%s", rEsc.Code, rEsc.Body.String())
	}

	// Advance clock past 120s lockout -> valid PIN succeeds and resets lockout level!
	*now = now.Add(121 * time.Second)
	rOK := doJSON(t, mux, "POST", "/api/v1/devices/"+dev.ID+"/verify-pin", rawDevTok, map[string]any{"pin": "258099"})
	if rOK.Code != http.StatusOK {
		t.Fatalf("valid PIN after lockout expiry status=%d body=%s", rOK.Code, rOK.Body.String())
	}
}

func TestRegisterDisplayNameAndGroupNameBoundaries(t *testing.T) {
	mux, _, _, _, _, _ := newAuthTestHarness(t)

	// Registration with omitted or whitespace-only optional group_name MUST succeed (201)
	// across the full valid display_name boundary (86, 87, 90, and 100 Unicode/emoji runes),
	// synthesizing a valid UTF-8 default group name bounded to <= 100 runes.
	emoji100 := strings.Repeat("守", 50) + strings.Repeat("🛡", 50)
	cjk100 := strings.Repeat("月", 100)
	cases := []struct {
		name        string
		email       string
		displayName string
		groupName   *string // nil = omitted
	}{
		{name: "86_ascii_omitted", email: "b86@example.com", displayName: strings.Repeat("Y", 86)},
		{name: "87_ascii_omitted", email: "b87@example.com", displayName: strings.Repeat("X", 87)},
		{name: "90_ascii_omitted", email: "b90@example.com", displayName: strings.Repeat("M", 90)},
		{name: "100_unicode_emoji_omitted", email: "b100emoji@example.com", displayName: emoji100},
		{name: "100_cjk_blank_group", email: "b100cjk@example.com", displayName: cjk100, groupName: ptrStr("  \t  ")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := map[string]any{
				"email":        tc.email,
				"password":     "password123",
				"display_name": tc.displayName,
			}
			if tc.groupName != nil {
				body["group_name"] = *tc.groupName
			}
			rec := doJSON(t, mux, "POST", "/api/v1/auth/register", "", body)
			if rec.Code != http.StatusCreated {
				t.Fatalf("register %s status=%d body=%s, want 201", tc.name, rec.Code, rec.Body.String())
			}
			var res auth.AuthResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
				t.Fatalf("unmarshal response: %v", err)
			}
			if res.User.DisplayName != tc.displayName {
				t.Fatalf("display_name mismatch: got %q, want %q", res.User.DisplayName, tc.displayName)
			}
			if !utf8.ValidString(res.Group.Name) {
				t.Fatalf("synthesized group_name is invalid UTF-8: %q", res.Group.Name)
			}
			if gotRunes := utf8.RuneCountInString(res.Group.Name); gotRunes == 0 || gotRunes > 100 {
				t.Fatalf("synthesized group_name rune count=%d (must be 1..100): %q", gotRunes, res.Group.Name)
			}
			if !strings.HasSuffix(res.Group.Name, "'s Guard Group") {
				t.Fatalf("expected default suffix on group_name, got %q", res.Group.Name)
			}
		})
	}

	// Explicit group_name of exactly 100 Unicode runes succeeds (201).
	explicit100 := strings.Repeat("组", 100)
	rec100 := doJSON(t, mux, "POST", "/api/v1/auth/register", "", map[string]any{
		"email": "grp100@example.com", "password": "password123", "display_name": "Valid User", "group_name": explicit100,
	})
	if rec100.Code != http.StatusCreated {
		t.Fatalf("explicit 100-rune group_name status=%d body=%s, want 201", rec100.Code, rec100.Body.String())
	}
	var res100 auth.AuthResponse
	_ = json.Unmarshal(rec100.Body.Bytes(), &res100)
	if res100.Group.Name != explicit100 {
		t.Fatalf("explicit 100-rune group_name altered: got %q", res100.Group.Name)
	}

	// Explicit caller-supplied group_name of 101 runes (ASCII or Unicode) MUST still return 400 INVALID_REQUEST.
	for i, badGroup := range []string{strings.Repeat("G", 101), strings.Repeat("组", 101)} {
		rec := doJSON(t, mux, "POST", "/api/v1/auth/register", "", map[string]any{
			"email":        "grp101_" + string(rune('a'+i)) + "@example.com",
			"password":     "password123",
			"display_name": "Valid User",
			"group_name":   badGroup,
		})
		var errBody struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &errBody)
		if rec.Code != http.StatusBadRequest || errBody.Error.Code != "INVALID_REQUEST" {
			t.Fatalf("explicit 101-rune group_name status=%d code=%q body=%s, want 400 INVALID_REQUEST", rec.Code, errBody.Error.Code, rec.Body.String())
		}
	}
}

func ptrStr(s string) *string { return &s }

const b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func signRawHS256JWT(secret, headerB64, payloadB64 string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(headerB64 + "." + payloadB64))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return headerB64 + "." + payloadB64 + "." + sigB64
}

func TestParseAccessTokenStrictBase64URLDecoding(t *testing.T) {
	const secret = "strict-base64url-test-secret"
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	t.Run("minted_signature_ending_in_A_rejects_all_pad_bit_mutations", func(t *testing.T) {
		var tokenEndingInA string
		for i := 0; i < 4096; i++ {
			tok, err := auth.MintAccessToken(secret, "usr_strict", "strict@example.com", "grp_strict", "OWNER", true, now, time.Hour)
			if err != nil {
				t.Fatalf("MintAccessToken: %v", err)
			}
			parts := strings.Split(tok, ".")
			if len(parts) != 3 || len(parts[2]) != 43 {
				t.Fatalf("unexpected HS256 JWT shape: parts=%d sigLen=%d", len(parts), len(parts[2]))
			}
			if parts[2][len(parts[2])-1] == 'A' {
				tokenEndingInA = tok
				break
			}
		}
		if tokenEndingInA == "" {
			t.Fatalf("failed to mint HS256 token ending in 'A' within 4096 attempts")
		}

		// Exact canonical minted token MUST succeed.
		claims, err := auth.ParseAccessToken(secret, tokenEndingInA, now)
		if err != nil {
			t.Fatalf("canonical token ending in 'A' rejected: %v", err)
		}
		if claims.Subject != "usr_strict" || claims.Email != "strict@example.com" || claims.GroupID != "grp_strict" || claims.Role != "OWNER" || !claims.IsAdmin {
			t.Fatalf("unexpected parsed claims: %+v", claims)
		}

		parts := strings.Split(tokenEndingInA, ".")
		prefix := parts[0] + "." + parts[1] + "." + parts[2][:len(parts[2])-1]

		// All 3 non-zero trailing pad-bit mutations ('A'=000000 -> 'B'=000001, 'C'=000010, 'D'=000011),
		// plus explicit '=' padding and trailing line breaks MUST be rejected.
		for _, tc := range []struct {
			name    string
			mutated string
		}{
			{"pad_bit_plus_1_A_to_B", prefix + "B"},
			{"pad_bit_plus_2_A_to_C", prefix + "C"},
			{"pad_bit_plus_3_A_to_D", prefix + "D"},
			{"explicit_padding_eq", tokenEndingInA + "="},
			{"trailing_newline", tokenEndingInA + "\n"},
			{"trailing_cr", tokenEndingInA + "\r"},
		} {
			if _, err := auth.ParseAccessToken(secret, tc.mutated, now); err == nil {
				t.Fatalf("case %s: ParseAccessToken accepted non-canonical signature token", tc.name)
			}
		}
	})

	t.Run("deterministic_all_16_canonical_signature_suffixes", func(t *testing.T) {
		headerB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
		seen := make(map[int]string, 16)
		for counter := 0; len(seen) < 16 && counter < 5000; counter++ {
			c := auth.AccessClaims{
				Email:   "det@example.com",
				GroupID: "grp_det",
				Role:    "OWNER",
				IsAdmin: false,
				Type:    "access",
				RegisteredClaims: jwt.RegisteredClaims{
					Issuer:    "yueguard",
					Subject:   "usr_det",
					ID:        fmt.Sprintf("det-jti-%d", counter),
					IssuedAt:  jwt.NewNumericDate(now),
					ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
				},
			}
			payloadBytes, err := json.Marshal(c)
			if err != nil {
				t.Fatalf("json.Marshal claims: %v", err)
			}
			payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)
			tok := signRawHS256JWT(secret, headerB64, payloadB64)
			parts := strings.Split(tok, ".")
			lastChar := parts[2][len(parts[2])-1]
			idx := strings.IndexByte(b64urlAlphabet, lastChar)
			if idx < 0 || idx%4 != 0 {
				t.Fatalf("expected canonical trailing base64url char (idx%%4==0), got %q (idx=%d)", lastChar, idx)
			}
			if _, ok := seen[idx]; !ok {
				seen[idx] = tok
			}
		}
		if len(seen) != 16 {
			t.Fatalf("expected all 16 canonical signature suffixes, got %d", len(seen))
		}

		for idx := 0; idx < 64; idx += 4 {
			tok := seen[idx]
			if _, err := auth.ParseAccessToken(secret, tok, now); err != nil {
				t.Fatalf("canonical token for suffix %q rejected: %v", b64urlAlphabet[idx], err)
			}
			parts := strings.Split(tok, ".")
			sigPrefix := parts[2][:len(parts[2])-1]
			for delta := 1; delta <= 3; delta++ {
				mutChar := b64urlAlphabet[idx+delta]
				mutTok := parts[0] + "." + parts[1] + "." + sigPrefix + string(mutChar)
				if _, err := auth.ParseAccessToken(secret, mutTok, now); err == nil {
					t.Fatalf("ParseAccessToken accepted mutated signature suffix %q -> %q (+%d)", b64urlAlphabet[idx], mutChar, delta)
				}
			}
		}
	})

	t.Run("non_canonical_header_trailing_pad_bits", func(t *testing.T) {
		c := auth.AccessClaims{
			Email:   "hdr@example.com",
			GroupID: "grp_hdr",
			Role:    "OWNER",
			IsAdmin: true,
			Type:    "access",
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    "yueguard",
				Subject:   "usr_hdr",
				ID:        "jti-hdr-1",
				IssuedAt:  jwt.NewNumericDate(now),
				ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			},
		}
		payloadBytes, err := json.Marshal(c)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)

		headerCases := []struct {
			name        string
			rawHeader   string
			wantRem     int
			nonZeroSpan int // 15 for 4 trailing pad bits (len%3==1), 3 for 2 trailing pad bits (len%3==2)
		}{
			{"4_pad_bits_len_mod_3_eq_1", `{"alg":"HS256","typ":"JWT"} `, 1, 15},
			{"2_pad_bits_len_mod_3_eq_2", `{"alg":"HS256","typ":"JWT"}  `, 2, 3},
		}
		for _, tc := range headerCases {
			if len(tc.rawHeader)%3 != tc.wantRem {
				t.Fatalf("case %s: len(rawHeader)=%d, want mod 3 == %d", tc.name, len(tc.rawHeader), tc.wantRem)
			}
			canonHeaderB64 := base64.RawURLEncoding.EncodeToString([]byte(tc.rawHeader))
			canonTok := signRawHS256JWT(secret, canonHeaderB64, payloadB64)
			if _, err := auth.ParseAccessToken(secret, canonTok, now); err != nil {
				t.Fatalf("case %s: canonical token rejected: %v", tc.name, err)
			}

			lastIdx := strings.IndexByte(b64urlAlphabet, canonHeaderB64[len(canonHeaderB64)-1])
			headerPrefix := canonHeaderB64[:len(canonHeaderB64)-1]
			canonParts := strings.Split(canonTok, ".")
			for delta := 1; delta <= tc.nonZeroSpan; delta++ {
				mutHeaderB64 := headerPrefix + string(b64urlAlphabet[lastIdx+delta])
				// 1. Mutated header without re-signing -> MUST reject.
				unsignedMut := mutHeaderB64 + "." + canonParts[1] + "." + canonParts[2]
				if _, err := auth.ParseAccessToken(secret, unsignedMut, now); err == nil {
					t.Fatalf("case %s delta=%d: accepted unsigned mutated header", tc.name, delta)
				}
				// 2. Mutated header RE-SIGNED with valid HMAC -> MUST STILL reject via strict base64url decoding.
				resignedMut := signRawHS256JWT(secret, mutHeaderB64, payloadB64)
				if _, err := auth.ParseAccessToken(secret, resignedMut, now); err == nil {
					t.Fatalf("case %s delta=%d: accepted re-signed non-canonical header", tc.name, delta)
				}
			}
		}
	})

	t.Run("non_canonical_payload_trailing_pad_bits", func(t *testing.T) {
		headerB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))

		for _, tc := range []struct {
			name        string
			wantRem     int
			nonZeroSpan int
		}{
			{"4_pad_bits_len_mod_3_eq_1", 1, 15},
			{"2_pad_bits_len_mod_3_eq_2", 2, 3},
		} {
			var payloadBytes []byte
			for pad := 1; pad <= 6; pad++ {
				c := auth.AccessClaims{
					Email:   strings.Repeat("p", pad) + "@example.com",
					GroupID: "grp_pay",
					Role:    "GUARDIAN",
					IsAdmin: false,
					Type:    "access",
					RegisteredClaims: jwt.RegisteredClaims{
						Issuer:    "yueguard",
						Subject:   "usr_pay",
						ID:        "jti-pay-1",
						IssuedAt:  jwt.NewNumericDate(now),
						ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
					},
				}
				b, err := json.Marshal(c)
				if err != nil {
					t.Fatalf("json.Marshal: %v", err)
				}
				if len(b)%3 == tc.wantRem {
					payloadBytes = b
					break
				}
			}
			if len(payloadBytes) == 0 {
				t.Fatalf("case %s: could not build payload with len%%3==%d", tc.name, tc.wantRem)
			}

			canonPayloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)
			canonTok := signRawHS256JWT(secret, headerB64, canonPayloadB64)
			if _, err := auth.ParseAccessToken(secret, canonTok, now); err != nil {
				t.Fatalf("case %s: canonical payload token rejected: %v", tc.name, err)
			}

			lastIdx := strings.IndexByte(b64urlAlphabet, canonPayloadB64[len(canonPayloadB64)-1])
			payloadPrefix := canonPayloadB64[:len(canonPayloadB64)-1]
			canonParts := strings.Split(canonTok, ".")
			for delta := 1; delta <= tc.nonZeroSpan; delta++ {
				mutPayloadB64 := payloadPrefix + string(b64urlAlphabet[lastIdx+delta])
				// 1. Mutated payload without re-signing -> MUST reject.
				unsignedMut := canonParts[0] + "." + mutPayloadB64 + "." + canonParts[2]
				if _, err := auth.ParseAccessToken(secret, unsignedMut, now); err == nil {
					t.Fatalf("case %s delta=%d: accepted unsigned mutated payload", tc.name, delta)
				}
				// 2. Mutated payload RE-SIGNED with valid HMAC -> MUST STILL reject via strict base64url decoding.
				resignedMut := signRawHS256JWT(secret, headerB64, mutPayloadB64)
				if _, err := auth.ParseAccessToken(secret, resignedMut, now); err == nil {
					t.Fatalf("case %s delta=%d: accepted re-signed non-canonical payload", tc.name, delta)
				}
			}
		}
	})
}

func TestMiddlewareRejectsTrailingPadBitMutatedJWT(t *testing.T) {
	mux, _, _, _, _, now := newAuthTestHarness(t)
	jwtSecret := config.Default().JWTSecret

	rec := doJSON(t, mux, "POST", "/api/v1/auth/register", "", map[string]any{
		"email": "strict_http@example.com", "password": "password123", "display_name": "Strict HTTP User",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", rec.Code, rec.Body.String())
	}
	var reg auth.AuthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &reg); err != nil {
		t.Fatalf("unmarshal register response: %v", err)
	}

	// Mint a real access token for this registered user whose 43rd HS256 signature char is 'A'.
	var tokEndingInA string
	for i := 0; i < 4096; i++ {
		tok, err := auth.MintAccessToken(jwtSecret, reg.User.ID, reg.User.Email, reg.Group.ID, reg.User.Role, reg.User.IsAdmin, *now, time.Hour)
		if err != nil {
			t.Fatalf("MintAccessToken: %v", err)
		}
		if tok[len(tok)-1] == 'A' {
			tokEndingInA = tok
			break
		}
	}
	if tokEndingInA == "" {
		t.Fatalf("failed to mint HTTP access token ending in 'A'")
	}

	// Exact canonical token MUST authenticate with 200 OK.
	okRec := doJSON(t, mux, "GET", "/api/v1/auth/me", tokEndingInA, nil)
	if okRec.Code != http.StatusOK {
		t.Fatalf("canonical 'A'-ending token GET /api/v1/auth/me status=%d body=%s, want 200", okRec.Code, okRec.Body.String())
	}

	// Trailing pad-bit mutations on the 'A'-ending signature ('B', 'C', 'D') + padding MUST all return 401 UNAUTHORIZED.
	prefix := tokEndingInA[:len(tokEndingInA)-1]
	badTokens := []struct {
		name  string
		token string
	}{
		{"sig_A_to_B", prefix + "B"},
		{"sig_A_to_C", prefix + "C"},
		{"sig_A_to_D", prefix + "D"},
		{"sig_padded_eq", tokEndingInA + "="},
	}

	// Also include re-signed non-canonical header & payload tokens for this registered user.
	parts := strings.Split(tokEndingInA, ".")
	nonCanonHdrBase := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}  `))
	hdrLastIdx := strings.IndexByte(b64urlAlphabet, nonCanonHdrBase[len(nonCanonHdrBase)-1])
	mutHdr := nonCanonHdrBase[:len(nonCanonHdrBase)-1] + string(b64urlAlphabet[hdrLastIdx+1])
	badTokens = append(badTokens, struct {
		name  string
		token string
	}{"resigned_non_canonical_header", signRawHS256JWT(jwtSecret, mutHdr, parts[1])})

	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	// Pad trailing JSON whitespace until len%3 == 2 (2 unused base64url trailing pad bits).
	for len(rawPayload)%3 != 2 {
		rawPayload = append(rawPayload, ' ')
	}
	nonCanonPayBase := base64.RawURLEncoding.EncodeToString(rawPayload)
	payLastIdx := strings.IndexByte(b64urlAlphabet, nonCanonPayBase[len(nonCanonPayBase)-1])
	mutPay := nonCanonPayBase[:len(nonCanonPayBase)-1] + string(b64urlAlphabet[payLastIdx+1])
	badTokens = append(badTokens, struct {
		name  string
		token string
	}{"resigned_non_canonical_payload", signRawHS256JWT(jwtSecret, parts[0], mutPay)})

	for _, tc := range badTokens {
		r := doJSON(t, mux, "GET", "/api/v1/auth/me", tc.token, nil)
		var errBody struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(r.Body.Bytes(), &errBody)
		if r.Code != http.StatusUnauthorized || errBody.Error.Code != "UNAUTHORIZED" {
			t.Fatalf("case %s: GET /api/v1/auth/me status=%d code=%q body=%s, want 401 UNAUTHORIZED", tc.name, r.Code, errBody.Error.Code, r.Body.String())
		}
	}
}

func TestQueryTokenRejectsOuterWhitespaceAndDuplicates(t *testing.T) {
	mux, st, mw, _, _, now := newAuthTestHarness(t)

	rec := doJSON(t, mux, "POST", "/api/v1/auth/register", "", map[string]any{
		"email": "qtok@example.com", "password": "password123", "display_name": "Query Token User",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", rec.Code, rec.Body.String())
	}
	var reg auth.AuthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &reg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	rawDevTok := "ygd_query_strict_dev_token"
	_ = st.CreatePairingToken(context.Background(), store.PairingToken{
		ID: "ptk_qtok", GroupID: reg.Group.ID, Code: "YUE-QTOK-01", CreatedBy: reg.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: *now,
	})
	if _, _, err := st.RedeemPairingToken(context.Background(), store.RedeemPairingParams{
		Code: "YUE-QTOK-01", DeviceID: "dev_qtok", DeviceName: "QTokDev", Platform: "linux",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawDevTok), OfflineUnlockSecret: "sec", Now: *now,
	}); err != nil {
		t.Fatalf("redeem: %v", err)
	}

	for _, tok := range []struct {
		name string
		raw  string
	}{
		{"jwt", reg.AccessToken},
		{"device_token", rawDevTok},
	} {
		// Exact canonical query token succeeds.
		okReq := httptest.NewRequest("GET", "/api/v1/stream/guardian?token="+tok.raw, nil)
		if _, err := mw.AuthenticateRequest(okReq, true); err != nil {
			t.Fatalf("%s canonical ?token= rejected unexpectedly: %v", tok.name, err)
		}

		// Every whitespace-padded or duplicate ?token= form MUST be rejected with 401 UNAUTHORIZED.
		badQueries := []struct {
			label string
			query string
		}{
			{"leading_pct20", "token=%20" + tok.raw},
			{"trailing_pct20", "token=" + tok.raw + "%20"},
			{"both_pct20", "token=%20" + tok.raw + "%20"},
			{"plus_padded", "token=+" + tok.raw + "+"},
			{"leading_tab", "token=%09" + tok.raw},
			{"trailing_lf", "token=" + tok.raw + "%0A"},
			{"trailing_cr", "token=" + tok.raw + "%0D"},
			{"duplicate_param", "token=" + tok.raw + "&token=" + tok.raw},
			{"empty_token", "token="},
		}
		for _, bc := range badQueries {
			r := httptest.NewRequest("GET", "/api/v1/stream/guardian?"+bc.query, nil)
			if got, ok := auth.ExtractToken(r, true); ok {
				t.Fatalf("%s/%s: ExtractToken accepted malformed query token: %q", tok.name, bc.label, got)
			}
			if _, err := mw.AuthenticateRequest(r, true); err == nil {
				t.Fatalf("%s/%s: AuthenticateRequest accepted malformed query token", tok.name, bc.label)
			}
		}
	}
}

