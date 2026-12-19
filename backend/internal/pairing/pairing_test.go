package pairing_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/pairing"
	"github.com/fallencrystal/yueguard/internal/store"
)

var codeRegexp = regexp.MustCompile(`^YUE-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{2}$`)

func newPairingHarness(t *testing.T) (*http.ServeMux, store.Store, *auth.Service, *time.Time) {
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
	cfg.AllowPublicRegistration = true
	cfg.Argon2MemoryKB = 4096

	mw := auth.NewMiddleware(st, cfg.JWTSecret, clock)
	authSvc := auth.NewService(cfg, st, nil, nil, clock)
	pairSvc := pairing.NewService(cfg, st, clock)

	mux := http.NewServeMux()
	auth.NewHandlers(authSvc, mw).RegisterRoutes(mux)
	pairing.NewHandlers(pairSvc, mw).RegisterRoutes(mux)
	return mux, st, authSvc, &now
}

func reqJSON(t *testing.T, h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, "http://127.0.0.1:8080"+path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPairingCodeGenerationRedemptionExpiryAndRace(t *testing.T) {
	mux, st, authSvc, now := newPairingHarness(t)
	ctx := context.Background()

	famA, err := authSvc.Register(ctx, "fama@example.com", "pass1234", "FamA", "GroupA")
	if err != nil {
		t.Fatalf("register FamA: %v", err)
	}
	famB, err := authSvc.Register(ctx, "famb@example.com", "pass1234", "FamB", "GroupB")
	if err != nil {
		t.Fatalf("register FamB: %v", err)
	}

	// Set PIN on GroupA before pairing so initial PolicyBundle carries guardian_pin_hash!
	if _, err := authSvc.SetProtectionPIN(ctx, famA.Group.ID, "654321"); err != nil {
		t.Fatalf("SetProtectionPIN: %v", err)
	}

	// Invalid TTL rejected -> 400.
	if r := reqJSON(t, mux, "POST", "/api/v1/groups/"+famA.Group.ID+"/pairing-tokens", famA.AccessToken, map[string]any{"ttl_sec": 0}); r.Code != http.StatusBadRequest {
		t.Fatalf("ttl_sec=0 status=%d, want 400", r.Code)
	}

	// Generate valid token.
	rTok := reqJSON(t, mux, "POST", "/api/v1/groups/"+famA.Group.ID+"/pairing-tokens", famA.AccessToken, map[string]any{"ttl_sec": 60, "label": "Kid Tablet"})
	if rTok.Code != http.StatusCreated {
		t.Fatalf("create token status=%d body=%s", rTok.Code, rTok.Body.String())
	}
	var tokResp pairing.PairingTokenResponse
	_ = json.Unmarshal(rTok.Body.Bytes(), &tokResp)
	if !codeRegexp.MatchString(tokResp.Code) {
		t.Fatalf("code %q does not match YUE-XXXX-XX", tokResp.Code)
	}
	if !strings.HasPrefix(tokResp.QRURI, "yueguard://pair?code="+tokResp.Code) {
		t.Fatalf("unexpected QR URI: %s", tokResp.QRURI)
	}

	// Empty device_name -> 400.
	if r := reqJSON(t, mux, "POST", "/api/v1/devices/pair", "", map[string]any{
		"code": tokResp.Code, "device_name": "", "platform": "android",
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("empty device_name status=%d, want 400", r.Code)
	}

	// Concurrent double redemption under -race: exactly ONE 201 and ONE 409 PAIRING_CODE_USED!
	var (
		wg          sync.WaitGroup
		successCnt  atomic.Int32
		conflictCnt atomic.Int32
		pairResp    pairing.PairDeviceResponse
		mu          sync.Mutex
	)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := reqJSON(t, mux, "POST", "/api/v1/devices/pair", "", map[string]any{
				"code": tokResp.Code, "device_name": "Yuebao Phone", "platform": "android", "capabilities": []string{"core.presence.v1"},
			})
			switch r.Code {
			case http.StatusCreated:
				successCnt.Add(1)
				mu.Lock()
				_ = json.Unmarshal(r.Body.Bytes(), &pairResp)
				mu.Unlock()
			case http.StatusConflict:
				conflictCnt.Add(1)
			default:
				t.Errorf("unexpected status %d: %s", r.Code, r.Body.String())
			}
		}()
	}
	wg.Wait()
	if successCnt.Load() != 1 || conflictCnt.Load() != 3 {
		t.Fatalf("expected 1 created + 3 conflict, got %d / %d", successCnt.Load(), conflictCnt.Load())
	}
	if !strings.HasPrefix(pairResp.DeviceToken, "ygd_") || len(pairResp.OfflineUnlockSecret) != 64 {
		t.Fatalf("unexpected provisioned credentials: tok=%q secret_len=%d", pairResp.DeviceToken, len(pairResp.OfflineUnlockSecret))
	}
	if pairResp.Device.PresenceState != "OFFLINE_TIMEOUT" {
		t.Fatalf("expected newly paired device presence_state=OFFLINE_TIMEOUT (not UNPAIRED), got %q", pairResp.Device.PresenceState)
	}
	if pairResp.PolicyBundle.PolicyVersion != 1 || pairResp.PolicyBundle.GuardianPinHash == "" {
		t.Fatalf("initial policy bundle missing version or guardian_pin_hash: %+v", pairResp.PolicyBundle)
	}

	// Verify token hashed at rest (raw token not stored).
	storedDev, err := st.GetDeviceByID(ctx, pairResp.Device.ID)
	if err != nil {
		t.Fatalf("GetDeviceByID: %v", err)
	}
	if storedDev.DeviceTokenHash == pairResp.DeviceToken || storedDev.DeviceTokenHash != auth.HashTokenSHA256(pairResp.DeviceToken) {
		t.Fatalf("device_token must be stored SHA-256 hashed")
	}

	// Expired code -> 410 PAIRING_CODE_EXPIRED.
	rExpTok := reqJSON(t, mux, "POST", "/api/v1/groups/"+famA.Group.ID+"/pairing-tokens", famA.AccessToken, map[string]any{"ttl_sec": 5})
	var expTok pairing.PairingTokenResponse
	_ = json.Unmarshal(rExpTok.Body.Bytes(), &expTok)
	*now = now.Add(10 * time.Second)
	if r := reqJSON(t, mux, "POST", "/api/v1/devices/pair", "", map[string]any{
		"code": expTok.Code, "device_name": "Late", "platform": "linux",
	}); r.Code != http.StatusGone {
		t.Fatalf("expired code status=%d body=%s, want 410", r.Code, r.Body.String())
	}

	// Unknown code -> 404.
	if r := reqJSON(t, mux, "POST", "/api/v1/devices/pair", "", map[string]any{
		"code": "YUE-ZZZZ-ZZ", "device_name": "Unknown", "platform": "linux",
	}); r.Code != http.StatusNotFound {
		t.Fatalf("unknown code status=%d, want 404", r.Code)
	}

	// Device listing & detail omit secrets and enforce isolation.
	rDetail := reqJSON(t, mux, "GET", "/api/v1/devices/"+pairResp.Device.ID, famA.AccessToken, nil)
	if rDetail.Code != http.StatusOK {
		t.Fatalf("guardian get device detail=%d", rDetail.Code)
	}
	if strings.Contains(rDetail.Body.String(), pairResp.OfflineUnlockSecret) || strings.Contains(rDetail.Body.String(), storedDev.DeviceTokenHash) {
		t.Fatalf("device detail leaked secret material: %s", rDetail.Body.String())
	}
	// Self device_token can read own detail (200), cross-group FamB gets 403.
	if r := reqJSON(t, mux, "GET", "/api/v1/devices/"+pairResp.Device.ID, pairResp.DeviceToken, nil); r.Code != http.StatusOK {
		t.Fatalf("self device detail=%d, want 200", r.Code)
	}
	if r := reqJSON(t, mux, "GET", "/api/v1/devices/"+pairResp.Device.ID, famB.AccessToken, nil); r.Code != http.StatusForbidden {
		t.Fatalf("cross-group device detail=%d, want 403", r.Code)
	}
	// Empty device list for FamB returns [] (never null).
	rListB := reqJSON(t, mux, "GET", "/api/v1/groups/"+famB.Group.ID+"/devices", famB.AccessToken, nil)
	if rListB.Code != http.StatusOK || !strings.Contains(rListB.Body.String(), `"devices":[]`) {
		t.Fatalf("expected non-null empty devices slice, got status=%d body=%s", rListB.Code, rListB.Body.String())
	}
}
