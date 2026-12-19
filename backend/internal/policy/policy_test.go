package policy_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/policy"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

type spyPusher struct {
	mu          sync.Mutex
	activeState map[string]bool
	pushed      []protocol.PolicyBundle
}

func (p *spyPusher) PushPolicyIfActive(deviceID string, bundle protocol.PolicyBundle) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.activeState[deviceID] {
		return false
	}
	p.pushed = append(p.pushed, bundle)
	return true
}

type spyPolMetrics struct {
	hits atomic.Int64
}

func (m *spyPolMetrics) IncPolicy304Hits() { m.hits.Add(1) }

// conflictProofMod proves M2's PolicyConflictValidator hook works with zero edits to internal/policy!
type conflictProofMod struct{}

func (m *conflictProofMod) Descriptor() protocol.ModuleDescriptor {
	return protocol.ModuleDescriptor{
		ID: "app_usage_mock", Name: "Mock App Usage", Version: "1.0.0", Enabled: true, Builtin: true,
		Capabilities: []string{"app_usage.v1"},
		ConfigSchema: json.RawMessage(`{"type":"object","properties":{"strict":{"type":"boolean"}}}`),
	}
}
func (m *conflictProofMod) Migrate(context.Context, *sql.DB) error { return nil }
func (m *conflictProofMod) ValidatePolicy(ruleType string, _ int, _ json.RawMessage) error {
	if ruleType != "app_block" && ruleType != "whitelist" {
		return protocol.NewAPIError(http.StatusBadRequest, "INVALID_POLICY_RULE", "unsupported rule_type")
	}
	return nil
}
func (m *conflictProofMod) ValidatePolicyWithExisting(_ context.Context, _ string, cand protocol.PolicyRule, existing []protocol.PolicyRule) error {
	var cp struct{ PackageID string `json:"package_id"` }
	_ = json.Unmarshal(cand.Payload, &cp)
	for _, ex := range existing {
		var ep struct{ PackageID string `json:"package_id"` }
		_ = json.Unmarshal(ex.Payload, &ep)
		if cp.PackageID == ep.PackageID && ((cand.RuleType == "app_block" && ex.RuleType == "whitelist") || (cand.RuleType == "whitelist" && ex.RuleType == "app_block")) {
			return protocol.NewAPIError(http.StatusConflict, "CONFLICT", "conflicting app_block and whitelist for same package")
		}
	}
	return nil
}
func (m *conflictProofMod) HandleTelemetry(context.Context, string, protocol.TelemetryEnvelope) ([]protocol.AlertEnvelope, error) {
	return nil, nil
}
func (m *conflictProofMod) HandleCommand(context.Context, modules.Actor, string, protocol.CommandEnvelope) (modules.CommandResult, error) {
	return modules.CommandResult{}, nil
}
func (m *conflictProofMod) RegisterRoutes(*http.ServeMux, modules.ModuleDeps) {}

func TestPolicyETag304IfMatch409ConflictHookStandbyZeroPushAndOfflineHMAC(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	cfg := config.Default()
	cfg.AllowPublicRegistration = true
	cfg.Argon2MemoryKB = 4096

	mw := auth.NewMiddleware(st, cfg.JWTSecret, clock)
	reg := modules.NewRegistry(st, clock)
	_ = reg.Register(&conflictProofMod{})

	pusher := &spyPusher{activeState: map[string]bool{}}
	metrics := &spyPolMetrics{}
	polSvc := policy.NewService(st, reg, pusher, metrics, clock)
	authSvc := auth.NewService(cfg, st, nil, polSvc, clock)

	mux := http.NewServeMux()
	policy.NewHandlers(polSvc, mw).RegisterRoutes(mux)

	owner, _ := authSvc.Register(ctx, "pol@example.com", "pass1234", "PolOwner", "PolGroup")
	rawDevTok := "ygd_pol_dev_1"
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_p", GroupID: owner.Group.ID, Code: "YUE-POL1-23", CreatedBy: owner.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	})
	dev, _, _ := st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-POL1-23", DeviceID: "dev_pol", DeviceName: "Phone", Platform: "android",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawDevTok),
		OfflineUnlockSecret: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", Now: now,
	})

	req := func(method, path, tok string, headers map[string]string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.Header.Set("Authorization", "Bearer "+tok)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec
	}

	// 1. Initial GET /policy returns ETag; conditional If-None-Match returns strictly 0-byte 304 and increments metric!
	rGet := req("GET", "/api/v1/devices/"+dev.ID+"/policy", rawDevTok, nil, nil)
	if rGet.Code != http.StatusOK {
		t.Fatalf("GET /policy=%d", rGet.Code)
	}
	etag := rGet.Header().Get("ETag")
	if etag == "" || etag[0] != '"' {
		t.Fatalf("expected quoted ETag header, got %q", etag)
	}
	for _, inm := range []string{etag, "W/" + etag, policy.NormalizeETag(etag), `"other", ` + etag} {
		r304 := req("GET", "/api/v1/devices/"+dev.ID+"/policy", rawDevTok, map[string]string{"If-None-Match": inm}, nil)
		if r304.Code != http.StatusNotModified || r304.Body.Len() != 0 {
			t.Fatalf("If-None-Match=%q expected 304 0-byte body, got %d (%d bytes)", inm, r304.Code, r304.Body.Len())
		}
	}
	if metrics.hits.Load() != 4 {
		t.Fatalf("expected policy_304_hits=4, got %d", metrics.hits.Load())
	}

	// 2. device_token mutating rules -> 403 FORBIDDEN.
	if r := req("POST", "/api/v1/devices/"+dev.ID+"/policy/rules", rawDevTok, nil, map[string]any{
		"module_id": "app_usage_mock", "rule_type": "app_block", "payload": map[string]any{"package_id": "com.game"},
	}); r.Code != http.StatusForbidden {
		t.Fatalf("device_token POST rule=%d, want 403", r.Code)
	}

	// 3. Standby zero-push vs Active live push!
	pusher.activeState[dev.ID] = false // STANDBY
	rRule1 := req("POST", "/api/v1/devices/"+dev.ID+"/policy/rules", owner.AccessToken, map[string]string{"If-Match": etag}, map[string]any{
		"module_id": "app_usage_mock", "rule_type": "app_block", "payload": map[string]any{"package_id": "com.game"},
	})
	if rRule1.Code != http.StatusCreated {
		t.Fatalf("create rule #1=%d body=%s", rRule1.Code, rRule1.Body.String())
	}
	if len(pusher.pushed) != 0 {
		t.Fatalf("STANDBY device must receive 0 policy pushes, got %d", len(pusher.pushed))
	}

	// Stale If-Match -> 409 CONFLICT!
	if r := req("POST", "/api/v1/devices/"+dev.ID+"/policy/rules", owner.AccessToken, map[string]string{"If-Match": etag}, map[string]any{
		"module_id": "app_usage_mock", "rule_type": "app_block", "payload": map[string]any{"package_id": "com.other"},
	}); r.Code != http.StatusConflict {
		t.Fatalf("stale If-Match=%d, want 409", r.Code)
	}

	// PolicyConflictValidator seam: adding whitelist for same com.game -> 409 CONFLICT!
	if r := req("POST", "/api/v1/devices/"+dev.ID+"/policy/rules", owner.AccessToken, nil, map[string]any{
		"module_id": "app_usage_mock", "rule_type": "whitelist", "payload": map[string]any{"package_id": "com.game"},
	}); r.Code != http.StatusConflict {
		t.Fatalf("PolicyConflictValidator conflict=%d, want 409", r.Code)
	}

	// Switch to ACTIVE -> concurrent optimistic concurrency race yields 1 success + 1 conflict (409)!
	pusher.activeState[dev.ID] = true
	var (
		wg  sync.WaitGroup
		okN atomic.Int32
		cfN atomic.Int32
	)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r := req("POST", "/api/v1/devices/"+dev.ID+"/policy/rules", owner.AccessToken, nil, map[string]any{
				"module_id":               "app_usage_mock",
				"rule_type":               "app_block",
				"expected_policy_version": 2,
				"payload":                 map[string]any{"package_id": "com.race" + string(rune('a'+idx))},
			})
			if r.Code == http.StatusCreated {
				okN.Add(1)
			} else if r.Code == http.StatusConflict {
				cfN.Add(1)
			} else {
				t.Errorf("unexpected race status %d: %s", r.Code, r.Body.String())
			}
		}(i)
	}
	wg.Wait()
	if okN.Load() != 1 || cfN.Load() != 1 {
		t.Fatalf("expected 1 created + 1 conflict, got %d / %d", okN.Load(), cfN.Load())
	}
	if len(pusher.pushed) != 1 {
		t.Fatalf("ACTIVE device should receive 1 live push, got %d", len(pusher.pushed))
	}

	// 4. Extension config JSON Schema validation & persistence.
	if r := req("PUT", "/api/v1/devices/"+dev.ID+"/extensions/app_usage_mock/config", owner.AccessToken, nil, map[string]any{
		"config": map[string]any{"strict": "not-bool"},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("schema-invalid extension config=%d, want 400", r.Code)
	}
	if r := req("PUT", "/api/v1/devices/"+dev.ID+"/extensions/app_usage_mock/config", owner.AccessToken, nil, map[string]any{
		"config": map[string]any{"strict": true},
	}); r.Code != http.StatusOK {
		t.Fatalf("valid extension config=%d body=%s", r.Code, r.Body.String())
	}

	// 5. Temporary grants + CreateGrantForDevice seam.
	rGrant := req("POST", "/api/v1/devices/"+dev.ID+"/grants", owner.AccessToken, nil, map[string]any{
		"module_id": "app_usage_mock", "grant_type": "extra_time", "duration_sec": 900,
		"override_hard_block": true, "payload": map[string]any{"package_id": "com.game"},
	})
	if rGrant.Code != http.StatusCreated {
		t.Fatalf("create grant=%d body=%s", rGrant.Code, rGrant.Body.String())
	}
	var grantResp struct {
		Grant protocol.TemporaryGrant `json:"grant"`
	}
	_ = json.Unmarshal(rGrant.Body.Bytes(), &grantResp)
	if r := req("DELETE", "/api/v1/devices/"+dev.ID+"/grants/"+grantResp.Grant.GrantID, owner.AccessToken, nil, nil); r.Code != http.StatusOK {
		t.Fatalf("delete grant=%d body=%s", r.Code, r.Body.String())
	}

	// 6. Offline unlock code (15/30/60 valid, 20 invalid, device_token 403).
	if r := req("POST", "/api/v1/devices/"+dev.ID+"/offline-unlock-code", rawDevTok, nil, map[string]any{"duration_bucket_min": 15}); r.Code != http.StatusForbidden {
		t.Fatalf("device_token offline unlock=%d, want 403", r.Code)
	}
	if r := req("POST", "/api/v1/devices/"+dev.ID+"/offline-unlock-code", owner.AccessToken, nil, map[string]any{"duration_bucket_min": 20}); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid bucket offline unlock=%d, want 400", r.Code)
	}
	rOff := req("POST", "/api/v1/devices/"+dev.ID+"/offline-unlock-code", owner.AccessToken, nil, map[string]any{"duration_bucket_min": 30})
	if rOff.Code != http.StatusOK {
		t.Fatalf("offline unlock=%d body=%s", rOff.Code, rOff.Body.String())
	}
	var offResp struct {
		Code              string `json:"code"`
		DurationBucketMin int    `json:"duration_bucket_min"`
	}
	_ = json.Unmarshal(rOff.Body.Bytes(), &offResp)
	gotBucket, _, ok := protocol.VerifyOfflineUnlockCode("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", dev.ID, offResp.Code, now)
	if !ok || gotBucket != 30 {
		t.Fatalf("generated offline code %q failed verification: ok=%v bucket=%d", offResp.Code, ok, gotBucket)
	}

	// 7. Nil-registry guard on SetExtensionConfig must return 404 without panicking.
	nilRegSvc := policy.NewService(st, nil, nil, nil, clock)
	if _, _, err := nilRegSvc.SetExtensionConfig(ctx, dev.ID, "app_usage_mock", json.RawMessage(`{"strict":true}`), store.ConcurrencyCheck{}); err == nil {
		t.Fatalf("expected error from SetExtensionConfig when registry is nil")
	}

	// 8. PB-3: Unregistered module_id on CreateRule / UpdateRule MUST return 404 MODULE_NOT_FOUND without bumping policy_version!
	var beforeBundle protocol.PolicyBundle
	rBefore := req("GET", "/api/v1/devices/"+dev.ID+"/policy", owner.AccessToken, nil, nil)
	_ = json.Unmarshal(rBefore.Body.Bytes(), &beforeBundle)

	rUnreg := req("POST", "/api/v1/devices/"+dev.ID+"/policy/rules", owner.AccessToken, nil, map[string]any{
		"module_id": "no_such_module",
		"rule_type": "app_block",
		"payload":   map[string]any{"package_id": "com.example.x"},
	})
	if rUnreg.Code != http.StatusNotFound {
		t.Fatalf("unregistered module_id CreateRule=%d body=%s, want 404", rUnreg.Code, rUnreg.Body.String())
	}
	var errBody struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rUnreg.Body.Bytes(), &errBody)
	if errBody.Error.Code != "MODULE_NOT_FOUND" {
		t.Fatalf("expected error.code=MODULE_NOT_FOUND, got %q", errBody.Error.Code)
	}

	// UpdateRule changing module_id to an unregistered module must also return 404 MODULE_NOT_FOUND.
	if len(beforeBundle.Rules) == 0 {
		t.Fatalf("expected at least 1 existing rule for UpdateRule test")
	}
	rUnregUpd := req("PUT", "/api/v1/devices/"+dev.ID+"/policy/rules/"+beforeBundle.Rules[0].ID, owner.AccessToken, nil, map[string]any{
		"module_id": "no_such_module",
	})
	if rUnregUpd.Code != http.StatusNotFound {
		t.Fatalf("unregistered module_id UpdateRule=%d body=%s, want 404", rUnregUpd.Code, rUnregUpd.Body.String())
	}

	var afterUnregBundle protocol.PolicyBundle
	rAfterUnreg := req("GET", "/api/v1/devices/"+dev.ID+"/policy", owner.AccessToken, nil, nil)
	_ = json.Unmarshal(rAfterUnreg.Body.Bytes(), &afterUnregBundle)
	if afterUnregBundle.PolicyVersion != beforeBundle.PolicyVersion {
		t.Fatalf("rejected unregistered module rules MUST NOT bump policy_version: before=%d after=%d", beforeBundle.PolicyVersion, afterUnregBundle.PolicyVersion)
	}

	// Dynamic registered module (exists in registry, no built-in GuardModule) MUST continue to allow policy rules.
	if _, err := reg.CreateDynamicModule(ctx, owner.User.ID, modules.CreateDynamicModuleInput{
		ID:      "dyn_rule_mod",
		Name:    "Dynamic Rule Module",
		Version: "1.0.0",
	}); err != nil {
		t.Fatalf("CreateDynamicModule: %v", err)
	}
	rDyn := req("POST", "/api/v1/devices/"+dev.ID+"/policy/rules", owner.AccessToken, nil, map[string]any{
		"module_id": "dyn_rule_mod",
		"rule_type": "custom_limit",
		"payload":   map[string]any{"max_sec": 300},
	})
	if rDyn.Code != http.StatusCreated {
		t.Fatalf("dynamic module CreateRule=%d body=%s, want 201", rDyn.Code, rDyn.Body.String())
	}
}
