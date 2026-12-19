package modules_test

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
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

type stubBroadcaster struct {
	mu     sync.Mutex
	events []string
}

func (b *stubBroadcaster) BroadcastGroup(gid, evType string, _ any) {
	b.mu.Lock()
	b.events = append(b.events, "group:"+gid+":"+evType)
	b.mu.Unlock()
}
func (b *stubBroadcaster) BroadcastAdmin(evType string, _ any) {
	b.mu.Lock()
	b.events = append(b.events, "admin:"+evType)
	b.mu.Unlock()
}
func (b *stubBroadcaster) BroadcastGroupAndAdmin(gid, evType string, _ any) {
	b.mu.Lock()
	b.events = append(b.events, "both:"+gid+":"+evType)
	b.mu.Unlock()
}

type mockBuiltinMod struct {
	id   string
	caps []string
}

func (m *mockBuiltinMod) Descriptor() protocol.ModuleDescriptor {
	return protocol.ModuleDescriptor{
		ID: m.id, Name: "Mock Builtin", Version: "1.0.0", Enabled: true, Builtin: true,
		Capabilities: m.caps, EventTypes: []string{"ping"},
	}
}
func (m *mockBuiltinMod) Migrate(context.Context, *sql.DB) error { return nil }
func (m *mockBuiltinMod) ValidatePolicy(string, int, json.RawMessage) error { return nil }
func (m *mockBuiltinMod) HandleTelemetry(context.Context, string, protocol.TelemetryEnvelope) ([]protocol.AlertEnvelope, error) {
	return nil, nil
}
func (m *mockBuiltinMod) HandleCommand(context.Context, modules.Actor, string, protocol.CommandEnvelope) (modules.CommandResult, error) {
	return modules.CommandResult{Status: "accepted"}, nil
}
func (m *mockBuiltinMod) RegisterRoutes(*http.ServeMux, modules.ModuleDeps) {}

func TestJSONSchemaValidatorMatrix(t *testing.T) {
	schema := json.RawMessage(`{
		"type": "object",
		"required": ["interval_min", "label", "mode"],
		"additionalProperties": false,
		"properties": {
			"interval_min": { "type": "integer", "minimum": 5, "maximum": 120 },
			"label": { "type": "string", "minLength": 2, "maxLength": 4 },
			"mode": { "type": "string", "enum": ["gentle", "strict"] },
			"tags": { "type": "array", "minItems": 1, "maxItems": 3, "items": { "type": "string", "minLength": 1 } },
			"nested": { "type": "object", "properties": { "ratio": { "type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 1 } } }
		}
	}`)
	if err := modules.ValidateSchemaDefinition(schema); err != nil {
		t.Fatalf("valid schema rejected: %v", err)
	}

	// Valid payload including 4-rune CJK string "月宝守护" (12 UTF-8 bytes, 4 runes!).
	validData := json.RawMessage(`{
		"interval_min": 25,
		"label": "月宝守护",
		"mode": "gentle",
		"tags": ["study", "rest"],
		"nested": { "ratio": 0.5 }
	}`)
	if err := modules.ValidateAgainstSchema(schema, validData); err != nil {
		t.Fatalf("expected valid payload with CJK runes to pass, got %v", err)
	}

	invalidCases := []struct {
		name string
		data string
	}{
		{"missing required", `{"interval_min":25,"label":"ok"}`},
		{"float for integer", `{"interval_min":25.5,"label":"ok","mode":"gentle"}`},
		{"below minimum", `{"interval_min":2,"label":"ok","mode":"gentle"}`},
		{"above maximum", `{"interval_min":150,"label":"ok","mode":"gentle"}`},
		{"rune maxLength exceeded", `{"interval_min":25,"label":"月宝守护神","mode":"gentle"}`},
		{"rune minLength violation", `{"interval_min":25,"label":"月","mode":"gentle"}`},
		{"enum mismatch", `{"interval_min":25,"label":"ok","mode":"chaos"}`},
		{"additionalProperties forbidden", `{"interval_min":25,"label":"ok","mode":"gentle","extra":1}`},
		{"array minItems violation", `{"interval_min":25,"label":"ok","mode":"gentle","tags":[]}`},
		{"exclusiveMinimum boundary", `{"interval_min":25,"label":"ok","mode":"gentle","nested":{"ratio":0}}`},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := modules.ValidateAgainstSchema(schema, json.RawMessage(tc.data)); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	// Invalid schema definitions must be rejected.
	badSchemas := []string{
		`[]`,
		`{"type":"bogus"}`,
		`{"minimum":10,"maximum":5}`,
		`{"minLength":-1}`,
		`{"enum":[]}`,
		`{"required":[123]}`,
	}
	for _, bs := range badSchemas {
		if err := modules.ValidateSchemaDefinition(json.RawMessage(bs)); err == nil {
			t.Fatalf("expected invalid schema %s to be rejected", bs)
		}
	}
}

func TestRegistryCapabilitiesDynamicModulesEventsAndWebhooks(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	// Local webhook spy server
	webhookHit := make(chan protocol.AlertEnvelope, 8)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a protocol.AlertEnvelope
		if err := json.NewDecoder(r.Body).Decode(&a); err == nil {
			webhookHit <- a
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	cfg := config.Default()
	cfg.Argon2MemoryKB = 4096
	cfg.AllowPublicRegistration = true
	mw := auth.NewMiddleware(st, cfg.JWTSecret, nil)
	authSvc := auth.NewService(cfg, st, nil, nil, nil)
	reg := modules.NewRegistry(st, nil)
	bc := &stubBroadcaster{}
	disp := modules.NewCompositeAlertDispatcher(st, bc, whSrv.URL, nil, nil)
	defer disp.Close()

	// Register a mock built-in module and verify capability intersection + overview hook.
	if err := reg.Register(&mockBuiltinMod{id: "mock_builtin", caps: []string{"mock.v1"}}); err != nil {
		t.Fatalf("Register builtin: %v", err)
	}
	if err := reg.Register(&mockBuiltinMod{id: "core"}); err == nil {
		t.Fatalf("expected reserved 'core' module ID to fail")
	}
	if n, _ := reg.QueryOverviewHook(ctx, "pending_unlock_requests"); n != 0 {
		t.Fatalf("unregistered hook should return 0, got %d", n)
	}
	reg.RegisterOverviewHook("pending_unlock_requests", func(context.Context) (int, error) { return 7, nil })
	if n, _ := reg.QueryOverviewHook(ctx, "pending_unlock_requests"); n != 7 {
		t.Fatalf("registered hook should return 7, got %d", n)
	}

	mux := http.NewServeMux()
	modules.NewHandlers(reg, st, mw, disp, bc, nil, nil).RegisterRoutes(mux)
	modules.NewAlertHandlers(st, mw, bc, nil).RegisterRoutes(mux)

	owner, _ := authSvc.Register(ctx, "owner@example.com", "pass1234", "Owner", "Fam1")
	nonOwner, _ := authSvc.Register(ctx, "guard@example.com", "pass1234", "Guard", "Fam2")
	// Add nonOwner to Fam1 as regular GUARDIAN (still owner of Fam2, so let's also check device_token 403).
	rawDevTok := "ygd_mod_dev_tok"
	now := time.Now().UTC()
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_m", GroupID: owner.Group.ID, Code: "YUE-MOD1-23", CreatedBy: owner.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	})
	dev, _, _ := st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-MOD1-23", DeviceID: "dev_mod", DeviceName: "Tab", Platform: "linux",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawDevTok), OfflineUnlockSecret: "sec", Now: now,
	})

	req := func(method, path, tok string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec
	}

	// device_token cannot register dynamic module -> 403.
	if r := req("POST", "/api/v1/modules", rawDevTok, map[string]any{"id": "focus_break", "name": "Focus"}); r.Code != http.StatusForbidden {
		t.Fatalf("device_token POST /modules=%d, want 403", r.Code)
	}

	// Register dynamic module focus_break -> 201.
	rCreate := req("POST", "/api/v1/modules", owner.AccessToken, map[string]any{
		"id":           "focus_break",
		"name":         "Focus Break Reminder",
		"version":      "1.0.0",
		"capabilities": []string{"focus_break.v1"},
		"config_schema": map[string]any{
			"type":       "object",
			"properties": map[string]any{"interval_min": map[string]any{"type": "integer", "minimum": 5}},
		},
		"event_types": []string{"break_triggered"},
	})
	if rCreate.Code != http.StatusCreated {
		t.Fatalf("POST /modules=%d body=%s", rCreate.Code, rCreate.Body.String())
	}

	// Duplicate module -> 409.
	if r := req("POST", "/api/v1/modules", owner.AccessToken, map[string]any{"id": "focus_break", "name": "Dup"}); r.Code != http.StatusConflict {
		t.Fatalf("duplicate module=%d, want 409", r.Code)
	}

	// Negotiate capabilities includes core + mock.v1 + focus_break.v1, silently drops unknown.
	caps, err := reg.NegotiateCapabilities(ctx, []string{"core.presence.v1", "mock.v1", "focus_break.v1", "unknown.v9", "mock.v1"})
	if err != nil || len(caps) != 3 {
		t.Fatalf("unexpected negotiated caps: %v err=%v", caps, err)
	}

	// Emit extension event -> 201, alert_created=true, webhook delivered!
	rEv1 := req("POST", "/api/v1/devices/"+dev.ID+"/extensions/focus_break/events", rawDevTok, map[string]any{
		"event_id": "ext-evt-1", "event_type": "break_triggered", "severity": "warning", "title": "Take a break", "payload": map[string]any{"minutes": 30},
	})
	if rEv1.Code != http.StatusCreated {
		t.Fatalf("extension event=%d body=%s", rEv1.Code, rEv1.Body.String())
	}
	var evResp1 map[string]any
	_ = json.Unmarshal(rEv1.Body.Bytes(), &evResp1)
	if evResp1["alert_created"] != true {
		t.Fatalf("expected alert_created=true, got %v", evResp1)
	}

	// Duplicate event_id -> 201 with alert_created=false!
	rEv2 := req("POST", "/api/v1/devices/"+dev.ID+"/extensions/focus_break/events", rawDevTok, map[string]any{
		"event_id": "ext-evt-1", "event_type": "break_triggered", "severity": "warning", "title": "Take a break", "payload": map[string]any{"minutes": 30},
	})
	var evResp2 map[string]any
	_ = json.Unmarshal(rEv2.Body.Bytes(), &evResp2)
	if rEv2.Code != http.StatusCreated || evResp2["alert_created"] != false {
		t.Fatalf("expected deduplicated alert_created=false, status=%d body=%s", rEv2.Code, rEv2.Body.String())
	}

	// Verify webhook received the alert asynchronously.
	select {
	case whAlert := <-webhookHit:
		if whAlert.ModuleID != "focus_break" || whAlert.DeviceID != dev.ID {
			t.Fatalf("unexpected webhook alert: %+v", whAlert)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for webhook delivery")
	}

	// Disable focus_break via PATCH -> capabilities exclude it, new event rejected 409!
	if r := req("PATCH", "/api/v1/modules/focus_break", owner.AccessToken, map[string]any{"enabled": false}); r.Code != http.StatusOK {
		t.Fatalf("PATCH disable=%d body=%s", r.Code, r.Body.String())
	}
	capsAfter, _ := reg.NegotiateCapabilities(ctx, []string{"focus_break.v1", "core.presence.v1"})
	if len(capsAfter) != 1 || capsAfter[0] != "core.presence.v1" {
		t.Fatalf("disabled module capability should be excluded, got %v", capsAfter)
	}
	if r := req("POST", "/api/v1/devices/"+dev.ID+"/extensions/focus_break/events", rawDevTok, map[string]any{
		"event_type": "break_triggered",
	}); r.Code != http.StatusConflict {
		t.Fatalf("event on disabled module=%d, want 409", r.Code)
	}

	// Alerts list, cross-group ack 403, ack 200, ack-all.
	rAlerts := req("GET", "/api/v1/groups/"+owner.Group.ID+"/alerts?module_id=focus_break", owner.AccessToken, nil)
	if rAlerts.Code != http.StatusOK {
		t.Fatalf("list alerts=%d", rAlerts.Code)
	}
	var alertsResp struct {
		Alerts              []protocol.AlertEnvelope `json:"alerts"`
		UnacknowledgedCount int                      `json:"unacknowledged_count"`
	}
	_ = json.Unmarshal(rAlerts.Body.Bytes(), &alertsResp)
	if len(alertsResp.Alerts) != 1 || alertsResp.UnacknowledgedCount != 1 {
		t.Fatalf("expected 1 unack alert, got %+v", alertsResp)
	}
	// Cross-group user cannot ack -> 403.
	if r := req("POST", "/api/v1/alerts/"+alertsResp.Alerts[0].AlertID+"/ack", nonOwner.AccessToken, nil); r.Code != http.StatusForbidden {
		t.Fatalf("cross-group ack=%d, want 403", r.Code)
	}
	if r := req("POST", "/api/v1/alerts/"+alertsResp.Alerts[0].AlertID+"/ack", owner.AccessToken, nil); r.Code != http.StatusOK {
		t.Fatalf("owner ack=%d", r.Code)
	}

	// Unreachable webhook MUST NOT block Dispatch.
	deadDisp := modules.NewCompositeAlertDispatcher(st, bc, "http://127.0.0.1:1/unreachable", nil, nil)
	defer deadDisp.Close()
	start := time.Now()
	if _, err := deadDisp.Dispatch(ctx, protocol.AlertEnvelope{
		GroupID: owner.Group.ID, DeviceID: dev.ID, ModuleID: "core", AlertType: "test.dead_wh",
		Severity: protocol.SeverityInfo, Title: "Non-blocking", Message: "Must not hang",
	}); err != nil {
		t.Fatalf("dead webhook Dispatch error: %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("dead webhook blocked Dispatch for %v", time.Since(start))
	}
	if r := req("POST", "/api/v1/groups/"+owner.Group.ID+"/alerts/ack-all", owner.AccessToken, nil); r.Code != http.StatusOK {
		t.Fatalf("ack-all=%d", r.Code)
	}

	// Cross-group user cannot clear alerts -> 403.
	if r := req("DELETE", "/api/v1/groups/"+owner.Group.ID+"/alerts", nonOwner.AccessToken, nil); r.Code != http.StatusForbidden {
		t.Fatalf("cross-group clear alerts=%d, want 403", r.Code)
	}
	// Seed an alert in nonOwner's group to ensure clearing owner's group does not affect it.
	if _, err := disp.Dispatch(ctx, protocol.AlertEnvelope{
		GroupID: nonOwner.Group.ID, ModuleID: "core", AlertType: "test.other_group",
		Severity: protocol.SeverityInfo, Title: "Other Group", Message: "Keep me",
	}); err != nil {
		t.Fatalf("dispatch other group alert: %v", err)
	}
	clearRec := req("DELETE", "/api/v1/groups/"+owner.Group.ID+"/alerts", owner.AccessToken, nil)
	if clearRec.Code != http.StatusOK {
		t.Fatalf("owner clear alerts=%d body=%s", clearRec.Code, clearRec.Body.String())
	}
	var clearResp struct {
		Deleted int `json:"deleted"`
	}
	_ = json.Unmarshal(clearRec.Body.Bytes(), &clearResp)
	if clearResp.Deleted != 2 {
		t.Fatalf("expected 2 deleted alerts in owner group, got %d", clearResp.Deleted)
	}
	// Verify owner group is now empty while nonOwner group still has 1 alert.
	afterOwner := req("GET", "/api/v1/groups/"+owner.Group.ID+"/alerts", owner.AccessToken, nil)
	var afterOwnerResp struct {
		Alerts              []protocol.AlertEnvelope `json:"alerts"`
		UnacknowledgedCount int                      `json:"unacknowledged_count"`
	}
	_ = json.Unmarshal(afterOwner.Body.Bytes(), &afterOwnerResp)
	if len(afterOwnerResp.Alerts) != 0 || afterOwnerResp.UnacknowledgedCount != 0 {
		t.Fatalf("expected 0 alerts after clear, got %+v", afterOwnerResp)
	}
	afterOther := req("GET", "/api/v1/groups/"+nonOwner.Group.ID+"/alerts", nonOwner.AccessToken, nil)
	var afterOtherResp struct {
		Alerts []protocol.AlertEnvelope `json:"alerts"`
	}
	_ = json.Unmarshal(afterOther.Body.Bytes(), &afterOtherResp)
	if len(afterOtherResp.Alerts) != 1 {
		t.Fatalf("expected other group alert preserved, got %+v", afterOtherResp)
	}
}

type failingTelemetryMod struct {
	fail bool
}

func (m *failingTelemetryMod) Descriptor() protocol.ModuleDescriptor {
	return protocol.ModuleDescriptor{ID: "fail_mod", Name: "FailMod", Version: "1.0.0", Enabled: true, Builtin: true}
}
func (m *failingTelemetryMod) Migrate(context.Context, *sql.DB) error        { return nil }
func (m *failingTelemetryMod) ValidatePolicy(string, int, json.RawMessage) error { return nil }
func (m *failingTelemetryMod) HandleTelemetry(context.Context, string, protocol.TelemetryEnvelope) ([]protocol.AlertEnvelope, error) {
	if m.fail {
		return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_EVENT", "rejected by module")
	}
	return nil, nil
}
func (m *failingTelemetryMod) HandleCommand(context.Context, modules.Actor, string, protocol.CommandEnvelope) (modules.CommandResult, error) {
	return modules.CommandResult{}, nil
}
func (m *failingTelemetryMod) RegisterRoutes(*http.ServeMux, modules.ModuleDeps) {}

type spyModuleMetrics struct {
	mu       sync.Mutex
	ingested int64
	dedup    int64
}

func (m *spyModuleMetrics) AddEventsIngested(n int64) {
	m.mu.Lock()
	m.ingested += n
	m.mu.Unlock()
}
func (m *spyModuleMetrics) AddEventsDeduplicated(n int64) {
	m.mu.Lock()
	m.dedup += n
	m.mu.Unlock()
}

func TestExtensionEventFailureDoesNotIncrementIngestedMetric(t *testing.T) {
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
	cfg.AllowPublicRegistration = true
	mw := auth.NewMiddleware(st, cfg.JWTSecret, nil)
	authSvc := auth.NewService(cfg, st, nil, nil, nil)
	reg := modules.NewRegistry(st, nil)
	mod := &failingTelemetryMod{fail: true}
	_ = reg.Register(mod)
	met := &spyModuleMetrics{}

	mux := http.NewServeMux()
	modules.NewHandlers(reg, st, mw, nil, nil, met, nil).RegisterRoutes(mux)

	owner, _ := authSvc.Register(ctx, "fmod@example.com", "pass1234", "FMod", "FModGrp")
	rawDevTok := "ygd_fmod_dev"
	now := time.Now().UTC()
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_fm", GroupID: owner.Group.ID, Code: "YUE-FMOD-01", CreatedBy: owner.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	})
	dev, _, _ := st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-FMOD-01", DeviceID: "dev_fmod", DeviceName: "FModDev", Platform: "linux",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawDevTok), OfflineUnlockSecret: "sec", Now: now,
	})

	postEvent := func() *httptest.ResponseRecorder {
		body := bytes.NewBufferString(`{"event_id":"evt_rollback_1","event_type":"test","payload":{}}`)
		r := httptest.NewRequest("POST", "/api/v1/devices/"+dev.ID+"/extensions/fail_mod/events", body)
		r.Header.Set("Authorization", "Bearer "+rawDevTok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec
	}

	// Failing HandleTelemetry -> 400, 0 ingested, dedup rolled back.
	if rec := postEvent(); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from failing HandleTelemetry, got %d", rec.Code)
	}
	if met.ingested != 0 {
		t.Fatalf("expected ingested=0 after failed HandleTelemetry, got %d", met.ingested)
	}

	// Retry with same event_id after module succeeds -> 201 and ingested=1 (proving dedup rolled back cleanly).
	mod.fail = false
	if rec := postEvent(); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on retry after rollback, got %d body=%s", rec.Code, rec.Body.String())
	}
	if met.ingested != 1 || met.dedup != 0 {
		t.Fatalf("expected ingested=1 dedup=0, got ingested=%d dedup=%d", met.ingested, met.dedup)
	}
}

func TestWebhookDispatcherBoundedRetriesAndCloseCancellation(t *testing.T) {
	ctx := context.Background()

	// 1. Transient 503 -> 429 -> 200 succeeds on attempt #3 (2 bounded retries).
	var attempts503 atomic.Int32
	deliveredCh := make(chan struct{}, 1)
	srvRetry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts503.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("temporary outage"))
			return
		}
		if n == 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("slow down"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
		select {
		case deliveredCh <- struct{}{}:
		default:
		}
	}))
	defer srvRetry.Close()

	disp := modules.NewCompositeAlertDispatcher(nil, nil, srvRetry.URL, nil, nil)
	_, err := disp.Dispatch(ctx, protocol.AlertEnvelope{
		GroupID: "grp_wh", DeviceID: "dev_wh", ModuleID: "core",
		AlertType: "device.interrupted_killed", Severity: protocol.SeverityCritical, Title: "Retry Test",
	})
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	select {
	case <-deliveredCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("webhook did not succeed after retries; attempts=%d", attempts503.Load())
	}
	disp.Close()
	if got := attempts503.Load(); got != 3 {
		t.Fatalf("expected strictly 3 attempts (503 -> 429 -> 200), got %d", got)
	}

	// 2. Non-retryable 400 Bad Request performs strictly 1 attempt (zero retries).
	var attempts400 atomic.Int32
	seen400 := make(chan struct{}, 1)
	srv400 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts400.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("bad payload"))
		select {
		case seen400 <- struct{}{}:
		default:
		}
	}))
	defer srv400.Close()

	disp400 := modules.NewCompositeAlertDispatcher(nil, nil, srv400.URL, nil, nil)
	_, _ = disp400.Dispatch(ctx, protocol.AlertEnvelope{
		GroupID: "grp_wh", DeviceID: "dev_wh", ModuleID: "core",
		AlertType: "device.unpaired", Severity: protocol.SeverityWarning, Title: "No Retry 400",
	})
	select {
	case <-seen400:
	case <-time.After(2 * time.Second):
		t.Fatal("webhook 400 never reached server")
	}
	time.Sleep(250 * time.Millisecond)
	disp400.Close()
	if got := attempts400.Load(); got != 1 {
		t.Fatalf("expected strictly 1 attempt on HTTP 400, got %d", got)
	}

	// 3. Close() promptly cancels pending backoff sleep after 503.
	first503 := make(chan struct{}, 1)
	srvCancel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		select {
		case first503 <- struct{}{}:
		default:
		}
	}))
	defer srvCancel.Close()

	dispCancel := modules.NewCompositeAlertDispatcher(nil, nil, srvCancel.URL, nil, nil)
	_, _ = dispCancel.Dispatch(ctx, protocol.AlertEnvelope{
		GroupID: "grp_wh", DeviceID: "dev_wh", ModuleID: "core",
		AlertType: "device.offline_timeout", Severity: protocol.SeverityCritical, Title: "Cancel Backoff",
	})
	<-first503
	t0 := time.Now()
	dispCancel.Close()
	if elapsed := time.Since(t0); elapsed > 200*time.Millisecond {
		t.Fatalf("Close() took %v waiting on webhook backoff; want <200ms", elapsed)
	}
}

