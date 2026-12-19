package telemetry_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fallencrystal/yueguard/internal/admin"
	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
	"github.com/fallencrystal/yueguard/internal/telemetry"
)

type countingMod struct {
	id      string
	handled atomic.Int64
}

func (m *countingMod) Descriptor() protocol.ModuleDescriptor {
	return protocol.ModuleDescriptor{ID: m.id, Name: "CountingMod", Version: "1.0.0", Enabled: true, Builtin: true}
}
func (m *countingMod) Migrate(context.Context, *sql.DB) error { return nil }
func (m *countingMod) ValidatePolicy(string, int, json.RawMessage) error { return nil }
func (m *countingMod) HandleTelemetry(_ context.Context, deviceID string, env protocol.TelemetryEnvelope) ([]protocol.AlertEnvelope, error) {
	m.handled.Add(1)
	if env.EventType == "emit_alert" {
		return []protocol.AlertEnvelope{{
			DeviceID:  deviceID,
			ModuleID:  m.id,
			AlertType: m.id + ".triggered",
			Severity:  protocol.SeverityWarning,
			Title:     "Module Alert",
			Message:   "Triggered by telemetry",
		}}, nil
	}
	return nil, nil
}
func (m *countingMod) HandleCommand(context.Context, modules.Actor, string, protocol.CommandEnvelope) (modules.CommandResult, error) {
	return modules.CommandResult{}, nil
}
func (m *countingMod) RegisterRoutes(*http.ServeMux, modules.ModuleDeps) {}

type captureAlerts struct {
	mu     sync.Mutex
	alerts []protocol.AlertEnvelope
}

func (c *captureAlerts) Dispatch(_ context.Context, a protocol.AlertEnvelope) (protocol.AlertEnvelope, error) {
	c.mu.Lock()
	c.alerts = append(c.alerts, a)
	c.mu.Unlock()
	return a, nil
}

func (c *captureAlerts) countByType(alertType string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, a := range c.alerts {
		if a.AlertType == alertType {
			n++
		}
	}
	return n
}

func TestTelemetryConcurrentDedupClockSkewAndValidation(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	cfg := config.Default()
	cfg.AllowPublicRegistration = true
	cfg.Argon2MemoryKB = 4096
	cfg.ClockSkewThresholdSec = 60

	mw := auth.NewMiddleware(st, cfg.JWTSecret, clock)
	authSvc := auth.NewService(cfg, st, nil, nil, clock)
	reg := modules.NewRegistry(st, clock)
	mod := &countingMod{id: "test_mod"}
	_ = reg.Register(mod)

	alerts := &captureAlerts{}
	metrics := admin.NewMetrics()
	telSvc := telemetry.NewService(cfg, st, reg, alerts, metrics, nil, clock)

	mux := http.NewServeMux()
	telemetry.NewHandler(telSvc, mw).RegisterRoutes(mux)

	owner, _ := authSvc.Register(ctx, "tel@example.com", "pass1234", "Tel", "TelGrp")
	rawTok1 := "ygd_tel_dev_1"
	rawTok2 := "ygd_tel_dev_2"
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_t1", GroupID: owner.Group.ID, Code: "YUE-TEL1-11", CreatedBy: owner.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	})
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_t2", GroupID: owner.Group.ID, Code: "YUE-TEL2-22", CreatedBy: owner.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	})
	dev1, _, _ := st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-TEL1-11", DeviceID: "dev_tel1", DeviceName: "D1", Platform: "linux",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawTok1), OfflineUnlockSecret: "s1", Now: now,
	})
	_, _, _ = st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-TEL2-22", DeviceID: "dev_tel2", DeviceName: "D2", Platform: "linux",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawTok2), OfflineUnlockSecret: "s2", Now: now,
	})

	postTel := func(devID, tok string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(body)
		r := httptest.NewRequest("POST", "/api/v1/devices/"+devID+"/telemetry", &buf)
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec
	}

	// 1. RBAC: Guardian JWT -> 403, other device token -> 403.
	if r := postTel(dev1.ID, owner.AccessToken, telemetry.BatchRequest{BatchID: "b0"}); r.Code != http.StatusForbidden {
		t.Fatalf("guardian calling /telemetry=%d, want 403", r.Code)
	}
	if r := postTel(dev1.ID, rawTok2, telemetry.BatchRequest{BatchID: "b0"}); r.Code != http.StatusForbidden {
		t.Fatalf("other device calling /telemetry=%d, want 403", r.Code)
	}

	// 2. Concurrent atomic deduplication across 16 goroutines with overlapping event_ids!
	const uniqueEvents = 10
	var (
		wg            sync.WaitGroup
		totalAccepted atomic.Int64
		totalDedup    atomic.Int64
	)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(goroutineIdx int) {
			defer wg.Done()
			evs := make([]protocol.TelemetryEnvelope, uniqueEvents)
			for i := 0; i < uniqueEvents; i++ {
				evs[i] = protocol.TelemetryEnvelope{
					EventID:       fmt.Sprintf("evt_shared_%d", i),
					ModuleID:      "test_mod",
					EventType:     "sample",
					SchemaVersion: 1,
					OccurredAt:    now,
					Payload:       json.RawMessage(`{"ok":true}`),
				}
			}
			r := postTel(dev1.ID, rawTok1, telemetry.BatchRequest{
				BatchID: fmt.Sprintf("batch_%d", goroutineIdx),
				Events:  evs,
			})
			if r.Code != http.StatusOK {
				t.Errorf("concurrent telemetry status=%d body=%s", r.Code, r.Body.String())
				return
			}
			var res telemetry.BatchResult
			_ = json.Unmarshal(r.Body.Bytes(), &res)
			totalAccepted.Add(int64(res.Accepted))
			totalDedup.Add(int64(res.Deduplicated))
		}(g)
	}
	wg.Wait()

	if totalAccepted.Load() != uniqueEvents {
		t.Fatalf("expected totalAccepted=%d, got %d", uniqueEvents, totalAccepted.Load())
	}
	if totalDedup.Load() != 16*uniqueEvents-uniqueEvents {
		t.Fatalf("unexpected totalDedup=%d", totalDedup.Load())
	}
	if mod.handled.Load() != uniqueEvents {
		t.Fatalf("GuardModule.HandleTelemetry called %d times, want strictly %d", mod.handled.Load(), uniqueEvents)
	}

	// 3. Mixed batch: known module emitting alert + unknown module_id accepted gracefully!
	rMix := postTel(dev1.ID, rawTok1, telemetry.BatchRequest{
		BatchID: "batch_mixed",
		Events: []protocol.TelemetryEnvelope{
			{EventID: "mix_1", ModuleID: "test_mod", EventType: "emit_alert", OccurredAt: now, Payload: json.RawMessage(`{}`)},
			{EventID: "mix_2", ModuleID: "future_unknown_mod", EventType: "new_thing", OccurredAt: now, Payload: json.RawMessage(`{"v":1}`)},
		},
	})
	if rMix.Code != http.StatusOK {
		t.Fatalf("mixed batch=%d body=%s", rMix.Code, rMix.Body.String())
	}
	if alerts.countByType("test_mod.triggered") != 1 {
		t.Fatalf("expected 1 module alert dispatched")
	}

	// 4. Clock-skew boundary matrix: ±30s and exact ±60s -> 0 alerts; ±61s and -180s -> 1 alert per batch!
	skewCases := []struct {
		name      string
		offset    time.Duration
		wantDelta int
	}{
		{"+30s", 30 * time.Second, 0},
		{"-60s exact", -60 * time.Second, 0},
		{"+60s + 40ms jitter", 60*time.Second + 40*time.Millisecond, 0},
		{"+61s", 61 * time.Second, 1},
		{"-180s multi-event", -180 * time.Second, 1},
	}
	expectedSkewAlerts := 0
	for i, tc := range skewCases {
		r := postTel(dev1.ID, rawTok1, telemetry.BatchRequest{
			BatchID: fmt.Sprintf("skew_%d", i),
			Events: []protocol.TelemetryEnvelope{
				{EventID: fmt.Sprintf("sk_%d_a", i), ModuleID: "future_mod", EventType: "tick", OccurredAt: now.Add(tc.offset)},
				{EventID: fmt.Sprintf("sk_%d_b", i), ModuleID: "future_mod", EventType: "tick", OccurredAt: now.Add(tc.offset)},
			},
		})
		if r.Code != http.StatusOK {
			t.Fatalf("%s status=%d", tc.name, r.Code)
		}
		expectedSkewAlerts += tc.wantDelta
		if got := alerts.countByType("tamper.clock_skew"); got != expectedSkewAlerts {
			t.Fatalf("%s: skew alerts=%d, want %d", tc.name, got, expectedSkewAlerts)
		}
	}

	// 5. Validation boundaries: empty batch 200, negative duration_ms 400, negative monotonic_ms 400, spoofed device_id 403, oversized >500 400.
	if r := postTel(dev1.ID, rawTok1, telemetry.BatchRequest{BatchID: "empty_b", Events: []protocol.TelemetryEnvelope{}}); r.Code != http.StatusOK {
		t.Fatalf("empty batch=%d, want 200", r.Code)
	}
	if r := postTel(dev1.ID, rawTok1, telemetry.BatchRequest{
		BatchID: "neg_dur",
		Events:  []protocol.TelemetryEnvelope{{EventID: "nd1", ModuleID: "app_usage", EventType: "usage_session_recorded", Payload: json.RawMessage(`{"duration_ms":0}`)}},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("zero duration_ms=%d, want 400", r.Code)
	}
	if r := postTel(dev1.ID, rawTok1, telemetry.BatchRequest{
		BatchID: "neg_mono",
		Events:  []protocol.TelemetryEnvelope{{EventID: "nm1", ModuleID: "core", EventType: "t", MonotonicMs: -5}},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("negative monotonic_ms=%d, want 400", r.Code)
	}
	if r := postTel(dev1.ID, rawTok1, telemetry.BatchRequest{
		BatchID: "spoof_dev",
		Events:  []protocol.TelemetryEnvelope{{EventID: "sp1", DeviceID: "dev_tel2", ModuleID: "core", EventType: "t"}},
	}); r.Code != http.StatusForbidden {
		t.Fatalf("spoofed event device_id=%d, want 403", r.Code)
	}
	huge := make([]protocol.TelemetryEnvelope, telemetry.MaxBatchSize+1)
	for i := range huge {
		huge[i] = protocol.TelemetryEnvelope{EventID: fmt.Sprintf("h_%d", i), ModuleID: "core", EventType: "t"}
	}
	if r := postTel(dev1.ID, rawTok1, telemetry.BatchRequest{BatchID: "huge_b", Events: huge}); r.Code != http.StatusBadRequest {
		t.Fatalf("oversized batch=%d, want 400", r.Code)
	}
}

func TestClockSkewCoalescedBatchesOfflineFlushAndDeduplicatedReplay(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	cfg := config.Default()
	cfg.AllowPublicRegistration = true
	cfg.Argon2MemoryKB = 4096
	cfg.ClockSkewThresholdSec = 60

	mw := auth.NewMiddleware(st, cfg.JWTSecret, clock)
	authSvc := auth.NewService(cfg, st, nil, nil, clock)
	reg := modules.NewRegistry(st, clock)
	alerts := &captureAlerts{}
	metrics := admin.NewMetrics()
	telSvc := telemetry.NewService(cfg, st, reg, alerts, metrics, nil, clock)

	mux := http.NewServeMux()
	telemetry.NewHandler(telSvc, mw).RegisterRoutes(mux)

	owner, _ := authSvc.Register(ctx, "skew@example.com", "pass1234", "Skew", "SkewGrp")
	rawTok := "ygd_skew_dev"
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_sk", GroupID: owner.Group.ID, Code: "YUE-SKEW-01", CreatedBy: owner.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	})
	dev, _, _ := st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-SKEW-01", DeviceID: "dev_skew", DeviceName: "SkewDev", Platform: "linux",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawTok), OfflineUnlockSecret: "s1", Now: now,
	})

	postTel := func(body telemetry.BatchRequest) telemetry.BatchResult {
		t.Helper()
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(body)
		r := httptest.NewRequest("POST", "/api/v1/devices/"+dev.ID+"/telemetry", &buf)
		r.Header.Set("Authorization", "Bearer "+rawTok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /telemetry status=%d body=%s", rec.Code, rec.Body.String())
		}
		var res telemetry.BatchResult
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		return res
	}

	// 1. Accurate DeviceWallTime == now with buffered 5-minute-old OccurredAt (300s coalescing / offline outbox) -> 0 alerts!
	accurateWall := now
	res1 := postTel(telemetry.BatchRequest{
		BatchID:        "coalesced_5m",
		DeviceWallTime: &accurateWall,
		Events: []protocol.TelemetryEnvelope{
			{EventID: "buf_1", ModuleID: "app_usage", EventType: "usage_session_recorded", OccurredAt: now.Add(-5 * time.Minute), Payload: json.RawMessage(`{"duration_ms":1000}`)},
			{EventID: "buf_2", ModuleID: "app_usage", EventType: "usage_session_recorded", OccurredAt: now.Add(-15 * time.Minute), Payload: json.RawMessage(`{"duration_ms":2000}`)},
		},
	})
	if res1.Accepted != 2 || res1.Deduplicated != 0 {
		t.Fatalf("unexpected coalesced batch result: %+v", res1)
	}
	if got := alerts.countByType("tamper.clock_skew"); got != 0 {
		t.Fatalf("accurate DeviceWallTime with buffered 5m/15m old events emitted %d alerts, want 0", got)
	}

	// 2. Skewed DeviceWallTime = now - 3m with recent OccurredAt -> 1 tamper.clock_skew alert!
	skewedWall := now.Add(-3 * time.Minute)
	skewedWallBatch := telemetry.BatchRequest{
		BatchID:        "skewed_wall",
		DeviceWallTime: &skewedWall,
		Events: []protocol.TelemetryEnvelope{
			{EventID: "sw_1", ModuleID: "core", EventType: "tick", OccurredAt: now},
		},
	}
	res2 := postTel(skewedWallBatch)
	if res2.Accepted != 1 {
		t.Fatalf("unexpected skewed wall batch result: %+v", res2)
	}
	if got := alerts.countByType("tamper.clock_skew"); got != 1 {
		t.Fatalf("skewed DeviceWallTime (-3m) emitted %d alerts, want 1", got)
	}

	// 3. Replaying the deduplicated skewed batch WITH DeviceWallTime -> 0 additional alerts!
	res2Replay := postTel(skewedWallBatch)
	if res2Replay.Accepted != 0 || res2Replay.Deduplicated != 1 {
		t.Fatalf("unexpected replay result: %+v", res2Replay)
	}
	if got := alerts.countByType("tamper.clock_skew"); got != 1 {
		t.Fatalf("deduplicated replay with DeviceWallTime emitted extra alert: total=%d, want 1", got)
	}

	// 4. Raw HTTP without DeviceWallTime: OccurredAt = now + 20s -> 0 alerts; OccurredAt = now - 3m -> +1 alert (total 2); replay -> 0 additional!
	postTel(telemetry.BatchRequest{
		BatchID: "raw_within_threshold",
		Events: []protocol.TelemetryEnvelope{
			{EventID: "raw_ok_1", ModuleID: "core", EventType: "tick", OccurredAt: now.Add(20 * time.Second)},
		},
	})
	if got := alerts.countByType("tamper.clock_skew"); got != 1 {
		t.Fatalf("raw HTTP +20s emitted unexpected alert: total=%d, want 1", got)
	}

	rawSkewedBatch := telemetry.BatchRequest{
		BatchID: "raw_skewed_3m",
		Events: []protocol.TelemetryEnvelope{
			{EventID: "raw_sk_1", ModuleID: "core", EventType: "tick", OccurredAt: now.Add(-3 * time.Minute)},
		},
	}
	postTel(rawSkewedBatch)
	if got := alerts.countByType("tamper.clock_skew"); got != 2 {
		t.Fatalf("raw HTTP -3m emitted total=%d alerts, want 2", got)
	}

	// Replaying raw HTTP skewed batch (deduplicated) -> 0 additional alerts!
	resRawReplay := postTel(rawSkewedBatch)
	if resRawReplay.Accepted != 0 || resRawReplay.Deduplicated != 1 {
		t.Fatalf("unexpected raw replay result: %+v", resRawReplay)
	}
	if got := alerts.countByType("tamper.clock_skew"); got != 2 {
		t.Fatalf("deduplicated raw HTTP replay emitted extra alert: total=%d, want 2", got)
	}

	// 5. Accurate DeviceWallTime with future-dated OccurredAt (+3m) -> +1 alert (total 3).
	postTel(telemetry.BatchRequest{
		BatchID:        "future_event",
		DeviceWallTime: &accurateWall,
		Events: []protocol.TelemetryEnvelope{
			{EventID: "fut_1", ModuleID: "core", EventType: "tick", OccurredAt: now.Add(3 * time.Minute)},
		},
	})
	if got := alerts.countByType("tamper.clock_skew"); got != 3 {
		t.Fatalf("future-dated event (+3m) emitted total=%d alerts, want 3", got)
	}
}

type captureRealtime struct {
	mu     sync.Mutex
	events []struct {
		groupID string
		evType  string
		payload any
	}
}

func (c *captureRealtime) BroadcastGroup(gid, evType string, payload any) {
	c.mu.Lock()
	c.events = append(c.events, struct {
		groupID string
		evType  string
		payload any
	}{gid, evType, payload})
	c.mu.Unlock()
}

func (c *captureRealtime) BroadcastAdmin(evType string, payload any) {
	c.mu.Lock()
	c.events = append(c.events, struct {
		groupID string
		evType  string
		payload any
	}{"", evType, payload})
	c.mu.Unlock()
}

func (c *captureRealtime) BroadcastGroupAndAdmin(gid, evType string, payload any) {
	c.mu.Lock()
	c.events = append(c.events, struct {
		groupID string
		evType  string
		payload any
	}{gid, evType, payload})
	c.mu.Unlock()
}

func TestDynamicExtensionTelemetryDispatchAndDisabledIsolation(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	cfg := config.Default()
	cfg.AllowPublicRegistration = true
	cfg.Argon2MemoryKB = 4096

	authSvc := auth.NewService(cfg, st, nil, nil, clock)
	reg := modules.NewRegistry(st, clock)
	builtinMod := &countingMod{id: "app_usage"}
	_ = reg.Register(builtinMod)

	alerts := &captureAlerts{}
	rtSpy := &captureRealtime{}
	metrics := admin.NewMetrics()
	telSvc := telemetry.NewService(cfg, st, reg, alerts, metrics, nil, clock)
	telSvc.SetRealtime(rtSpy)

	owner, err := authSvc.Register(ctx, "dyn@example.com", "pass1234", "Dyn", "DynGrp")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_dyn", GroupID: owner.Group.ID, Code: "YUE-DYN1-01", CreatedBy: owner.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	})
	dev, _, err := st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-DYN1-01", DeviceID: "dev_dyn", DeviceName: "DynTablet", Platform: "linux",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256("ygd_dyn"), OfflineUnlockSecret: "sec", Now: now,
	})
	if err != nil {
		t.Fatalf("redeem: %v", err)
	}

	// Register one enabled and one disabled dynamic runtime extension module.
	enabledTrue := true
	enabledFalse := false
	if _, err := reg.CreateDynamicModule(ctx, owner.User.ID, modules.CreateDynamicModuleInput{
		ID:           "focus_break",
		Name:         "Focus Break",
		Version:      "1.0.0",
		Enabled:      &enabledTrue,
		Capabilities: []string{"focus_break.v1"},
		EventTypes:   []string{"break_triggered"},
	}); err != nil {
		t.Fatalf("CreateDynamicModule focus_break: %v", err)
	}
	if _, err := reg.CreateDynamicModule(ctx, owner.User.ID, modules.CreateDynamicModuleInput{
		ID:           "muted_ext",
		Name:         "Muted Extension",
		Version:      "1.0.0",
		Enabled:      &enabledFalse,
		Capabilities: []string{"muted_ext.v1"},
		EventTypes:   []string{"ping"},
	}); err != nil {
		t.Fatalf("CreateDynamicModule muted_ext: %v", err)
	}

	// Batch containing:
	// 1. Enabled dynamic extension event with explicit severity/title
	// 2. Enabled dynamic extension event with default severity/title fallback
	// 3. Disabled dynamic extension event (must emit 0 alerts/broadcasts and NOT fail co-batched builtin!)
	// 4. Co-batched built-in app_usage event
	res, err := telSvc.IngestBatch(ctx, dev.ID, owner.Group.ID, telemetry.BatchRequest{
		BatchID: "b_dyn_mixed",
		Events: []protocol.TelemetryEnvelope{
			{
				EventID:    "evt_dyn_1",
				ModuleID:   "focus_break",
				EventType:  "break_triggered",
				OccurredAt: now,
				Severity:   protocol.SeverityWarning,
				Title:      "Offline Break Reminder",
				Payload:    json.RawMessage(`{"minutes":25}`),
			},
			{
				EventID:    "evt_dyn_2",
				ModuleID:   "focus_break",
				EventType:  "break_triggered",
				OccurredAt: now,
				Payload:    json.RawMessage(`{"minutes":10}`),
			},
			{
				EventID:    "evt_dyn_disabled",
				ModuleID:   "muted_ext",
				EventType:  "ping",
				OccurredAt: now,
				Severity:   protocol.SeverityCritical,
				Title:      "Should Not Alert",
				Payload:    json.RawMessage(`{}`),
			},
			{
				EventID:    "evt_builtin_cobatched",
				ModuleID:   "app_usage",
				EventType:  "sample",
				OccurredAt: now,
				Payload:    json.RawMessage(`{"ok":true}`),
			},
		},
	})
	if err != nil {
		t.Fatalf("IngestBatch: %v", err)
	}
	if res.Accepted != 4 || res.Deduplicated != 0 {
		t.Fatalf("unexpected batch result: %+v", res)
	}
	if builtinMod.handled.Load() != 1 {
		t.Fatalf("expected co-batched builtin module handled=1, got %d", builtinMod.handled.Load())
	}

	alerts.mu.Lock()
	gotAlerts := append([]protocol.AlertEnvelope(nil), alerts.alerts...)
	alerts.mu.Unlock()
	if len(gotAlerts) != 2 {
		t.Fatalf("expected strictly 2 dynamic extension alerts (0 for disabled module), got %d: %+v", len(gotAlerts), gotAlerts)
	}
	if gotAlerts[0].ModuleID != "focus_break" || gotAlerts[0].AlertType != "focus_break.break_triggered" ||
		gotAlerts[0].Severity != protocol.SeverityWarning || gotAlerts[0].Title != "Offline Break Reminder" {
		t.Fatalf("alert[0] mismatch: %+v", gotAlerts[0])
	}
	if gotAlerts[1].Severity != protocol.SeverityInfo || gotAlerts[1].Title != "Focus Break: break_triggered" {
		t.Fatalf("alert[1] default fallback mismatch: %+v", gotAlerts[1])
	}

	rtSpy.mu.Lock()
	gotRT := append([]struct {
		groupID string
		evType  string
		payload any
	}(nil), rtSpy.events...)
	rtSpy.mu.Unlock()
	if len(gotRT) != 2 {
		t.Fatalf("expected 2 extension.event broadcasts, got %d: %+v", len(gotRT), gotRT)
	}
	for i, ev := range gotRT {
		if ev.groupID != owner.Group.ID || ev.evType != protocol.EventExtensionEvent {
			t.Fatalf("broadcast[%d] mismatch: %+v", i, ev)
		}
		p, ok := ev.payload.(protocol.ExtensionEventPayload)
		if !ok || p.ModuleID != "focus_break" {
			t.Fatalf("broadcast[%d] unexpected payload: %#v", i, ev.payload)
		}
	}
	if p0 := gotRT[0].payload.(protocol.ExtensionEventPayload); p0.Severity != protocol.SeverityWarning || p0.Title != "Offline Break Reminder" {
		t.Fatalf("broadcast[0] metadata mismatch: %+v", p0)
	}
}

