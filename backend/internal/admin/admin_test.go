package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/fallencrystal/yueguard/internal/admin"
	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

type spyInspectorRevoker struct {
	mu          sync.Mutex
	connected   bool
	activeConn  string
	revoked     []string
}

func (s *spyInspectorRevoker) ActiveConnID(string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.connected {
		return ""
	}
	return s.activeConn
}
func (s *spyInspectorRevoker) IsWSConnected(string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connected
}
func (s *spyInspectorRevoker) RevokeDevice(_ context.Context, id, _ string) error {
	if id == "unknown" {
		return protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "device not found")
	}
	s.mu.Lock()
	s.revoked = append(s.revoked, id)
	s.mu.Unlock()
	return nil
}

func TestAdminRBACOverview8StatesMetricsConcurrencyAndRevoke(t *testing.T) {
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
	cfg.AllowPublicRegistration = true
	cfg.Argon2MemoryKB = 4096
	mw := auth.NewMiddleware(st, cfg.JWTSecret, nil)
	authSvc := auth.NewService(cfg, st, nil, nil, nil)
	reg := modules.NewRegistry(st, nil)
	metrics := admin.NewMetrics()
	spy := &spyInspectorRevoker{connected: true, activeConn: "conn_live"}

	mux := http.NewServeMux()
	admin.NewHandlers(st, mw, reg, metrics, spy, spy, time.Now().UTC().Add(-5*time.Second), nil).RegisterRoutes(mux)

	admUser, _ := authSvc.Register(ctx, "root@example.com", "pass1234", "Root", "AdminGrp")
	regUser, _ := authSvc.Register(ctx, "norm@example.com", "pass1234", "Norm", "NormGrp")

	rawDevTok := "ygd_adm_dev"
	now := time.Now().UTC()
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_a", GroupID: admUser.Group.ID, Code: "YUE-ADM1-23", CreatedBy: admUser.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	})
	dev, _, _ := st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-ADM1-23", DeviceID: "dev_adm", DeviceName: "AdminDev", Platform: "linux",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawDevTok), OfflineUnlockSecret: "sec", Now: now,
	})

	call := func(method, path, tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec
	}

	// RBAC matrix on all admin endpoints: unauth 401, non-admin 403, device_token 403!
	for _, ep := range []struct{ m, p string }{
		{"GET", "/api/v1/admin/overview"},
		{"GET", "/api/v1/admin/fleet"},
		{"GET", "/api/v1/admin/audit"},
		{"GET", "/api/v1/admin/metrics"},
		{"POST", "/api/v1/admin/devices/" + dev.ID + "/revoke"},
	} {
		if r := call(ep.m, ep.p, ""); r.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s=%d, want 401", ep.m, ep.p, r.Code)
		}
		if r := call(ep.m, ep.p, regUser.AccessToken); r.Code != http.StatusForbidden {
			t.Fatalf("non-admin %s %s=%d, want 403", ep.m, ep.p, r.Code)
		}
		if r := call(ep.m, ep.p, rawDevTok); r.Code != http.StatusForbidden {
			t.Fatalf("device_token %s %s=%d, want 403", ep.m, ep.p, r.Code)
		}
	}

	// Overview MUST include ALL 8 by_state keys and support pending_unlock_requests hook!
	rOv := call("GET", "/api/v1/admin/overview", admUser.AccessToken)
	if rOv.Code != http.StatusOK {
		t.Fatalf("overview=%d body=%s", rOv.Code, rOv.Body.String())
	}
	var ov struct {
		TotalDevices          int            `json:"total_devices"`
		ByState               map[string]int `json:"by_state"`
		PendingUnlockRequests int            `json:"pending_unlock_requests"`
		UptimeSec             int64          `json:"uptime_sec"`
	}
	_ = json.Unmarshal(rOv.Body.Bytes(), &ov)
	for _, stName := range protocol.AllPresenceStates {
		if _, exists := ov.ByState[string(stName)]; !exists {
			t.Fatalf("overview by_state missing key %q", stName)
		}
	}
	if ov.TotalDevices != 1 || ov.PendingUnlockRequests != 0 || ov.UptimeSec < 5 {
		t.Fatalf("unexpected overview: %+v", ov)
	}
	reg.RegisterOverviewHook("pending_unlock_requests", func(context.Context) (int, error) { return 4, nil })
	rOv2 := call("GET", "/api/v1/admin/overview", admUser.AccessToken)
	_ = json.Unmarshal(rOv2.Body.Bytes(), &ov)
	if ov.PendingUnlockRequests != 4 {
		t.Fatalf("expected hook pending_unlock_requests=4, got %d", ov.PendingUnlockRequests)
	}

	// Concurrent atomic metrics updates under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			metrics.IncActiveWSDevices()
			metrics.IncTelemetryBatches()
			metrics.AddEventsIngested(5)
			metrics.AddEventsDeduplicated(2)
			metrics.IncStandbyTransitions()
			metrics.IncPolicy304Hits()
			metrics.RecordKillDetection(100)
			_ = metrics.Snapshot()
		}()
	}
	wg.Wait()
	rMet := call("GET", "/api/v1/admin/metrics", admUser.AccessToken)
	var snap admin.MetricsSnapshot
	_ = json.Unmarshal(rMet.Body.Bytes(), &snap)
	if snap.KillDetections != 8 || snap.AvgKillDetectionMs != 100 || snap.Policy304Hits != 8 || snap.TotalEventsIngested != 40 {
		t.Fatalf("unexpected metrics snapshot: %+v", snap)
	}

	// Fleet: when inspector reports disconnected, active_conn_id MUST be "" even if DB still has a stale value!
	_ = st.UpdatePresenceState(ctx, store.DevicePresenceState{
		DeviceID:          dev.ID,
		PresenceState:     protocol.StateStandby,
		ActiveConnID:      "stale_db_conn",
		LastStateChangeAt: now,
	})
	spy.mu.Lock()
	spy.connected = false
	spy.mu.Unlock()
	rFleet := call("GET", "/api/v1/admin/fleet", admUser.AccessToken)
	if rFleet.Code != http.StatusOK {
		t.Fatalf("fleet=%d", rFleet.Code)
	}
	var fleetResp struct {
		Devices []protocol.FleetDeviceInspectorItem `json:"devices"`
	}
	_ = json.Unmarshal(rFleet.Body.Bytes(), &fleetResp)
	if len(fleetResp.Devices) != 1 || fleetResp.Devices[0].WSConnected || fleetResp.Devices[0].ActiveConnID != "" {
		t.Fatalf("expected ws_connected=false and empty active_conn_id, got %+v", fleetResp.Devices)
	}

	if r := call("GET", "/api/v1/admin/audit?severity=critical", admUser.AccessToken); r.Code != http.StatusOK {
		t.Fatalf("audit=%d", r.Code)
	}
	if r := call("POST", "/api/v1/admin/devices/unknown/revoke", admUser.AccessToken); r.Code != http.StatusNotFound {
		t.Fatalf("revoke unknown=%d, want 404", r.Code)
	}
	if r := call("POST", "/api/v1/admin/devices/"+dev.ID+"/revoke", admUser.AccessToken); r.Code != http.StatusOK {
		t.Fatalf("revoke known=%d", r.Code)
	}
}
