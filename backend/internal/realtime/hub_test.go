package realtime_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/fallencrystal/yueguard/internal/admin"
	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/realtime"
	"github.com/fallencrystal/yueguard/internal/store"
)

type stubSnap struct{}

func (stubSnap) GetGroupSnapshot(context.Context, string) (protocol.SnapshotPayload, error) {
	return protocol.SnapshotPayload{Devices: []protocol.DeviceSummary{}, UnacknowledgedAlerts: 2}, nil
}
func (stubSnap) GetAdminSnapshot(context.Context) (protocol.SnapshotPayload, error) {
	return protocol.SnapshotPayload{Devices: []protocol.DeviceSummary{}, UnacknowledgedAlerts: 5}, nil
}

func dialWS(t *testing.T, url string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(url, "http")
	return websocket.DefaultDialer.Dial(wsURL, nil)
}

func TestRealtimeTenantIsolationSSEAndAdminRBAC(t *testing.T) {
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
	metrics := admin.NewMetrics()
	hub := realtime.NewHub(stubSnap{}, metrics, nil,
		realtime.WithSSEKeepalive(120*time.Millisecond),
		realtime.WithWSPingPeriod(5*time.Second),
		realtime.WithSubBufferSize(8),
	)
	defer hub.Close()

	mux := http.NewServeMux()
	realtime.NewHandlers(hub, mw).RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	famA, _ := authSvc.Register(ctx, "admin@example.com", "pass1234", "AdminA", "GroupA") // is_admin=true
	famB, _ := authSvc.Register(ctx, "userb@example.com", "pass1234", "UserB", "GroupB")  // is_admin=false

	rawDevTok := "ygd_rt_dev_tok"
	now := time.Now().UTC()
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_rt", GroupID: famA.Group.ID, Code: "YUE-RT12-34", CreatedBy: famA.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	})
	_, _, _ = st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-RT12-34", DeviceID: "dev_rt", DeviceName: "Phone", Platform: "android",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawDevTok), OfflineUnlockSecret: "sec", Now: now,
	})

	// RBAC checks before upgrade:
	// Unauthenticated -> 401
	if _, resp, err := dialWS(t, ts.URL+"/api/v1/ws/guardian"); err == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth /ws/guardian expected 401, got err=%v resp=%v", err, resp)
	}
	if _, resp, err := dialWS(t, ts.URL+"/api/v1/ws/admin"); err == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth /ws/admin expected 401, got err=%v resp=%v", err, resp)
	}
	// Non-admin Guardian on /ws/admin -> 403
	if _, resp, err := dialWS(t, ts.URL+"/api/v1/ws/admin?token="+famB.AccessToken); err == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin /ws/admin expected 403, got err=%v resp=%v", err, resp)
	}
	// device_token on /ws/guardian and /ws/admin -> 403
	if _, resp, err := dialWS(t, ts.URL+"/api/v1/ws/guardian?token="+rawDevTok); err == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("device_token /ws/guardian expected 403, got err=%v resp=%v", err, resp)
	}
	if _, resp, err := dialWS(t, ts.URL+"/api/v1/ws/admin?token="+rawDevTok); err == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("device_token /ws/admin expected 403, got err=%v resp=%v", err, resp)
	}
	// Cross-group ?group_id -> 403
	if _, resp, err := dialWS(t, ts.URL+"/api/v1/ws/guardian?token="+famB.AccessToken+"&group_id="+famA.Group.ID); err == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-group /ws/guardian expected 403, got err=%v resp=%v", err, resp)
	}

	// Connect Guardian A WS, Guardian B WS, and Admin WS -> all receive immediate snapshot!
	wsA, _, err := dialWS(t, ts.URL+"/api/v1/ws/guardian?token="+famA.AccessToken)
	if err != nil {
		t.Fatalf("dial wsA: %v", err)
	}
	defer wsA.Close()
	wsB, _, err := dialWS(t, ts.URL+"/api/v1/ws/guardian?token="+famB.AccessToken)
	if err != nil {
		t.Fatalf("dial wsB: %v", err)
	}
	defer wsB.Close()
	wsAdmin, _, err := dialWS(t, ts.URL+"/api/v1/ws/admin?token="+famA.AccessToken)
	if err != nil {
		t.Fatalf("dial wsAdmin: %v", err)
	}
	defer wsAdmin.Close()

	readEv := func(c *websocket.Conn, timeout time.Duration) (protocol.RealtimeEvent, error) {
		_ = c.SetReadDeadline(time.Now().Add(timeout))
		_, raw, err := c.ReadMessage()
		if err != nil {
			return protocol.RealtimeEvent{}, err
		}
		var ev protocol.RealtimeEvent
		err = json.Unmarshal(raw, &ev)
		return ev, err
	}

	for name, c := range map[string]*websocket.Conn{"A": wsA, "B": wsB, "Admin": wsAdmin} {
		ev, err := readEv(c, time.Second)
		if err != nil || ev.Type != protocol.EventSnapshot {
			t.Fatalf("%s expected snapshot first, got ev=%+v err=%v", name, ev, err)
		}
	}

	// Strict tenant isolation: BroadcastGroupAndAdmin(famA) reaches A & Admin, NEVER B!
	hub.BroadcastGroupAndAdmin(famA.Group.ID, protocol.EventAlertCreated, map[string]string{"secret": "famA_only"})
	evA, err := readEv(wsA, time.Second)
	if err != nil || evA.Type != protocol.EventAlertCreated {
		t.Fatalf("wsA expected alert.created, got ev=%+v err=%v", evA, err)
	}
	evAdm, err := readEv(wsAdmin, time.Second)
	if err != nil || evAdm.Type != protocol.EventAlertCreated {
		t.Fatalf("wsAdmin expected alert.created, got ev=%+v err=%v", evAdm, err)
	}
	if _, err := readEv(wsB, 120*time.Millisecond); err == nil {
		t.Fatalf("TENANT LEAK: wsB received event destined for famA!")
	}

	// SSE Guardian stream: Content-Type text/event-stream, immediate snapshot, live event, and keepalive!
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, "GET", ts.URL+"/api/v1/stream/guardian?token="+famA.AccessToken, nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /stream/guardian: %v", err)
	}
	defer sseResp.Body.Close()
	if ct := sseResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("SSE Content-Type=%q, want text/event-stream", ct)
	}

	reader := bufio.NewReader(sseResp.Body)
	line1, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(line1) != "event: snapshot" {
		t.Fatalf("expected 'event: snapshot', got %q err=%v", line1, err)
	}
	line2, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(line2, "data: ") {
		t.Fatalf("expected 'data: ...', got %q err=%v", line2, err)
	}
	_, _ = reader.ReadString('\n') // blank separator

	// Trigger live event over SSE.
	hub.BroadcastGroup(famA.Group.ID, protocol.EventUsageUpdated, protocol.UsageUpdatedPayload{DeviceID: "d1", Date: "2026-12-18", TotalUsageSec: 120})
	seenUsage := false
	seenKeepalive := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (!seenUsage || !seenKeepalive) {
		ln, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("SSE read error: %v", err)
		}
		if strings.TrimSpace(ln) == "event: usage.updated" {
			seenUsage = true
		}
		if strings.TrimSpace(ln) == ": keepalive" {
			seenKeepalive = true
		}
	}
	if !seenUsage || !seenKeepalive {
		t.Fatalf("SSE missing live event (%v) or keepalive (%v)", seenUsage, seenKeepalive)
	}
	sseCancel()

	// Concurrent slow-consumer & broadcaster stress under -race.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				hub.BroadcastGroupAndAdmin(famA.Group.ID, protocol.EventExtensionEvent, map[string]int{"i": idx, "j": j})
			}
		}(i)
	}
	wg.Wait()
}

func TestRealtimeRejectsWhitespacePaddedQueryTokens(t *testing.T) {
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
	metrics := admin.NewMetrics()
	hub := realtime.NewHub(stubSnap{}, metrics, nil)
	defer hub.Close()

	mux := http.NewServeMux()
	realtime.NewHandlers(hub, mw).RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	adminUser, err := authSvc.Register(ctx, "rtws@example.com", "pass1234", "RTWS", "RTWSGrp")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	tok := adminUser.AccessToken

	badSuffixes := []string{
		"%20" + tok + "%20",
		"+" + tok + "+",
		"%09" + tok,
		tok + "%0A",
		tok + "%0D",
		tok + "&token=" + tok,
	}

	for _, rawQueryTok := range badSuffixes {
		// Guardian WS
		if c, resp, err := dialWS(t, ts.URL+"/api/v1/ws/guardian?token="+rawQueryTok); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("WS /ws/guardian?token=%s expected 401, got err=%v resp=%v", rawQueryTok, err, resp)
		}
		// Admin WS
		if c, resp, err := dialWS(t, ts.URL+"/api/v1/ws/admin?token="+rawQueryTok); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("WS /ws/admin?token=%s expected 401, got err=%v resp=%v", rawQueryTok, err, resp)
		}
		// Guardian SSE
		resp, err := http.Get(ts.URL + "/api/v1/stream/guardian?token=" + rawQueryTok)
		if err != nil {
			t.Fatalf("GET /stream/guardian: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("SSE /stream/guardian?token=%s expected 401, got %d", rawQueryTok, resp.StatusCode)
		}
	}
}

