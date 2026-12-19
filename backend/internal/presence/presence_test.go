package presence_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/policy"
	"github.com/fallencrystal/yueguard/internal/presence"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/realtime"
	"github.com/fallencrystal/yueguard/internal/store"
	"github.com/fallencrystal/yueguard/internal/telemetry"
)

type presenceEnv struct {
	ts       *httptest.Server
	store    store.Store
	reg      *modules.Registry
	authSvc  *auth.Service
	polSvc   *policy.Service
	mgr      *presence.Manager
	metrics  *admin.Metrics
	alerts   *modules.CompositeAlertDispatcher
	hub      *realtime.Hub
	owner    *auth.AuthResponse
	devID    string
	devToken string
}

func setupPresenceEnv(t *testing.T, graceDur, hbTimeout time.Duration) *presenceEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	cfg := config.Default()
	cfg.AllowPublicRegistration = true
	cfg.Argon2MemoryKB = 4096
	cfg.HeartbeatIntervalSec = 1
	cfg.HeartbeatTimeoutSec = 3
	cfg.GraceWindowSec = 1

	metrics := admin.NewMetrics()
	mw := auth.NewMiddleware(st, cfg.JWTSecret, nil)
	reg := modules.NewRegistry(st, nil)
	hub := realtime.NewHub(nil, metrics, nil)
	alerts := modules.NewCompositeAlertDispatcher(st, hub, "", nil, nil)
	polSvc := policy.NewService(st, reg, nil, metrics, nil)
	authSvc := auth.NewService(cfg, st, alerts, polSvc, nil)
	telSvc := telemetry.NewService(cfg, st, reg, alerts, metrics, nil, nil)
	mgr := presence.NewManager(
		cfg, st, reg, polSvc, telSvc, alerts, hub, metrics, nil, nil,
		presence.WithGraceDuration(graceDur),
		presence.WithHeartbeatTimeout(hbTimeout),
	)
	polSvc.SetPusher(mgr)

	mux := http.NewServeMux()
	auth.NewHandlers(authSvc, mw).RegisterRoutes(mux)
	policy.NewHandlers(polSvc, mw).RegisterRoutes(mux)
	presence.NewHandlers(mgr, mw, authSvc).RegisterRoutes(mux)
	modules.NewAlertHandlers(st, mw, hub, nil).RegisterRoutes(mux)

	ts := httptest.NewServer(mux)
	t.Cleanup(func() {
		mgr.Shutdown()
		hub.Close()
		alerts.Close()
		ts.Close()
		_ = st.Close()
	})

	owner, err := authSvc.Register(ctx, "fsm@example.com", "pass1234", "Owner", "FamFSM")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	rawTok := "ygd_fsm_device_token"
	now := time.Now().UTC()
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_fsm", GroupID: owner.Group.ID, Code: "YUE-FSM1-23", CreatedBy: owner.User.ID,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	})
	dev, _, err := st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-FSM1-23", DeviceID: "dev_fsm", DeviceName: "GuardedPhone", Platform: "android",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawTok), OfflineUnlockSecret: "sec", Now: now,
	})
	if err != nil {
		t.Fatalf("RedeemPairingToken: %v", err)
	}

	return &presenceEnv{
		ts:       ts,
		store:    st,
		reg:      reg,
		authSvc:  authSvc,
		polSvc:   polSvc,
		mgr:      mgr,
		metrics:  metrics,
		alerts:   alerts,
		hub:      hub,
		owner:    owner,
		devID:    dev.ID,
		devToken: rawTok,
	}
}

func (e *presenceEnv) dialDevice(t *testing.T, tok string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(e.ts.URL, "http") + "/api/v1/ws/device?token=" + tok
	return websocket.DefaultDialer.Dial(wsURL, nil)
}

func (e *presenceEnv) sendHello(t *testing.T, c *websocket.Conn, msg protocol.HelloMessage) protocol.HelloAckMessage {
	t.Helper()
	msg.Type = protocol.MsgTypeHello
	if err := c.WriteJSON(msg); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var ack protocol.HelloAckMessage
	if err := c.ReadJSON(&ack); err != nil {
		t.Fatalf("read hello_ack: %v", err)
	}
	if ack.Type != protocol.MsgTypeHelloAck {
		t.Fatalf("expected hello_ack, got %q", ack.Type)
	}
	return ack
}

func (e *presenceEnv) stateOf(t *testing.T) protocol.PresenceState {
	t.Helper()
	st, err := e.store.GetPresenceState(context.Background(), e.devID)
	if err != nil {
		t.Fatalf("GetPresenceState: %v", err)
	}
	return st.PresenceState
}

func (e *presenceEnv) waitForState(t *testing.T, want protocol.PresenceState, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if e.stateOf(t) == want {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for state %s, current=%s", want, e.stateOf(t))
}

func (e *presenceEnv) postJSON(t *testing.T, path, tok string, body any) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest("POST", e.ts.URL+path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	return resp
}

func TestStandbyZeroAlertZeroPushAndWakePolicyDelivery(t *testing.T) {
	env := setupPresenceEnv(t, 120*time.Millisecond, 150*time.Millisecond)
	ctx := context.Background()

	c, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	ack := env.sendHello(t, c, protocol.HelloMessage{ConnectionID: "c1", PolicyVersion: 1})
	if !ack.PolicyUpToDate || ack.PolicyBundle != nil {
		t.Fatalf("expected up-to-date initial policy")
	}
	if env.stateOf(t) != protocol.StateActive {
		t.Fatalf("expected ACTIVE")
	}

	// Send STANDBY transition -> expect standby_ack, close with 4001!
	if err := c.WriteJSON(protocol.StateTransitionMessage{
		Type: protocol.MsgTypeStateTransition, StateSeq: 1, ToState: protocol.StateStandby, Reason: "screen_off",
	}); err != nil {
		t.Fatalf("write standby: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	var sAck protocol.StandbyAckMessage
	if err := c.ReadJSON(&sAck); err != nil || sAck.Type != protocol.MsgTypeStandbyAck {
		t.Fatalf("expected standby_ack, got %+v err=%v", sAck, err)
	}
	_ = c.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(protocol.CloseStandbyQuiesce, protocol.CloseReasonStandbyQuiesce))
	_ = c.Close()

	// Sleep > 2x heartbeat timeout AND edit policy during standby -> ZERO push, ZERO kill/timeout alerts!
	if _, err := env.reg.CreateDynamicModule(ctx, env.owner.User.ID, modules.CreateDynamicModuleInput{
		ID:      "custom_mod",
		Name:    "Custom Standby Module",
		Version: "1.0.0",
	}); err != nil {
		t.Fatalf("CreateDynamicModule custom_mod: %v", err)
	}
	if _, _, err := env.polSvc.CreateRule(ctx, env.devID, policy.CreateRuleInput{
		ModuleID: "custom_mod", RuleType: "limit", Payload: json.RawMessage(`{"sec":60}`),
	}, store.ConcurrencyCheck{}); err != nil {
		t.Fatalf("CreateRule during standby: %v", err)
	}
	if pushed := env.mgr.PushToDevice(env.devID, map[string]string{"type": "noop"}); pushed {
		t.Fatalf("PushToDevice MUST return false in STANDBY")
	}
	time.Sleep(400 * time.Millisecond)

	if env.stateOf(t) != protocol.StateStandby {
		t.Fatalf("expected state to remain STANDBY, got %s", env.stateOf(t))
	}
	alerts, _, _ := env.store.ListGroupAlerts(ctx, store.AlertFilter{GroupID: env.owner.Group.ID})
	if len(alerts) != 0 {
		t.Fatalf("expected 0 alerts during STANDBY, got %+v", alerts)
	}
	if env.metrics.Snapshot().StandbyTransitions != 1 {
		t.Fatalf("expected standby_transitions=1, got %d", env.metrics.Snapshot().StandbyTransitions)
	}

	// Wake up with old policy_version=1 -> hello_ack MUST deliver updated policy_version=2 inline!
	c2, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial wake: %v", err)
	}
	defer c2.Close()
	ack2 := env.sendHello(t, c2, protocol.HelloMessage{ConnectionID: "c2", PolicyVersion: 1})
	if ack2.PolicyUpToDate || ack2.PolicyBundle == nil || ack2.PolicyBundle.PolicyVersion != 2 {
		t.Fatalf("expected policy_version=2 inline on wake, got upToDate=%v bundle=%+v", ack2.PolicyUpToDate, ack2.PolicyBundle)
	}
}

func TestConnectionIDFencingRaceStress(t *testing.T) {
	env := setupPresenceEnv(t, 80*time.Millisecond, 2*time.Second)
	ctx := context.Background()

	cCur, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial initial: %v", err)
	}
	env.sendHello(t, cCur, protocol.HelloMessage{ConnectionID: "conn_0", PolicyVersion: 1})

	// Rapidly supersede connection 25 times under -race while closing old sockets concurrently!
	for i := 1; i <= 25; i++ {
		cNext, _, err := env.dialDevice(t, env.devToken)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		old := cCur
		go func() {
			defer wg.Done()
			_ = old.SetReadDeadline(time.Now().Add(time.Second))
			_, _, readErr := old.ReadMessage()
			if ce, ok := readErr.(*websocket.CloseError); ok {
				if ce.Code != protocol.CloseSupersededConn {
					t.Errorf("expected 4002 superseded close code, got %d", ce.Code)
				}
			}
			_ = old.Close()
		}()
		env.sendHello(t, cNext, protocol.HelloMessage{ConnectionID: fmt.Sprintf("conn_%d", i), PolicyVersion: 1})
		wg.Wait()
		cCur = cNext
	}
	defer cCur.Close()

	// Wait past grace window -> device MUST remain ACTIVE on conn_25 with ZERO kill alerts!
	time.Sleep(200 * time.Millisecond)
	if env.stateOf(t) != protocol.StateActive || env.mgr.ActiveConnID(env.devID) != "conn_25" {
		t.Fatalf("expected ACTIVE/conn_25, got %s / %s", env.stateOf(t), env.mgr.ActiveConnID(env.devID))
	}
	alerts, _, _ := env.store.ListGroupAlerts(ctx, store.AlertFilter{GroupID: env.owner.Group.ID})
	if len(alerts) != 0 {
		t.Fatalf("connection_id fencing failed: emitted %d false alerts: %+v", len(alerts), alerts)
	}
}

func TestGraceReconnectKillSkipGraceHeartbeatTimeoutPermissionsAndPauseUnpair(t *testing.T) {
	env := setupPresenceEnv(t, 150*time.Millisecond, 450*time.Millisecond)
	ctx := context.Background()

	// 1. Abrupt drop + reconnect WITHIN grace window -> 0 kill alerts!
	c1, _, _ := env.dialDevice(t, env.devToken)
	env.sendHello(t, c1, protocol.HelloMessage{ConnectionID: "g1", PolicyVersion: 1})
	_ = c1.Close()
	env.waitForState(t, protocol.StateDisconnectGrace, time.Second)

	c2, _, _ := env.dialDevice(t, env.devToken)
	env.sendHello(t, c2, protocol.HelloMessage{ConnectionID: "g2", PolicyVersion: 1})
	env.waitForState(t, protocol.StateActive, time.Second)
	// Wait past original 150ms grace window (but well within 450ms heartbeat timeout) to prove cancelled grace timer fires 0 alerts.
	time.Sleep(210 * time.Millisecond)
	// Keep c2 alive with a ping!
	_ = c2.WriteJSON(protocol.PingMessage{Type: protocol.MsgTypePing, Seq: 1})
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	var pong protocol.PongMessage
	if err := c2.ReadJSON(&pong); err != nil || pong.Type != protocol.MsgTypePong || pong.Seq != 1 {
		t.Fatalf("expected pong seq=1, got %+v err=%v", pong, err)
	}
	if env.metrics.Snapshot().KillDetections != 0 {
		t.Fatalf("expected 0 kill detections after grace reconnect")
	}

	// 2. Abrupt drop WITHOUT reconnect -> INTERRUPTED_KILLED + interruption log + recovery with last_exit_info!
	_ = c2.Close()
	env.waitForState(t, protocol.StateInterruptedKilled, time.Second)
	if env.metrics.Snapshot().KillDetections != 1 {
		t.Fatalf("expected kill_detections=1, got %d", env.metrics.Snapshot().KillDetections)
	}
	c3, _, _ := env.dialDevice(t, env.devToken)
	env.sendHello(t, c3, protocol.HelloMessage{
		ConnectionID: "g3", PolicyVersion: 1,
		LastExitInfo: &protocol.LastExitInfo{Reason: "REASON_USER_REQUESTED", Description: "Force stopped"},
	})
	env.waitForState(t, protocol.StateActive, time.Second)
	ints, _ := env.store.ListDeviceInterruptions(ctx, env.devID, 10)
	if len(ints) == 0 || ints[0].RecoveredAt == nil || ints[0].DowntimeMs == nil || ints[0].LastExitInfo == nil || ints[0].LastExitInfo.Reason != "REASON_USER_REQUESTED" {
		t.Fatalf("expected closed interruption log with last_exit_info, got %+v", ints)
	}

	// 3. Permission revocation & recovery + stale state_seq + malformed JSON resilience!
	_ = c3.WriteMessage(websocket.TextMessage, []byte("{malformed_json"))
	_ = c3.SetReadDeadline(time.Now().Add(time.Second))
	var wsErr protocol.WSErrorMessage
	if err := c3.ReadJSON(&wsErr); err != nil || wsErr.Type != protocol.MsgTypeWSError {
		t.Fatalf("expected ws error frame on malformed json, got %+v err=%v", wsErr, err)
	}
	_ = c3.WriteJSON(protocol.StateTransitionMessage{
		Type: protocol.MsgTypeStateTransition, StateSeq: 5, ToState: protocol.StatePermissionRevoked, MissingPermissions: []string{"accessibility"},
	})
	env.waitForState(t, protocol.StatePermissionRevoked, time.Second)
	// Stale state_seq=4 MUST be ignored!
	_ = c3.WriteJSON(protocol.StateTransitionMessage{
		Type: protocol.MsgTypeStateTransition, StateSeq: 4, ToState: protocol.StateActive,
	})
	time.Sleep(40 * time.Millisecond)
	if env.stateOf(t) != protocol.StatePermissionRevoked {
		t.Fatalf("stale state_seq=4 should be ignored, got %s", env.stateOf(t))
	}
	// Valid state_seq=6 restores ACTIVE!
	_ = c3.WriteJSON(protocol.StateTransitionMessage{
		Type: protocol.MsgTypeStateTransition, StateSeq: 6, ToState: protocol.StateActive,
	})
	env.waitForState(t, protocol.StateActive, time.Second)

	// 4. 0-second skip-grace client_terminating (must transition strictly faster than graceDuration=150ms!).
	startTerm := time.Now()
	_ = c3.WriteJSON(protocol.ClientTerminatingMessage{Type: protocol.MsgTypeClientTerminating, Reason: "task_removed"})
	env.waitForState(t, protocol.StateInterruptedKilled, 140*time.Millisecond)
	if time.Since(startTerm) >= 140*time.Millisecond {
		t.Fatalf("client_terminating did not skip grace window: elapsed %v", time.Since(startTerm))
	}
	_ = c3.Close()

	// 5. Heartbeat timeout (silent client / SIGSTOP) -> OFFLINE_TIMEOUT!
	c4, _, _ := env.dialDevice(t, env.devToken)
	env.sendHello(t, c4, protocol.HelloMessage{ConnectionID: "g4", PolicyVersion: 1})
	env.waitForState(t, protocol.StateOfflineTimeout, time.Second)
	_ = c4.Close()

	// 6. Pause (4005) & double pause/resume idempotency!
	c5, _, _ := env.dialDevice(t, env.devToken)
	env.sendHello(t, c5, protocol.HelloMessage{ConnectionID: "g5", PolicyVersion: 1})
	respPause := env.postJSON(t, "/api/v1/devices/"+env.devID+"/pause", env.owner.AccessToken, map[string]any{"duration_sec": 60, "reason": "bedtime break"})
	_ = respPause.Body.Close()
	if respPause.StatusCode != http.StatusOK || env.stateOf(t) != protocol.StatePaused {
		t.Fatalf("pause failed status=%d state=%s", respPause.StatusCode, env.stateOf(t))
	}
	// Expect control_command(pause) then WS close 4005!
	_ = c5.SetReadDeadline(time.Now().Add(time.Second))
	var ctrl protocol.ControlCommandMessage
	if err := c5.ReadJSON(&ctrl); err != nil || ctrl.CommandType != "pause" {
		t.Fatalf("expected control_command(pause), got %+v err=%v", ctrl, err)
	}
	_, _, closeErr := c5.ReadMessage()
	if ce, ok := closeErr.(*websocket.CloseError); !ok || ce.Code != protocol.CloseMonitoringPaused {
		t.Fatalf("expected WS close 4005, got %v", closeErr)
	}
	_ = c5.Close()

	// Double pause + double resume idempotent
	if r := env.postJSON(t, "/api/v1/devices/"+env.devID+"/pause", env.owner.AccessToken, map[string]any{"duration_sec": 60}); r.StatusCode != http.StatusOK {
		t.Fatalf("double pause status=%d", r.StatusCode)
	}
	if r := env.postJSON(t, "/api/v1/devices/"+env.devID+"/resume", env.owner.AccessToken, nil); r.StatusCode != http.StatusOK {
		t.Fatalf("resume #1 status=%d", r.StatusCode)
	}
	if r := env.postJSON(t, "/api/v1/devices/"+env.devID+"/resume", env.owner.AccessToken, nil); r.StatusCode != http.StatusOK {
		t.Fatalf("resume #2 idempotent status=%d", r.StatusCode)
	}

	// 7. Device-initiated /unpair requires valid PIN (3-strike lockout -> 429, valid PIN -> 200 + 4003 + token revoked)!
	_, _ = env.authSvc.SetProtectionPIN(ctx, env.owner.Group.ID, "884422")
	c6, _, _ := env.dialDevice(t, env.devToken)
	env.sendHello(t, c6, protocol.HelloMessage{ConnectionID: "g6", PolicyVersion: 1})

	// Missing PIN from device_token -> 403 PIN_REQUIRED
	if r := env.postJSON(t, "/api/v1/devices/"+env.devID+"/unpair", env.devToken, map[string]any{}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("device unpair without PIN=%d, want 403", r.StatusCode)
	}
	// Wrong PIN -> 401
	if r := env.postJSON(t, "/api/v1/devices/"+env.devID+"/unpair", env.devToken, map[string]any{"pin": "111111"}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("device unpair wrong PIN=%d, want 401", r.StatusCode)
	}
	// Valid PIN -> 200 UNPAIRED, closes WS 4003, revokes token!
	if r := env.postJSON(t, "/api/v1/devices/"+env.devID+"/unpair", env.devToken, map[string]any{"pin": "884422"}); r.StatusCode != http.StatusOK {
		t.Fatalf("device unpair valid PIN=%d, want 200", r.StatusCode)
	}
	_ = c6.SetReadDeadline(time.Now().Add(time.Second))
	_, _, unpairCloseErr := c6.ReadMessage()
	if ce, ok := unpairCloseErr.(*websocket.CloseError); !ok || ce.Code != protocol.CloseDeviceUnpaired {
		t.Fatalf("expected WS close 4003 on unpair, got %v", unpairCloseErr)
	}
	_ = c6.Close()

	// Re-dialing with revoked device_token MUST return HTTP 401!
	if _, resp, err := env.dialDevice(t, env.devToken); err == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked device token WS dial, got err=%v resp=%v", err, resp)
	}
}

func TestPausedReconnectDeterministicallyReceivesCloseCode4005(t *testing.T) {
	env := setupPresenceEnv(t, 150*time.Millisecond, 2*time.Second)

	// Put device into PAUSED state.
	resp := env.postJSON(t, "/api/v1/devices/"+env.devID+"/pause", env.owner.AccessToken, map[string]any{
		"duration_sec": 300,
		"reason":       "study_time",
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || env.stateOf(t) != protocol.StatePaused {
		t.Fatalf("pause failed: status=%d state=%s", resp.StatusCode, env.stateOf(t))
	}

	// Reconnect and send hello 5 consecutive times; EVERY attempt MUST deterministically receive 4005 MONITORING_PAUSED.
	for i := 1; i <= 5; i++ {
		c, _, err := env.dialDevice(t, env.devToken)
		if err != nil {
			t.Fatalf("attempt %d dial: %v", i, err)
		}
		if err := c.WriteJSON(protocol.HelloMessage{
			Type:          protocol.MsgTypeHello,
			ConnectionID:  fmt.Sprintf("paused_attempt_%d", i),
			PolicyVersion: 1,
		}); err != nil {
			_ = c.Close()
			t.Fatalf("attempt %d write hello: %v", i, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _, readErr := c.ReadMessage()
		_ = c.Close()

		ce, ok := readErr.(*websocket.CloseError)
		if !ok {
			t.Fatalf("attempt %d: expected *websocket.CloseError(4005), got %T: %v", i, readErr, readErr)
		}
		if ce.Code != protocol.CloseMonitoringPaused {
			t.Fatalf("attempt %d: expected close code %d, got %d (text=%q)", i, protocol.CloseMonitoringPaused, ce.Code, ce.Text)
		}
		if ce.Text != protocol.CloseReasonMonitoringPaused {
			t.Fatalf("attempt %d: expected close reason %q, got %q", i, protocol.CloseReasonMonitoringPaused, ce.Text)
		}
	}
	if env.stateOf(t) != protocol.StatePaused {
		t.Fatalf("expected device to remain PAUSED, got %s", env.stateOf(t))
	}
}

func TestDuplicateConnectionIDFencingPreservesActiveSession(t *testing.T) {
	env := setupPresenceEnv(t, 120*time.Millisecond, 2*time.Second)
	ctx := context.Background()

	const reusedConnID = "REUSED-CONN-ID"

	cA, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial A: %v", err)
	}
	env.sendHello(t, cA, protocol.HelloMessage{ConnectionID: reusedConnID, PolicyVersion: 1})

	// Conn B connects reusing the EXACT same connection_id string as Conn A.
	cB, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial B: %v", err)
	}
	defer cB.Close()

	closeCodeCh := make(chan int, 1)
	go func() {
		_ = cA.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _, readErr := cA.ReadMessage()
		_ = cA.Close()
		if ce, ok := readErr.(*websocket.CloseError); ok {
			closeCodeCh <- ce.Code
		} else {
			closeCodeCh <- -1
		}
	}()

	env.sendHello(t, cB, protocol.HelloMessage{ConnectionID: reusedConnID, PolicyVersion: 1})

	select {
	case code := <-closeCodeCh:
		if code != protocol.CloseSupersededConn {
			t.Fatalf("Conn A expected close code %d, got %d", protocol.CloseSupersededConn, code)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for Conn A to close with 4002")
	}

	// Wait past graceDuration so any erroneous disconnect handling would have fired INTERRUPTED_KILLED.
	time.Sleep(240 * time.Millisecond)

	// Conn B MUST still be ACTIVE and receive pong on ping!
	if err := cB.WriteJSON(protocol.PingMessage{Type: protocol.MsgTypePing, Seq: 42}); err != nil {
		t.Fatalf("Conn B write ping: %v", err)
	}
	_ = cB.SetReadDeadline(time.Now().Add(time.Second))
	var pong protocol.PongMessage
	if err := cB.ReadJSON(&pong); err != nil || pong.Type != protocol.MsgTypePong || pong.Seq != 42 {
		t.Fatalf("Conn B expected pong seq=42, got %+v err=%v", pong, err)
	}
	if env.stateOf(t) != protocol.StateActive {
		t.Fatalf("expected device ACTIVE, got %s", env.stateOf(t))
	}
	if !env.mgr.IsWSConnected(env.devID) || env.mgr.ActiveConnID(env.devID) != reusedConnID {
		t.Fatalf("expected live WS with connID=%q, got connected=%v connID=%q", reusedConnID, env.mgr.IsWSConnected(env.devID), env.mgr.ActiveConnID(env.devID))
	}

	alerts, _, _ := env.store.ListGroupAlerts(ctx, store.AlertFilter{GroupID: env.owner.Group.ID})
	if len(alerts) != 0 {
		t.Fatalf("expected 0 alerts after duplicate connection_id supersede, got %+v", alerts)
	}
	ints, _ := env.store.ListDeviceInterruptions(ctx, env.devID, 10)
	if len(ints) != 0 {
		t.Fatalf("expected 0 interruption logs after duplicate connection_id supersede, got %+v", ints)
	}
}

func TestResumeGuardsNonPausedStatesNegativeStateSeqAndStandbyConnCleanup(t *testing.T) {
	env := setupPresenceEnv(t, 150*time.Millisecond, 2*time.Second)
	ctx := context.Background()

	c1, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	env.sendHello(t, c1, protocol.HelloMessage{ConnectionID: "seq_conn", PolicyVersion: 1})

	// 1. Negative initial state_seq must be rejected with INVALID_FRAME and leave state ACTIVE.
	if err := c1.WriteJSON(protocol.StateTransitionMessage{
		Type: protocol.MsgTypeStateTransition, StateSeq: -5, ToState: protocol.StateStandby, Reason: "bad",
	}); err != nil {
		t.Fatalf("write negative seq: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	var wsErr protocol.WSErrorMessage
	if err := c1.ReadJSON(&wsErr); err != nil || wsErr.Type != protocol.MsgTypeWSError || wsErr.Code != "INVALID_FRAME" {
		t.Fatalf("expected INVALID_FRAME for negative state_seq, got %+v err=%v", wsErr, err)
	}
	if env.stateOf(t) != protocol.StateActive {
		t.Fatalf("state should remain ACTIVE after negative state_seq, got %s", env.stateOf(t))
	}

	// 2. Clean STANDBY transition + WS close clears active_conn_id in DB and memory.
	if err := c1.WriteJSON(protocol.StateTransitionMessage{
		Type: protocol.MsgTypeStateTransition, StateSeq: 1, ToState: protocol.StateStandby, Reason: "screen_off",
	}); err != nil {
		t.Fatalf("write standby: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	var sAck protocol.StandbyAckMessage
	if err := c1.ReadJSON(&sAck); err != nil || sAck.Type != protocol.MsgTypeStandbyAck {
		t.Fatalf("expected standby_ack, got %+v err=%v", sAck, err)
	}
	_ = c1.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(protocol.CloseStandbyQuiesce, protocol.CloseReasonStandbyQuiesce))
	_ = c1.Close()

	// Wait until server processes disconnect and clears active_conn_id.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		st, _ := env.store.GetPresenceState(ctx, env.devID)
		if st != nil && st.ActiveConnID == "" && !env.mgr.IsWSConnected(env.devID) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	stStandby, _ := env.store.GetPresenceState(ctx, env.devID)
	if stStandby.PresenceState != protocol.StateStandby || stStandby.ActiveConnID != "" || stStandby.StandbySince == nil {
		t.Fatalf("expected STANDBY with empty active_conn_id and non-nil standby_since, got %+v", stStandby)
	}

	// 3. POST /resume on STANDBY -> 409 CONFLICT, state and standby_since preserved!
	rResumeStandby := env.postJSON(t, "/api/v1/devices/"+env.devID+"/resume", env.owner.AccessToken, nil)
	_ = rResumeStandby.Body.Close()
	if rResumeStandby.StatusCode != http.StatusConflict {
		t.Fatalf("POST /resume on STANDBY=%d, want 409", rResumeStandby.StatusCode)
	}
	stAfterStandbyResume, _ := env.store.GetPresenceState(ctx, env.devID)
	if stAfterStandbyResume.PresenceState != protocol.StateStandby || stAfterStandbyResume.StandbySince == nil {
		t.Fatalf("POST /resume corrupted STANDBY state: %+v", stAfterStandbyResume)
	}

	// 4. PauseDevice from STANDBY clears standby_since and grace_started_at!
	rPause := env.postJSON(t, "/api/v1/devices/"+env.devID+"/pause", env.owner.AccessToken, map[string]any{"duration_sec": 60})
	_ = rPause.Body.Close()
	if rPause.StatusCode != http.StatusOK {
		t.Fatalf("pause from STANDBY=%d, want 200", rPause.StatusCode)
	}
	stPaused, _ := env.store.GetPresenceState(ctx, env.devID)
	if stPaused.PresenceState != protocol.StatePaused || stPaused.StandbySince != nil || stPaused.GraceStartedAt != nil {
		t.Fatalf("PauseDevice left stale fields: %+v", stPaused)
	}
	rResumePaused := env.postJSON(t, "/api/v1/devices/"+env.devID+"/resume", env.owner.AccessToken, nil)
	_ = rResumePaused.Body.Close()
	if rResumePaused.StatusCode != http.StatusOK {
		t.Fatalf("resume from PAUSED=%d, want 200", rResumePaused.StatusCode)
	}

	// 5. POST /resume on PERMISSION_REVOKED -> 409 CONFLICT, preserves state & openInterruptionID!
	c2, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	env.sendHello(t, c2, protocol.HelloMessage{ConnectionID: "perm_conn", PolicyVersion: 1})
	_ = c2.WriteJSON(protocol.StateTransitionMessage{
		Type: protocol.MsgTypeStateTransition, StateSeq: 1, ToState: protocol.StatePermissionRevoked, MissingPermissions: []string{"usage_stats"},
	})
	env.waitForState(t, protocol.StatePermissionRevoked, time.Second)
	stPermBefore, _ := env.store.GetPresenceState(ctx, env.devID)
	if stPermBefore.OpenInterruptionID == "" {
		t.Fatalf("expected non-empty open_interruption_id in PERMISSION_REVOKED")
	}

	rResumePerm := env.postJSON(t, "/api/v1/devices/"+env.devID+"/resume", env.owner.AccessToken, nil)
	_ = rResumePerm.Body.Close()
	if rResumePerm.StatusCode != http.StatusConflict {
		t.Fatalf("POST /resume on PERMISSION_REVOKED=%d, want 409", rResumePerm.StatusCode)
	}
	stPermAfter, _ := env.store.GetPresenceState(ctx, env.devID)
	if stPermAfter.PresenceState != protocol.StatePermissionRevoked || stPermAfter.OpenInterruptionID != stPermBefore.OpenInterruptionID {
		t.Fatalf("POST /resume corrupted PERMISSION_REVOKED state: before=%+v after=%+v", stPermBefore, stPermAfter)
	}

	// 6. POST /resume on INTERRUPTED_KILLED -> 409 CONFLICT, preserves state & openInterruptionID!
	_ = c2.WriteJSON(protocol.ClientTerminatingMessage{Type: protocol.MsgTypeClientTerminating, Reason: "task_removed"})
	env.waitForState(t, protocol.StateInterruptedKilled, time.Second)
	_ = c2.Close()
	stKilledBefore, _ := env.store.GetPresenceState(ctx, env.devID)
	if stKilledBefore.OpenInterruptionID == "" {
		t.Fatalf("expected non-empty open_interruption_id in INTERRUPTED_KILLED")
	}

	rResumeKilled := env.postJSON(t, "/api/v1/devices/"+env.devID+"/resume", env.owner.AccessToken, nil)
	_ = rResumeKilled.Body.Close()
	if rResumeKilled.StatusCode != http.StatusConflict {
		t.Fatalf("POST /resume on INTERRUPTED_KILLED=%d, want 409", rResumeKilled.StatusCode)
	}
	stKilledAfter, _ := env.store.GetPresenceState(ctx, env.devID)
	if stKilledAfter.PresenceState != protocol.StateInterruptedKilled || stKilledAfter.OpenInterruptionID != stKilledBefore.OpenInterruptionID {
		t.Fatalf("POST /resume corrupted INTERRUPTED_KILLED state: before=%+v after=%+v", stKilledBefore, stKilledAfter)
	}
}

func TestColdBootStartHydratesOpenInterruptStartForDowntimeMs(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	cfg := config.Default()
	cfg.AllowPublicRegistration = true
	cfg.Argon2MemoryKB = 4096
	cfg.HeartbeatIntervalSec = 5
	cfg.HeartbeatTimeoutSec = 15
	cfg.GraceWindowSec = 5

	mw := auth.NewMiddleware(st, cfg.JWTSecret, clock)
	authSvc := auth.NewService(cfg, st, nil, nil, clock)
	reg := modules.NewRegistry(st, clock)
	polSvc := policy.NewService(st, reg, nil, nil, clock)

	owner, err := authSvc.Register(ctx, "boot@example.com", "pass1234", "Boot", "BootFam")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	rawTok := "ygd_cold_boot_tok"
	_ = st.CreatePairingToken(ctx, store.PairingToken{
		ID: "ptk_boot", GroupID: owner.Group.ID, Code: "YUE-BOOT-01", CreatedBy: owner.User.ID,
		ExpiresAt: clock().Add(time.Hour), CreatedAt: clock(),
	})
	dev, _, err := st.RedeemPairingToken(ctx, store.RedeemPairingParams{
		Code: "YUE-BOOT-01", DeviceID: "dev_boot", DeviceName: "BootPhone", Platform: "android",
		AppVersion: "1.0.0", DeviceTokenHash: auth.HashTokenSHA256(rawTok), OfflineUnlockSecret: "sec", Now: clock(),
	})
	if err != nil {
		t.Fatalf("RedeemPairingToken: %v", err)
	}

	// Instance 1: connect and enter PERMISSION_REVOKED at T0 (creates open interruption log).
	mgr1 := presence.NewManager(cfg, st, reg, polSvc, nil, nil, nil, nil, nil, clock,
		presence.WithGraceDuration(5*time.Second),
		presence.WithHeartbeatTimeout(15*time.Second),
	)
	mux1 := http.NewServeMux()
	presence.NewHandlers(mgr1, mw, authSvc).RegisterRoutes(mux1)
	ts1 := httptest.NewServer(mux1)

	wsURL1 := "ws" + strings.TrimPrefix(ts1.URL, "http") + "/api/v1/ws/device?token=" + rawTok
	c1, _, err := websocket.DefaultDialer.Dial(wsURL1, nil)
	if err != nil {
		t.Fatalf("dial inst1: %v", err)
	}
	if err := c1.WriteJSON(protocol.HelloMessage{
		Type: protocol.MsgTypeHello, ConnectionID: "boot_c1", PolicyVersion: 1,
		Permissions: &protocol.DevicePermissions{UsageStats: false, Overlay: true, Accessibility: true},
	}); err != nil {
		t.Fatalf("hello inst1: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	var ack1 protocol.HelloAckMessage
	if err := c1.ReadJSON(&ack1); err != nil {
		t.Fatalf("read hello_ack inst1: %v", err)
	}
	// Shut down mgr1 BEFORE closing c1 to simulate clean process stop while PERMISSION_REVOKED.
	mgr1.Shutdown()
	_ = c1.Close()
	ts1.Close()

	// Verify open interruption persisted at T0.
	psBefore, err := st.GetPresenceState(ctx, dev.ID)
	if err != nil || psBefore.PresenceState != protocol.StatePermissionRevoked || psBefore.OpenInterruptionID == "" {
		t.Fatalf("expected persisted PERMISSION_REVOKED with open interruption, got %+v err=%v", psBefore, err)
	}

	// Simulate server restart 5 seconds later (T1 = T0 + 5s) with a brand-new Manager calling Start()!
	advance(5 * time.Second)
	mgr2 := presence.NewManager(cfg, st, reg, polSvc, nil, nil, nil, nil, nil, clock,
		presence.WithGraceDuration(5*time.Second),
		presence.WithHeartbeatTimeout(15*time.Second),
	)
	if err := mgr2.Start(ctx); err != nil {
		t.Fatalf("mgr2.Start: %v", err)
	}
	defer mgr2.Shutdown()

	mux2 := http.NewServeMux()
	presence.NewHandlers(mgr2, mw, authSvc).RegisterRoutes(mux2)
	ts2 := httptest.NewServer(mux2)
	defer ts2.Close()

	// Device reconnects 2 seconds after restart (T2 = T0 + 7s) with permissions restored!
	advance(2 * time.Second)
	wsURL2 := "ws" + strings.TrimPrefix(ts2.URL, "http") + "/api/v1/ws/device?token=" + rawTok
	c2, _, err := websocket.DefaultDialer.Dial(wsURL2, nil)
	if err != nil {
		t.Fatalf("dial inst2: %v", err)
	}
	defer c2.Close()
	if err := c2.WriteJSON(protocol.HelloMessage{
		Type: protocol.MsgTypeHello, ConnectionID: "boot_c2", PolicyVersion: 1,
		Permissions: &protocol.DevicePermissions{UsageStats: true, Overlay: true, Accessibility: true},
	}); err != nil {
		t.Fatalf("hello inst2: %v", err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	var ack2 protocol.HelloAckMessage
	if err := c2.ReadJSON(&ack2); err != nil {
		t.Fatalf("read hello_ack inst2: %v", err)
	}

	ints, err := st.ListDeviceInterruptions(ctx, dev.ID, 10)
	if err != nil || len(ints) != 1 {
		t.Fatalf("expected 1 interruption log, got %+v err=%v", ints, err)
	}
	if ints[0].RecoveredAt == nil || ints[0].DowntimeMs == nil {
		t.Fatalf("expected closed interruption log after cold-boot recovery, got %+v", ints[0])
	}
	if *ints[0].DowntimeMs != 7000 {
		t.Fatalf("expected hydrated cold-boot downtime_ms=7000, got %d", *ints[0].DowntimeMs)
	}
}

func TestHandleHelloVsRevokeDeviceLinearizability(t *testing.T) {
	// Run multiple rounds where WS dials before revoke, then hello races concurrently with RevokeDevice.
	// In EVERY round: device MUST end in UNPAIRED (never resurrected to ACTIVE), and the WS MUST close with 4003!
	for round := 0; round < 5; round++ {
		env := setupPresenceEnv(t, 150*time.Millisecond, 2*time.Second)
		ctx := context.Background()

		c, _, err := env.dialDevice(t, env.devToken)
		if err != nil {
			t.Fatalf("round %d dial: %v", round, err)
		}

		startCh := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)

		var revokeErr error
		go func() {
			defer wg.Done()
			<-startCh
			revokeErr = env.mgr.RevokeDevice(ctx, env.devID, "race_unpair")
		}()

		closeCodeCh := make(chan int, 1)
		go func() {
			defer wg.Done()
			<-startCh
			_ = c.WriteJSON(protocol.HelloMessage{
				Type: protocol.MsgTypeHello, ConnectionID: fmt.Sprintf("race_%d", round), PolicyVersion: 1,
			})
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			for {
				_, _, readErr := c.ReadMessage()
				if readErr != nil {
					if ce, ok := readErr.(*websocket.CloseError); ok {
						closeCodeCh <- ce.Code
					} else {
						closeCodeCh <- -1
					}
					return
				}
			}
		}()

		close(startCh)
		wg.Wait()
		_ = c.Close()

		if revokeErr != nil {
			t.Fatalf("round %d RevokeDevice err: %v", round, revokeErr)
		}
		code := <-closeCodeCh
		if code != protocol.CloseDeviceUnpaired {
			t.Fatalf("round %d: expected close code %d (DEVICE_UNPAIRED), got %d", round, protocol.CloseDeviceUnpaired, code)
		}
		if env.stateOf(t) != protocol.StateUnpaired {
			t.Fatalf("round %d: revoked device resurrected to %s!", round, env.stateOf(t))
		}
		if env.mgr.IsWSConnected(env.devID) {
			t.Fatalf("round %d: revoked device still shows WS connected!", round)
		}
	}
}

func TestNewlyPairedInitialStateFirstHelloAndPauseDurationBounds(t *testing.T) {
	env := setupPresenceEnv(t, 120*time.Millisecond, 2*time.Second)
	ctx := context.Background()

	// PB-2: Freshly paired device MUST start in OFFLINE_TIMEOUT (NOT UNPAIRED) with LastSeenAt == nil.
	psInit, err := env.store.GetPresenceState(ctx, env.devID)
	if err != nil {
		t.Fatalf("GetPresenceState: %v", err)
	}
	if psInit.PresenceState != protocol.StateOfflineTimeout {
		t.Fatalf("expected initial newly paired state=OFFLINE_TIMEOUT, got %s", psInit.PresenceState)
	}
	if psInit.LastSeenAt != nil || psInit.OpenInterruptionID != "" {
		t.Fatalf("expected nil LastSeenAt and empty OpenInterruptionID on fresh pair, got %+v", psInit)
	}

	// First-ever WS hello transitions OFFLINE_TIMEOUT -> ACTIVE with ZERO spurious device.recovered alerts!
	c, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	env.sendHello(t, c, protocol.HelloMessage{ConnectionID: "first_hello", PolicyVersion: 1})
	if env.stateOf(t) != protocol.StateActive {
		t.Fatalf("expected ACTIVE after first hello, got %s", env.stateOf(t))
	}
	alerts, _, err := env.store.ListGroupAlerts(ctx, store.AlertFilter{GroupID: env.owner.Group.ID})
	if err != nil {
		t.Fatalf("ListGroupAlerts: %v", err)
	}
	if len(alerts) != 0 {
		t.Fatalf("expected 0 alerts after first-ever hello from newly paired device, got %+v", alerts)
	}

	// PB-4: PauseDevice MUST reject invalid and overflow durations (<= 0 or > maxPauseDurationSec) with 400 INVALID_REQUEST
	// without mutating ACTIVE state or creating any interruption logs/alerts!
	const maxPauseDurationSec = 30 * 24 * 3600 // 2592000
	for _, badDur := range []int{0, -1, -300, maxPauseDurationSec + 1, 10_000_000_000} {
		resp := env.postJSON(t, "/api/v1/devices/"+env.devID+"/pause", env.owner.AccessToken, map[string]any{
			"duration_sec": badDur,
		})
		var errBody struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || errBody.Error.Code != "INVALID_REQUEST" {
			t.Fatalf("pause duration_sec=%d status=%d code=%q, want 400 INVALID_REQUEST", badDur, resp.StatusCode, errBody.Error.Code)
		}
	}
	if env.stateOf(t) != protocol.StateActive {
		t.Fatalf("rejected pause MUST NOT alter ACTIVE state, got %s", env.stateOf(t))
	}
	alertsAfterBad, _, err := env.store.ListGroupAlerts(ctx, store.AlertFilter{GroupID: env.owner.Group.ID})
	if err != nil || len(alertsAfterBad) != 0 {
		t.Fatalf("rejected pause MUST NOT emit alerts, got %+v err=%v", alertsAfterBad, err)
	}
	intsAfterBad, err := env.store.ListDeviceInterruptions(ctx, env.devID, 10)
	if err != nil || len(intsAfterBad) != 0 {
		t.Fatalf("rejected pause MUST NOT create interruption logs, got %+v err=%v", intsAfterBad, err)
	}

	// Valid upper boundary duration_sec == maxPauseDurationSec MUST succeed with 200 PAUSED and future resume_at > now!
	beforePause := time.Now().UTC()
	respMax := env.postJSON(t, "/api/v1/devices/"+env.devID+"/pause", env.owner.AccessToken, map[string]any{
		"duration_sec": maxPauseDurationSec,
		"reason":       "max valid pause window",
	})
	var pauseBody struct {
		PresenceState protocol.PresenceState `json:"presence_state"`
		ResumeAt      *time.Time             `json:"resume_at"`
	}
	_ = json.NewDecoder(respMax.Body).Decode(&pauseBody)
	_ = respMax.Body.Close()
	if respMax.StatusCode != http.StatusOK || pauseBody.PresenceState != protocol.StatePaused || pauseBody.ResumeAt == nil {
		t.Fatalf("pause duration_sec=%d status=%d body=%+v, want 200 PAUSED with resume_at", maxPauseDurationSec, respMax.StatusCode, pauseBody)
	}
	delta := pauseBody.ResumeAt.Sub(beforePause)
	if !pauseBody.ResumeAt.After(beforePause) || delta < time.Duration(maxPauseDurationSec-10)*time.Second || delta > time.Duration(maxPauseDurationSec+10)*time.Second {
		t.Fatalf("pause resume_at=%v not ~%ds in future (delta=%v)", pauseBody.ResumeAt, maxPauseDurationSec, delta)
	}
	// Verify onPauseExpired does NOT spuriously fire (no int64 nanosecond overflow).
	time.Sleep(150 * time.Millisecond)
	if env.stateOf(t) != protocol.StatePaused {
		t.Fatalf("expected device to stay PAUSED after max-duration pause, got %s", env.stateOf(t))
	}
	alertsAfterMax, _, err := env.store.ListGroupAlerts(ctx, store.AlertFilter{GroupID: env.owner.Group.ID})
	if err != nil || len(alertsAfterMax) != 0 {
		t.Fatalf("max-duration pause MUST NOT emit spurious alerts, got %+v err=%v", alertsAfterMax, err)
	}
	intsAfterMax, err := env.store.ListDeviceInterruptions(ctx, env.devID, 10)
	if err != nil || len(intsAfterMax) != 0 {
		t.Fatalf("max-duration pause MUST NOT create spurious interruption logs, got %+v err=%v", intsAfterMax, err)
	}

	// Unpair still sets UNPAIRED.
	respUnpair := env.postJSON(t, "/api/v1/devices/"+env.devID+"/unpair", env.owner.AccessToken, map[string]any{})
	_ = respUnpair.Body.Close()
	if respUnpair.StatusCode != http.StatusOK || env.stateOf(t) != protocol.StateUnpaired {
		t.Fatalf("expected UNPAIRED after unpair, status=%d state=%s", respUnpair.StatusCode, env.stateOf(t))
	}
}

func TestCompoundedInterruptionTransitionsClosePriorLogs(t *testing.T) {
	ctx := context.Background()

	// Scenario 1: PERMISSION_REVOKED -> client_terminating (INTERRUPTED_KILLED) -> ACTIVE
	t.Run("permission_revoked_then_client_terminating_then_active", func(t *testing.T) {
		env := setupPresenceEnv(t, 120*time.Millisecond, 2*time.Second)

		c1, _, err := env.dialDevice(t, env.devToken)
		if err != nil {
			t.Fatalf("dial c1: %v", err)
		}
		env.sendHello(t, c1, protocol.HelloMessage{ConnectionID: "comp_c1", PolicyVersion: 1})
		_ = c1.WriteJSON(protocol.StateTransitionMessage{
			Type: protocol.MsgTypeStateTransition, StateSeq: 1, ToState: protocol.StatePermissionRevoked, MissingPermissions: []string{"usage_stats"},
		})
		env.waitForState(t, protocol.StatePermissionRevoked, time.Second)
		time.Sleep(25 * time.Millisecond)

		// Compound directly into INTERRUPTED_KILLED via client_terminating.
		_ = c1.WriteJSON(protocol.ClientTerminatingMessage{Type: protocol.MsgTypeClientTerminating, Reason: "task_removed"})
		env.waitForState(t, protocol.StateInterruptedKilled, time.Second)
		_ = c1.Close()

		// While INTERRUPTED_KILLED, the earlier PERMISSION_REVOKED log MUST already be closed,
		// and ONLY the new INTERRUPTED_KILLED log remains open!
		intsMid, err := env.store.ListDeviceInterruptions(ctx, env.devID, 10)
		if err != nil || len(intsMid) != 2 {
			t.Fatalf("expected 2 interruption logs, got %+v err=%v", intsMid, err)
		}
		openCountMid := 0
		for _, rec := range intsMid {
			if rec.RecoveredAt == nil {
				openCountMid++
				if rec.StateEntered != protocol.StateInterruptedKilled {
					t.Fatalf("expected only INTERRUPTED_KILLED open mid-transition, found open %+v", rec)
				}
			} else if rec.DowntimeMs == nil || *rec.DowntimeMs < 0 {
				t.Fatalf("closed prior interruption missing valid downtime_ms: %+v", rec)
			}
		}
		if openCountMid != 1 {
			t.Fatalf("expected exactly 1 open interruption before recovery, got %d (%+v)", openCountMid, intsMid)
		}

		// Reconnect and recover to ACTIVE -> ALL logs must be closed with non-null recovered_at and downtime_ms >= 0.
		c2, _, err := env.dialDevice(t, env.devToken)
		if err != nil {
			t.Fatalf("dial c2: %v", err)
		}
		defer c2.Close()
		env.sendHello(t, c2, protocol.HelloMessage{ConnectionID: "comp_c2", PolicyVersion: 1})
		env.waitForState(t, protocol.StateActive, time.Second)

		intsFinal, err := env.store.ListDeviceInterruptions(ctx, env.devID, 10)
		if err != nil || len(intsFinal) != 2 {
			t.Fatalf("expected 2 interruption logs after recovery, got %+v err=%v", intsFinal, err)
		}
		for _, rec := range intsFinal {
			if rec.RecoveredAt == nil || rec.DowntimeMs == nil || *rec.DowntimeMs < 0 {
				t.Fatalf("expected zero orphaned open interruption rows after recovery, found %+v", rec)
			}
		}
	})

	// Scenario 2: PERMISSION_REVOKED -> abrupt disconnect (DISCONNECT_GRACE) -> INTERRUPTED_KILLED -> ACTIVE
	t.Run("permission_revoked_then_grace_expired_then_active", func(t *testing.T) {
		env := setupPresenceEnv(t, 80*time.Millisecond, 2*time.Second)

		c1, _, err := env.dialDevice(t, env.devToken)
		if err != nil {
			t.Fatalf("dial c1: %v", err)
		}
		env.sendHello(t, c1, protocol.HelloMessage{ConnectionID: "grace_c1", PolicyVersion: 1})
		_ = c1.WriteJSON(protocol.StateTransitionMessage{
			Type: protocol.MsgTypeStateTransition, StateSeq: 1, ToState: protocol.StatePermissionRevoked, MissingPermissions: []string{"overlay"},
		})
		env.waitForState(t, protocol.StatePermissionRevoked, time.Second)
		time.Sleep(20 * time.Millisecond)

		// Abruptly close socket -> DISCONNECT_GRACE -> INTERRUPTED_KILLED.
		_ = c1.Close()
		env.waitForState(t, protocol.StateInterruptedKilled, time.Second)

		// Recover via new WS hello -> ACTIVE.
		c2, _, err := env.dialDevice(t, env.devToken)
		if err != nil {
			t.Fatalf("dial c2: %v", err)
		}
		defer c2.Close()
		env.sendHello(t, c2, protocol.HelloMessage{ConnectionID: "grace_c2", PolicyVersion: 1})
		env.waitForState(t, protocol.StateActive, time.Second)

		intsFinal, err := env.store.ListDeviceInterruptions(ctx, env.devID, 10)
		if err != nil || len(intsFinal) != 2 {
			t.Fatalf("expected 2 interruption logs, got %+v err=%v", intsFinal, err)
		}
		for _, rec := range intsFinal {
			if rec.RecoveredAt == nil || rec.DowntimeMs == nil || *rec.DowntimeMs < 0 {
				t.Fatalf("expected all interruption logs closed after grace->killed->active, found %+v", rec)
			}
		}
	})

	// Scenario 3: RevokeDevice while interrupted closes open interruption log and clears open_interruption_id.
	t.Run("revoke_while_interrupted_closes_open_log", func(t *testing.T) {
		env := setupPresenceEnv(t, 120*time.Millisecond, 2*time.Second)

		c1, _, err := env.dialDevice(t, env.devToken)
		if err != nil {
			t.Fatalf("dial c1: %v", err)
		}
		env.sendHello(t, c1, protocol.HelloMessage{
			ConnectionID: "rev_c1", PolicyVersion: 1,
			Permissions: &protocol.DevicePermissions{UsageStats: false, Overlay: true, Accessibility: true},
		})
		env.waitForState(t, protocol.StatePermissionRevoked, time.Second)
		_ = c1.Close()

		if err := env.mgr.RevokeDevice(ctx, env.devID, "admin_revoked"); err != nil {
			t.Fatalf("RevokeDevice: %v", err)
		}
		ps, err := env.store.GetPresenceState(ctx, env.devID)
		if err != nil || ps.PresenceState != protocol.StateUnpaired || ps.OpenInterruptionID != "" {
			t.Fatalf("expected UNPAIRED with empty OpenInterruptionID after revoke, got %+v err=%v", ps, err)
		}
		ints, err := env.store.ListDeviceInterruptions(ctx, env.devID, 10)
		if err != nil || len(ints) != 1 || ints[0].RecoveredAt == nil || ints[0].DowntimeMs == nil {
			t.Fatalf("expected open interruption closed on RevokeDevice, got %+v err=%v", ints, err)
		}
	})
}

// TestIncrementalPermissionRevokedAlertsAndBroadcasts verifies BE-05:
// revoking additional permissions while already PERMISSION_REVOKED emits incremental critical alerts
// and live device.presence_changed broadcasts, while duplicate frames and partial restorations emit 0 extra alerts.
func TestIncrementalPermissionRevokedAlertsAndBroadcasts(t *testing.T) {
	ctx := context.Background()
	env := setupPresenceEnv(t, 200*time.Millisecond, 2*time.Second)

	// Mount Guardian WS on a separate handler sharing env.hub so we observe live presence broadcasts.
	rtMux := http.NewServeMux()
	mw := auth.NewMiddleware(env.store, config.Default().JWTSecret, nil)
	realtime.NewHandlers(env.hub, mw).RegisterRoutes(rtMux)
	rtSrv := httptest.NewServer(rtMux)
	defer rtSrv.Close()

	gwsURL := "ws" + strings.TrimPrefix(rtSrv.URL, "http") + "/api/v1/ws/guardian?token=" + env.owner.AccessToken
	gws, _, err := websocket.DefaultDialer.Dial(gwsURL, nil)
	if err != nil {
		t.Fatalf("dial guardian ws: %v", err)
	}
	defer gws.Close()
	// Drain initial snapshot, then pump live events into a channel so timeout checks never poison the WS reader.
	_ = gws.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := gws.ReadMessage(); err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	_ = gws.SetReadDeadline(time.Time{})

	presenceCh := make(chan protocol.RealtimeEvent, 32)
	go func() {
		for {
			_, raw, err := gws.ReadMessage()
			if err != nil {
				return
			}
			var ev protocol.RealtimeEvent
			if json.Unmarshal(raw, &ev) == nil && ev.Type == protocol.EventDevicePresenceChanged {
				presenceCh <- ev
			}
		}
	}()

	readPresenceEvent := func(timeout time.Duration) (protocol.RealtimeEvent, bool) {
		select {
		case ev := <-presenceCh:
			return ev, true
		case <-time.After(timeout):
			return protocol.RealtimeEvent{}, false
		}
	}

	countPermAlerts := func() ([]protocol.AlertEnvelope, int) {
		all, _, err := env.store.ListGroupAlerts(ctx, store.AlertFilter{GroupID: env.owner.Group.ID, DeviceID: env.devID, Limit: 50})
		if err != nil {
			t.Fatalf("ListGroupAlerts: %v", err)
		}
		var perm []protocol.AlertEnvelope
		for _, a := range all {
			if a.AlertType == "device.permission_revoked" {
				perm = append(perm, a)
			}
		}
		return perm, len(perm)
	}

	c1, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	env.sendHello(t, c1, protocol.HelloMessage{ConnectionID: "perm_c1", PolicyVersion: 1})
	env.waitForState(t, protocol.StateActive, time.Second)
	_, _ = readPresenceEvent(500 * time.Millisecond)

	// 1. Revoke usage_stats -> Alert #1 + presence broadcast + 1 open interruption.
	_ = c1.WriteJSON(protocol.StateTransitionMessage{
		Type: protocol.MsgTypeStateTransition, StateSeq: 1,
		ToState: protocol.StatePermissionRevoked, MissingPermissions: []string{"usage_stats"}, Reason: "revoked_usage",
	})
	env.waitForState(t, protocol.StatePermissionRevoked, time.Second)
	if _, ok := readPresenceEvent(time.Second); !ok {
		t.Fatal("expected device.presence_changed on 1st permission revocation")
	}
	if _, n := countPermAlerts(); n != 1 {
		t.Fatalf("expected 1 permission_revoked alert after 1st revocation, got %d", n)
	}

	// 2. Idempotent repeat of exact same missing permission -> 0 extra alerts, 0 extra broadcasts.
	_ = c1.WriteJSON(protocol.StateTransitionMessage{
		Type: protocol.MsgTypeStateTransition, StateSeq: 2,
		ToState: protocol.StatePermissionRevoked, MissingPermissions: []string{"usage_stats"}, Reason: "repeat",
	})
	time.Sleep(120 * time.Millisecond)
	if ev, ok := readPresenceEvent(150 * time.Millisecond); ok {
		t.Fatalf("unexpected presence broadcast on identical permission repeat: %+v", ev)
	}
	if _, n := countPermAlerts(); n != 1 {
		t.Fatalf("expected strictly 1 alert after identical repeat, got %d", n)
	}

	// 3. Incremental revocation of accessibility while already PERMISSION_REVOKED -> Alert #2 + broadcast + still 1 open interruption!
	_ = c1.WriteJSON(protocol.StateTransitionMessage{
		Type: protocol.MsgTypeStateTransition, StateSeq: 3,
		ToState: protocol.StatePermissionRevoked, MissingPermissions: []string{"usage_stats", "accessibility"}, Reason: "revoked_a11y",
	})
	if _, ok := readPresenceEvent(time.Second); !ok {
		t.Fatal("expected device.presence_changed on incremental accessibility revocation")
	}
	permAlerts, n := countPermAlerts()
	if n != 2 {
		t.Fatalf("expected 2 permission_revoked alerts after incremental revocation, got %d", n)
	}
	var latestPayload struct {
		Missing []string `json:"missing_permissions"`
		Newly   []string `json:"newly_revoked_permissions"`
	}
	_ = json.Unmarshal(permAlerts[0].Payload, &latestPayload)
	if len(latestPayload.Missing) != 2 || len(latestPayload.Newly) != 1 || latestPayload.Newly[0] != "accessibility" {
		t.Fatalf("expected missing=[usage_stats,accessibility] newly=[accessibility], got %+v", latestPayload)
	}
	ints, _ := env.store.ListDeviceInterruptions(ctx, env.devID, 10)
	if len(ints) != 1 || ints[0].RecoveredAt != nil {
		t.Fatalf("expected single open interruption kept open across incremental revocation, got %+v", ints)
	}

	// 4. Reconnect hello revoking overlay too -> Alert #3 + broadcast!
	c2, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()
	env.sendHello(t, c2, protocol.HelloMessage{
		ConnectionID: "perm_c2", PolicyVersion: 1,
		Permissions: &protocol.DevicePermissions{UsageStats: false, Overlay: false, Accessibility: false},
	})
	if _, ok := readPresenceEvent(time.Second); !ok {
		t.Fatal("expected device.presence_changed on hello revoking overlay")
	}
	if _, n := countPermAlerts(); n != 3 {
		t.Fatalf("expected 3 permission_revoked alerts after hello revoking overlay, got %d", n)
	}
	_ = c1.Close()

	// 5. Partial restoration (overlay restored, still missing usage_stats & accessibility) -> 0 extra alerts, broadcast emitted.
	_ = c2.WriteJSON(protocol.StateTransitionMessage{
		Type: protocol.MsgTypeStateTransition, StateSeq: 1,
		ToState: protocol.StatePermissionRevoked, MissingPermissions: []string{"usage_stats", "accessibility"}, Reason: "partial_restore",
	})
	if _, ok := readPresenceEvent(time.Second); !ok {
		t.Fatal("expected device.presence_changed on partial permission restoration")
	}
	if _, n := countPermAlerts(); n != 3 {
		t.Fatalf("expected 0 extra alerts on partial permission restoration (still 3), got %d", n)
	}
}

// TestRevokeDeviceIdempotentAlertsAndBroadcasts verifies BE-08b:
// repeated RevokeDevice calls emit strictly 1 device.unpaired alert.
func TestRevokeDeviceIdempotentAlertsAndBroadcasts(t *testing.T) {
	ctx := context.Background()
	env := setupPresenceEnv(t, 200*time.Millisecond, 2*time.Second)

	c1, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c1.Close()
	env.sendHello(t, c1, protocol.HelloMessage{ConnectionID: "rev_idem_1", PolicyVersion: 1})
	env.waitForState(t, protocol.StateActive, time.Second)

	for i, reason := range []string{"guardian_unpaired", "guardian_unpaired", "admin_revoked"} {
		if err := env.mgr.RevokeDevice(ctx, env.devID, reason); err != nil {
			t.Fatalf("RevokeDevice #%d (%s): %v", i+1, reason, err)
		}
	}

	alerts, _, err := env.store.ListGroupAlerts(ctx, store.AlertFilter{GroupID: env.owner.Group.ID, DeviceID: env.devID, Limit: 50})
	if err != nil {
		t.Fatalf("ListGroupAlerts: %v", err)
	}
	unpairedCount := 0
	for _, a := range alerts {
		if a.AlertType == "device.unpaired" {
			unpairedCount++
		}
	}
	if unpairedCount != 1 {
		t.Fatalf("expected strictly 1 device.unpaired alert across 3 RevokeDevice calls, got %d", unpairedCount)
	}
}

// TestHelloExplicitTimezoneZeroUpdatesDB verifies BE-08c:
// explicit timezone_offset_min: 0 updates DB back to UTC+0, while omitting the key preserves existing offset.
func TestHelloExplicitTimezoneZeroUpdatesDB(t *testing.T) {
	ctx := context.Background()
	env := setupPresenceEnv(t, 200*time.Millisecond, 2*time.Second)

	c1, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	env.sendHello(t, c1, protocol.HelloMessage{
		ConnectionID: "tz_c1", PolicyVersion: 1, TimezoneOffsetMin: 480,
	})
	dev, err := env.store.GetDeviceByID(ctx, env.devID)
	if err != nil || dev.TimezoneOffsetMin != 480 {
		t.Fatalf("expected tz=480, got %+v err=%v", dev, err)
	}

	// Omitting timezone_offset_min preserves 480.
	c2, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	if err := c2.WriteMessage(websocket.TextMessage, []byte(`{"type":"hello","connection_id":"tz_c2","policy_version":1}`)); err != nil {
		t.Fatalf("write raw hello without tz: %v", err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	var ack protocol.HelloAckMessage
	if err := c2.ReadJSON(&ack); err != nil {
		t.Fatalf("read hello_ack c2: %v", err)
	}
	dev, _ = env.store.GetDeviceByID(ctx, env.devID)
	if dev.TimezoneOffsetMin != 480 {
		t.Fatalf("omitting timezone_offset_min overwrote tz=%d, want 480", dev.TimezoneOffsetMin)
	}
	_ = c1.Close()

	// Explicitly sending timezone_offset_min: 0 updates DB back to 0 (UTC+0)!
	c3, _, err := env.dialDevice(t, env.devToken)
	if err != nil {
		t.Fatalf("dial c3: %v", err)
	}
	defer c3.Close()
	if err := c3.WriteMessage(websocket.TextMessage, []byte(`{"type":"hello","connection_id":"tz_c3","policy_version":1,"timezone_offset_min":0}`)); err != nil {
		t.Fatalf("write raw hello tz=0: %v", err)
	}
	_ = c3.SetReadDeadline(time.Now().Add(time.Second))
	if err := c3.ReadJSON(&ack); err != nil {
		t.Fatalf("read hello_ack c3: %v", err)
	}
	dev, _ = env.store.GetDeviceByID(ctx, env.devID)
	if dev.TimezoneOffsetMin != 0 {
		t.Fatalf("explicit timezone_offset_min=0 failed to update DB: got %d, want 0", dev.TimezoneOffsetMin)
	}
	_ = c2.Close()
}

// TestDeviceWSRejectsWhitespacePaddedQueryToken verifies BE-07 on WS /api/v1/ws/device.
func TestDeviceWSRejectsWhitespacePaddedQueryToken(t *testing.T) {
	env := setupPresenceEnv(t, 200*time.Millisecond, 2*time.Second)

	for _, padded := range []string{
		"%20" + env.devToken + "%0A",
		"+" + env.devToken + "+",
		"%09" + env.devToken,
		env.devToken + "%0D",
		env.devToken + "&token=" + env.devToken,
	} {
		if c, resp, err := env.dialDevice(t, padded); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("WS /ws/device?token=%s expected 401, got err=%v resp=%v", padded, err, resp)
		}
	}
}

