package agent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/fallencrystal/yueguard/internal/agent"
	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/modules/appusage/eval"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/server"
	"github.com/fallencrystal/yueguard/internal/store"
)

// countingTCPProxy is a genuine transparent TCP proxy that counts every accepted connection
// and every byte forwarded in both directions (HTTP + WebSocket + raw TCP).
type countingTCPProxy struct {
	ln           net.Listener
	upstreamAddr string
	conns        atomic.Int64
	bytesUp      atomic.Int64
	bytesDown    atomic.Int64
}

func startCountingProxy(t *testing.T, upstreamURL string) *countingTCPProxy {
	t.Helper()
	upAddr := strings.TrimPrefix(upstreamURL, "http://")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	p := &countingTCPProxy{ln: ln, upstreamAddr: upAddr}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.conns.Add(1)
			go func(client net.Conn) {
				defer func() { _ = client.Close() }()
				up, err := net.DialTimeout("tcp", p.upstreamAddr, 3*time.Second)
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()

				done := make(chan struct{}, 2)
				go func() {
					n, _ := io.Copy(up, client)
					p.bytesUp.Add(n)
					done <- struct{}{}
				}()
				go func() {
					n, _ := io.Copy(client, up)
					p.bytesDown.Add(n)
					done <- struct{}{}
				}()
				<-done
			}(c)
		}
	}()
	return p
}

func (p *countingTCPProxy) URL() string { return "http://" + p.ln.Addr().String() }

func (p *countingTCPProxy) Reset() {
	p.conns.Store(0)
	p.bytesUp.Store(0)
	p.bytesDown.Store(0)
}

func (p *countingTCPProxy) Totals() (conns, up, down int64) {
	return p.conns.Load(), p.bytesUp.Load(), p.bytesDown.Load()
}

type agentTestHarness struct {
	srv      *server.Server
	httpSrv  *httptest.Server
	proxy    *countingTCPProxy
	st       store.Store
	adminJWT string
	groupID  string
	client   *http.Client
}

func setupHarness(t *testing.T, cfgMut func(*config.Config)) *agentTestHarness {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "agent_test.db")
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.AllowPublicRegistration = true
	cfg.DBPath = dbPath
	cfg.JWTSecret = "agent-test-jwt-secret"
	cfg.HeartbeatIntervalSec = 1
	cfg.HeartbeatTimeoutSec = 2
	cfg.GraceWindowSec = 2
	cfg.BatchFlushIntervalSec = 300
	cfg.BatchMaxEvents = 20
	cfg.StandbyDebounceMs = 30
	cfg.StandbyFlushTimeoutMs = 1500
	cfg.ClockSkewThresholdSec = 60
	if cfgMut != nil {
		cfgMut(&cfg)
	}

	srv, err := server.New(ctx, cfg, st)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(srv.Close)

	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)

	proxy := startCountingProxy(t, hs.URL)

	h := &agentTestHarness{
		srv:     srv,
		httpSrv: hs,
		proxy:   proxy,
		st:      st,
		client:  &http.Client{Timeout: 8 * time.Second},
	}

	var reg struct {
		AccessToken string `json:"access_token"`
		Group       struct {
			ID string `json:"id"`
		} `json:"group"`
	}
	code := h.doJSON(t, hs.URL, "POST", "/api/v1/auth/register", "", map[string]any{
		"email": "parent@example.com", "password": "Password123!", "display_name": "Parent", "group_name": "Home",
	}, &reg)
	if code != http.StatusCreated {
		t.Fatalf("register failed: %d", code)
	}
	h.adminJWT = reg.AccessToken
	h.groupID = reg.Group.ID
	return h
}

func (h *agentTestHarness) createPairCode(t *testing.T) string {
	t.Helper()
	var tok struct {
		Code string `json:"code"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/groups/"+h.groupID+"/pairing-tokens", h.adminJWT, map[string]any{"ttl_sec": 600}, &tok); code != http.StatusCreated {
		t.Fatalf("create pairing token failed: %d", code)
	}
	return tok.Code
}

func (h *agentTestHarness) doJSON(t *testing.T, baseURL, method, path, token string, body any, dst any) int {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, baseURL+path, rdr)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s%s: %v", method, baseURL, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if dst != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("unmarshal %s %s (%d) %q: %v", method, path, resp.StatusCode, string(raw), err)
		}
	}
	return resp.StatusCode
}

func startControlAgent(t *testing.T, serverURL, dataDir string) (*agent.AgentRuntime, *httptest.Server) {
	t.Helper()
	rt, err := agent.NewRuntime(agent.Config{
		ServerURL:  serverURL,
		DataDir:    dataDir,
		DeviceName: "Test Agent",
		Platform:   "linux",
	}, nil)
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	if err := rt.Start(context.Background()); err != nil {
		t.Fatalf("rt.Start: %v", err)
	}
	cs := httptest.NewServer(agent.NewControlServer(rt).Handler())
	t.Cleanup(func() {
		cs.Close()
		rt.Close("test_cleanup")
	})
	return rt, cs
}

func TestAgentZeroStandbyNetworkThroughCountingProxy(t *testing.T) {
	h := setupHarness(t, nil)
	dataDir := t.TempDir()
	_, ctrl := startControlAgent(t, h.proxy.URL(), dataDir)

	// Set Guardian PIN so we can also prove offline PIN verification during standby emits 0 bytes!
	if code := h.doJSON(t, h.httpSrv.URL, "PUT", "/api/v1/groups/"+h.groupID+"/protection-pin", h.adminJWT, map[string]any{"pin": "246810"}, nil); code != http.StatusOK {
		t.Fatalf("set pin failed: %d", code)
	}

	// Pair agent via /control/pair
	var pairRes struct {
		DeviceID      string `json:"device_id"`
		Paired        bool   `json:"paired"`
		PolicyVersion int64  `json:"policy_version"`
		WSConnected   bool   `json:"ws_connected"`
	}
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{
		"pairing_code": h.createPairCode(t),
		"device_name":  "Standby Kid Phone",
	}, &pairRes); code != http.StatusOK || !pairRes.Paired || !pairRes.WSConnected {
		t.Fatalf("control pair failed: %d %+v", code, pairRes)
	}

	// Simulate active app usage then enter STANDBY_SILENT
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{
		"package_id": "com.game.alpha", "display_name": "Alpha", "category": "games",
	}, nil)
	h.doJSON(t, ctrl.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 30}, nil)

	var enterRes agent.StandbyEnterResult
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/standby/enter", "", map[string]any{"reason": "screen_off"}, &enterRes); code != http.StatusOK {
		t.Fatalf("standby enter failed: %d", code)
	}
	if enterRes.NetworkGateState != agent.GateStandbySilent || !enterRes.StandbyAckReceived {
		t.Fatalf("unexpected standby enter result: %+v", enterRes)
	}

	// Brief settle for TCP FIN teardown, then reset proxy byte counters to 0!
	time.Sleep(100 * time.Millisecond)
	h.proxy.Reset()

	// Guardian adds a rule while device is STANDBY -> server MUST queue silently (0 bytes pushed!)
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "blocklist", "schema_version": 1, "enabled": true, "priority": 100,
		"payload": map[string]any{"package_id": "com.game.blocked", "action": "hard_block"},
	}, nil); code != http.StatusCreated {
		t.Fatalf("create rule during standby failed: %d", code)
	}

	// Attempt /control/flush during STANDBY -> MUST return 409 STANDBY_NETWORK_BLOCKED & increment standby_blocked_attempts!
	var errResp protocol.ErrorResponse
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/flush", "", nil, &errResp); code != http.StatusConflict || errResp.Error.Code != "STANDBY_NETWORK_BLOCKED" {
		t.Fatalf("expected 409 STANDBY_NETWORK_BLOCKED, got %d %+v", code, errResp)
	}

	// Verify Guardian PIN in STANDBY -> verifies 100% offline with 0 bytes on wire!
	var pinRes map[string]any
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/verify-pin", "", map[string]any{"pin": "246810"}, &pinRes); code != http.StatusOK || pinRes["valid"] != true || pinRes["verified_offline"] != true {
		t.Fatalf("expected offline valid PIN in standby, got %d %+v", code, pinRes)
	}

	// Hold STANDBY_SILENT for >= 3 * HeartbeatTimeoutSec (3 * 2s = 6s -> sleep 6.2s? No, let's check 3.2s with HeartbeatTimeoutSec=2 -> wait 6.2s to literally satisfy >= 3 * heartbeat_timeout_sec!)
	time.Sleep(6200 * time.Millisecond)

	// Assert STRICTLY ZERO TCP connections and ZERO bytes on counting proxy during entire standby!
	conns, up, down := h.proxy.Totals()
	if conns != 0 || up != 0 || down != 0 {
		t.Fatalf("ZERO STANDBY NETWORK VIOLATED! conns=%d bytes_up=%d bytes_down=%d", conns, up, down)
	}

	// Assert ZERO false kill/timeout alerts on server!
	var alerts struct {
		Alerts []protocol.AlertEnvelope `json:"alerts"`
	}
	h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/groups/"+h.groupID+"/alerts", h.adminJWT, nil, &alerts)
	if len(alerts.Alerts) != 0 {
		t.Fatalf("expected 0 false alerts during standby, got %+v", alerts.Alerts)
	}

	var st agent.StatusSnapshot
	h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &st)
	if st.StandbyBlockedAttempts < 1 || st.NetworkGateState != agent.GateStandbySilent {
		t.Fatalf("unexpected standby status: %+v", st)
	}

	// Wake from standby -> syncs queued policy rule in HELLO_ACK!
	var wakeRes agent.StandbyWakeResult
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/standby/wake", "", nil, &wakeRes); code != http.StatusOK {
		t.Fatalf("standby wake failed: %d", code)
	}
	if wakeRes.NetworkGateState != agent.GateActiveOnline || !wakeRes.WSConnected || wakeRes.PolicyVersion <= pairRes.PolicyVersion {
		t.Fatalf("expected wake to sync queued policy, got %+v (prev ver=%d)", wakeRes, pairRes.PolicyVersion)
	}

	// Verify newly synced app_block rule enforces locally immediately after wake!
	var swRes struct {
		Decision eval.Decision `json:"decision"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.game.blocked"}, &swRes)
	if swRes.Decision != eval.DecisionHardBlock {
		t.Fatalf("expected HARD_BLOCK on synced rule after wake, got %+v", swRes)
	}
}

func TestAgentActiveLowPowerCoalescingUrgentBypassETag304AndBackoff(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 60
		c.HeartbeatTimeoutSec = 135
		c.BatchFlushIntervalSec = 300
		c.BatchMaxEvents = 20
	})
	rt, ctrl := startControlAgent(t, h.httpSrv.URL, t.TempDir())

	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	var stBefore agent.StatusSnapshot
	h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &stBefore)

	// 10 rapid non-blocking app switches MUST coalesce in outbox with 0 immediate network requests / WS frames!
	for i := 0; i < 10; i++ {
		h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{
			"package_id":  "com.app.coalesce." + string(rune('a'+i)),
			"category":    "productivity",
			"advance_sec": 5,
		}, nil)
	}
	var stAfter agent.StatusSnapshot
	h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &stAfter)
	if stAfter.OutboxLen < 9 {
		t.Fatalf("expected >=9 coalesced events in outbox, got %d", stAfter.OutboxLen)
	}
	if stAfter.NetworkRequestsSent != stBefore.NetworkRequestsSent || stAfter.WSFramesSent != stBefore.WSFramesSent {
		t.Fatalf("coalescing violated: http %d->%d ws %d->%d",
			stBefore.NetworkRequestsSent, stAfter.NetworkRequestsSent,
			stBefore.WSFramesSent, stAfter.WSFramesSent)
	}

	// Urgent bypass: soft-block-bypass flushes immediately while ACTIVE_ONLINE!
	var bypassRes struct {
		Bypassed  bool `json:"bypassed"`
		Flushed   bool `json:"flushed"`
		OutboxLen int  `json:"outbox_len"`
	}
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/soft-block-bypass", "", map[string]any{
		"package_id": "com.game.alpha", "reason": "continue",
	}, &bypassRes); code != http.StatusOK || !bypassRes.Flushed || bypassRes.OutboxLen != 0 {
		t.Fatalf("expected urgent bypass flush, got %d %+v", code, bypassRes)
	}

	// Conditional ETag 304 check
	notMod, _, err := rt.FetchPolicyConditional(context.Background())
	if err != nil || !notMod {
		t.Fatalf("expected 304 Not Modified on unchanged policy, got notMod=%v err=%v", notMod, err)
	}

	// Jittered exponential backoff bounds check
	d0 := agent.ComputeReconnectDelay(0, 10, 0.5)
	if d0 <= 0 || d0 > 5*time.Second {
		t.Fatalf("attempt 0 backoff should be inside grace/2, got %v", d0)
	}
	d10 := agent.ComputeReconnectDelay(10, 10, 1.0)
	if d10 != 60*time.Second {
		t.Fatalf("expected capped 60s max backoff, got %v", d10)
	}
}

func TestAgentOfflineEnforcementPersistenceHMACAndPINLockout(t *testing.T) {
	// Cross-verify pure-Go Argon2id PHC verifier against M1 auth.HashSecret
	phc, err := auth.HashSecret("135790", 4096)
	if err != nil {
		t.Fatalf("auth.HashSecret: %v", err)
	}
	if ok, err := agent.VerifyArgon2idPHC("135790", phc); err != nil || !ok {
		t.Fatalf("VerifyArgon2idPHC failed on valid M1 hash: ok=%v err=%v", ok, err)
	}
	if ok, _ := agent.VerifyArgon2idPHC("000000", phc); ok {
		t.Fatalf("VerifyArgon2idPHC accepted wrong PIN")
	}

	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
	})
	dataDir := t.TempDir()
	_, ctrl := startControlAgent(t, h.httpSrv.URL, dataDir)

	// Set Guardian PIN before pairing so PolicyBundle carries guardian_pin_hash
	if code := h.doJSON(t, h.httpSrv.URL, "PUT", "/api/v1/groups/"+h.groupID+"/protection-pin", h.adminJWT, map[string]any{"pin": "987654"}, nil); code != http.StatusOK {
		t.Fatalf("set pin failed: %d", code)
	}

	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	// Add daily_quota (120s, warn at 30s) while online -> pushed via WS policy_update
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "daily_quota", "schema_version": 1, "enabled": true, "priority": 10,
		"payload": map[string]any{
			"package_id":          "com.game.offline",
			"weekday_limit_sec":   120,
			"weekend_limit_sec":   120,
			"warn_thresholds_sec": []int{30},
			"action":              "hard_block",
		},
	}, nil); code != http.StatusCreated {
		t.Fatalf("create quota rule failed: %d", code)
	}
	// Wait briefly for live WS policy_update to persist in policy_bundle.json
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var st agent.StatusSnapshot
		h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &st)
		if st.PolicyVersion >= 2 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	// Generate valid 8-digit offline unlock code from server BEFORE going offline!
	var offCode struct {
		Code string `json:"code"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/offline-unlock-code", h.adminJWT, map[string]any{
		"duration_bucket_min": 15,
	}, &offCode); code != http.StatusOK || len(offCode.Code) != 8 {
		t.Fatalf("generate offline unlock code failed: %d %+v", code, offCode)
	}

	// Enter STANDBY_SILENT to prove 100% offline enforcement, HMAC unlock & offline PIN lockout!
	h.doJSON(t, ctrl.URL, "POST", "/control/standby/enter", "", map[string]any{"skip_debounce": true}, nil)

	// Switch to com.game.offline and tick 95s -> WARN (30s threshold crossed)
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.game.offline", "category": "games"}, nil)
	var tick1 agent.TickResult
	h.doJSON(t, ctrl.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 95}, &tick1)
	if tick1.Decision != eval.DecisionWarn || tick1.WarnThresholdSec != 30 {
		t.Fatalf("expected offline WARN at 30s, got %+v", tick1)
	}
	// Tick another 30s (total 125s >= 120s) -> HARD_BLOCK 100% offline!
	var tick2 agent.TickResult
	h.doJSON(t, ctrl.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 30}, &tick2)
	if tick2.Decision != eval.DecisionHardBlock {
		t.Fatalf("expected offline HARD_BLOCK, got %+v", tick2)
	}

	// Offline 8-digit HMAC unlock -> 200 ALLOW!
	var unlockRes agent.OfflineUnlockResult
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/offline-unlock", "", map[string]any{
		"code": offCode.Code, "package_id": "com.game.offline",
	}, &unlockRes); code != http.StatusOK || !unlockRes.Unlocked || unlockRes.DurationBucketMin != 15 {
		t.Fatalf("offline unlock failed: %d %+v", code, unlockRes)
	}
	if unlockRes.Decision == nil || unlockRes.Decision.Decision != eval.DecisionAllow {
		t.Fatalf("expected ALLOW after offline unlock, got %+v", unlockRes.Decision)
	}
	// Replay same code -> 409 OFFLINE_CODE_ALREADY_USED!
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/offline-unlock", "", map[string]any{
		"code": offCode.Code, "package_id": "com.game.offline",
	}, nil); code != http.StatusConflict {
		t.Fatalf("expected 409 replay rejection, got %d", code)
	}
	// Wrong code -> 401
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/offline-unlock", "", map[string]any{
		"code": "00000000", "package_id": "com.game.offline",
	}, nil); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 invalid offline code, got %d", code)
	}

	// Offline 3-strike PIN lockout -> 401, 401, 429 + tamper.auth_failed queued in outbox!
	for attempt := 1; attempt <= 2; attempt++ {
		if code := h.doJSON(t, ctrl.URL, "POST", "/control/verify-pin", "", map[string]any{"pin": "000000"}, nil); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", attempt, code)
		}
	}
	var lockResp map[string]any
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/verify-pin", "", map[string]any{"pin": "000000"}, &lockResp); code != http.StatusTooManyRequests {
		t.Fatalf("3rd failed PIN expected 429 PIN_LOCKED, got %d %+v", code, lockResp)
	}

	// Wake back up -> outbox flushes offline events (including tamper.auth_failed!) AND zero false clock skew!
	h.doJSON(t, ctrl.URL, "POST", "/control/standby/wake", "", nil, nil)
	h.doJSON(t, ctrl.URL, "POST", "/control/flush", "", nil, nil)

	var alertsResp struct {
		Alerts []protocol.AlertEnvelope `json:"alerts"`
	}
	h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/groups/"+h.groupID+"/alerts", h.adminJWT, nil, &alertsResp)
	var sawTamperPIN, sawFalseSkew bool
	for _, a := range alertsResp.Alerts {
		if a.AlertType == "tamper.auth_failed" && a.ModuleID == "core" && a.Severity == protocol.SeverityCritical {
			sawTamperPIN = true
		}
		if a.AlertType == "tamper.clock_skew" {
			sawFalseSkew = true
		}
	}
	if !sawTamperPIN {
		t.Fatalf("expected offline tamper.auth_failed critical alert delivered on wake, got %+v", alertsResp.Alerts)
	}
	if sawFalseSkew {
		t.Fatalf("virtual /control/tick MUST NOT trigger false tamper.clock_skew alert!")
	}

	// Explicit /control/clock-skew {-180} MUST trigger genuine server-side tamper.clock_skew!
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/clock-skew", "", map[string]any{"skew_sec": -180}, nil); code != http.StatusOK {
		t.Fatalf("clock-skew failed: %d", code)
	}
	h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/groups/"+h.groupID+"/alerts", h.adminJWT, nil, &alertsResp)
	sawSkew := false
	for _, a := range alertsResp.Alerts {
		if a.AlertType == "tamper.clock_skew" {
			sawSkew = true
		}
	}
	if !sawSkew {
		t.Fatalf("expected genuine tamper.clock_skew alert after /control/clock-skew {-180}, got %+v", alertsResp.Alerts)
	}
}

func TestAgentPermissionsAndTerminateSkipGrace(t *testing.T) {
	h := setupHarness(t, nil)
	_, ctrl := startControlAgent(t, h.httpSrv.URL, t.TempDir())

	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	// Revoke usage_stats -> server enters PERMISSION_REVOKED
	f := false
	tr := true
	h.doJSON(t, ctrl.URL, "POST", "/control/permissions", "", map[string]any{"usage_stats": &f}, nil)
	time.Sleep(150 * time.Millisecond)
	var detail protocol.DeviceDetail
	h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/devices/"+pairRes.DeviceID, h.adminJWT, nil, &detail)
	if detail.PresenceState != protocol.StatePermissionRevoked {
		t.Fatalf("expected PERMISSION_REVOKED on server, got %s", detail.PresenceState)
	}

	// Restore -> server returns to ACTIVE
	h.doJSON(t, ctrl.URL, "POST", "/control/permissions", "", map[string]any{"usage_stats": &tr}, nil)
	time.Sleep(150 * time.Millisecond)
	h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/devices/"+pairRes.DeviceID, h.adminJWT, nil, &detail)
	if detail.PresenceState != protocol.StateActive {
		t.Fatalf("expected ACTIVE after permission restore, got %s", detail.PresenceState)
	}

	// Terminate -> 0s skip-grace INTERRUPTED_KILLED immediately!
	start := time.Now()
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/terminate", "", map[string]any{"reason": "task_removed"}, nil); code != http.StatusOK {
		t.Fatalf("terminate failed: %d", code)
	}
	elapsed := time.Since(start)
	h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/devices/"+pairRes.DeviceID, h.adminJWT, nil, &detail)
	if detail.PresenceState != protocol.StateInterruptedKilled {
		t.Fatalf("expected immediate INTERRUPTED_KILLED after /control/terminate, got %s", detail.PresenceState)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("expected 0s skip-grace (<1.5s), took %v", elapsed)
	}
}

func TestAgentUnlockRequestExtensionEventAndRestartDurability(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
	})
	dataDir := t.TempDir()
	rt1, ctrl1 := startControlAgent(t, h.httpSrv.URL, dataDir)

	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl1.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	// 1. /control/unlock-request sends urgent POST to app_usage unlock-requests
	var ulr map[string]any
	if code := h.doJSON(t, ctrl1.URL, "POST", "/control/unlock-request", "", map[string]any{
		"package_id": "com.game.alpha", "requested_sec": 600, "reason": "One more match",
	}, &ulr); code != http.StatusOK || ulr["status"] != "pending" {
		t.Fatalf("control/unlock-request failed: %d %+v", code, ulr)
	}

	// 2. Register dynamic extension module & send /control/extension-event
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/modules", h.adminJWT, map[string]any{
		"id": "focus_timer", "name": "Focus Timer", "version": "1.0.0", "enabled": true,
		"capabilities": []string{"focus_timer.v1"}, "event_types": []string{"break_taken"},
	}, nil); code != http.StatusCreated {
		t.Fatalf("create dynamic module failed: %d", code)
	}
	var extResp struct {
		EventID      string `json:"event_id"`
		AlertCreated bool   `json:"alert_created"`
		Queued       bool   `json:"queued"`
	}
	if code := h.doJSON(t, ctrl1.URL, "POST", "/control/extension-event", "", map[string]any{
		"module_id": "focus_timer", "event_type": "break_taken", "severity": "info", "title": "Break Taken", "payload": map[string]any{"minutes": 5},
	}, &extResp); code != http.StatusOK || !extResp.AlertCreated || extResp.Queued {
		t.Fatalf("control/extension-event failed: %d %+v", code, extResp)
	}

	// 3. Queue offline events in standby, shut down rt1, boot rt2 on SAME dataDir -> verify outbox survives restart & flushes with 0 loss!
	h.doJSON(t, ctrl1.URL, "POST", "/control/standby/enter", "", map[string]any{"skip_debounce": true}, nil)
	h.doJSON(t, ctrl1.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.edu.book", "category": "education"}, nil)
	h.doJSON(t, ctrl1.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.edu.quiz", "category": "education", "advance_sec": 45}, nil)
	var stBeforeRestart agent.StatusSnapshot
	h.doJSON(t, ctrl1.URL, "GET", "/control/status", "", nil, &stBeforeRestart)
	if stBeforeRestart.OutboxLen < 1 {
		t.Fatalf("expected queued event in outbox before restart, got %d", stBeforeRestart.OutboxLen)
	}
	ctrl1.Close()
	rt1.Close("restart_test")

	// Boot fresh runtime rt2 against SAME dataDir
	_, ctrl2 := startControlAgent(t, h.httpSrv.URL, dataDir)
	// Wait briefly for auto-connect + auto-flush on boot, then flush explicitly
	time.Sleep(250 * time.Millisecond)
	var flushRes agent.FlushResult
	if code := h.doJSON(t, ctrl2.URL, "POST", "/control/flush", "", nil, &flushRes); code != http.StatusOK || flushRes.OutboxLen != 0 {
		t.Fatalf("expected outbox reconciled after restart, got %d %+v", code, flushRes)
	}
}

func TestAgentPause4005AndUnpair4003(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
	})
	_, ctrl := startControlAgent(t, h.httpSrv.URL, t.TempDir())

	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	// Guardian pauses device -> server sends control_command(pause) + WS close 4005
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/pause", h.adminJWT, map[string]any{
		"duration_sec": 300, "reason": "exam",
	}, nil); code != http.StatusOK {
		t.Fatalf("pause device failed: %d", code)
	}
	deadline := time.Now().Add(2 * time.Second)
	var st agent.StatusSnapshot
	for time.Now().Before(deadline) {
		h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &st)
		if st.PresenceState == protocol.StatePaused && !st.WSConnected {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if st.PresenceState != protocol.StatePaused || st.WSConnected {
		t.Fatalf("expected agent PAUSED and WS disconnected after 4005, got %+v", st)
	}

	// Guardian resumes + wakes agent, then unpairs -> server sends WS close 4003 -> agent clears credentials & enters UNPAIRED!
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/resume", h.adminJWT, nil, nil); code != http.StatusOK {
		t.Fatalf("resume device failed: %d", code)
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/standby/wake", "", nil, nil)
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/unpair", h.adminJWT, map[string]any{}, nil); code != http.StatusOK {
		t.Fatalf("unpair device failed: %d", code)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &st)
		if !st.Paired && st.PresenceState == protocol.StateUnpaired {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if st.Paired || st.PresenceState != protocol.StateUnpaired || st.WSConnected {
		t.Fatalf("expected agent UNPAIRED after 4003, got %+v", st)
	}
}

func waitForPolicyVersion(t *testing.T, h *agentTestHarness, ctrlURL string, minVersion int64) agent.StatusSnapshot {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var st agent.StatusSnapshot
	for time.Now().Before(deadline) {
		h.doJSON(t, ctrlURL, "GET", "/control/status", "", nil, &st)
		if st.PolicyVersion >= minVersion {
			return st
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for agent policy_version >= %d (got %d)", minVersion, st.PolicyVersion)
	return st
}

// TestAgentTier8WarnNoBackwardSpam verifies Fix 2 end-to-end through /control/tick.
func TestAgentTier8WarnNoBackwardSpam(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
	})
	_, ctrl := startControlAgent(t, h.httpSrv.URL, t.TempDir())

	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	var ruleResp struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "daily_quota", "schema_version": 1, "enabled": true, "priority": 10,
		"payload": map[string]any{
			"package_id":          "com.game.jump",
			"weekday_limit_sec":   120,
			"weekend_limit_sec":   120,
			"warn_thresholds_sec": []int{60, 30},
			"action":              "hard_block",
		},
	}, &ruleResp); code != http.StatusCreated {
		t.Fatalf("create daily_quota failed: %d", code)
	}
	waitForPolicyVersion(t, h, ctrl.URL, ruleResp.PolicyVersion)

	var sw eval.EvalResult
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.game.jump", "category": "games"}, &sw)
	if sw.Decision != eval.DecisionAllow {
		t.Fatalf("initial switch expected ALLOW, got %+v", sw)
	}

	// Jump 100s -> 20s remaining (crosses BOTH 60 and 30) -> fires tightest WARN(30).
	var t1 agent.TickResult
	h.doJSON(t, ctrl.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 100}, &t1)
	if t1.Decision != eval.DecisionWarn || t1.WarnThresholdSec != 30 {
		t.Fatalf("expected WARN(30) at rem=20s, got %+v", t1)
	}

	// Next tick 5s -> 15s remaining -> MUST return ALLOW (NEVER backward WARN(60)!).
	var t2 agent.TickResult
	h.doJSON(t, ctrl.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 5}, &t2)
	if t2.Decision != eval.DecisionAllow || t2.RemainingSec != 15 {
		t.Fatalf("expected ALLOW (rem=15) without backward WARN(60), got %+v", t2)
	}
}

// TestAgentLiveAppGroupMutationsAndStandbyZeroBytes verifies Fix 3 end-to-end:
//  (a) live PUT adding a package to an App Group immediately blocks it on active agent,
//  (b) live DELETE removing an App Group immediately unblocks it on active agent (no ghost block),
//  (c) STANDBY device receives 0 bytes on app-group mutation and syncs cleanly on wake.
func TestAgentLiveAppGroupMutationsAndStandbyZeroBytes(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
		c.StandbyDebounceMs = 0
	})
	_, ctrl := startControlAgent(t, h.proxy.URL(), t.TempDir())

	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	agBase := "/api/v1/modules/app_usage/groups/" + h.groupID + "/app-groups"
	var agHeavy struct {
		ID string `json:"id"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", agBase, h.adminJWT, map[string]any{
		"name": "Heavy Games", "packages": []string{"com.ag.one", "com.ag.two"},
	}, &agHeavy); code != http.StatusCreated {
		t.Fatalf("POST Heavy Games failed: %d", code)
	}

	var ruleResp struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "daily_quota", "schema_version": 1, "enabled": true, "priority": 10,
		"payload": map[string]any{
			"target":            map[string]any{"type": "app_group", "value": agHeavy.ID},
			"weekday_limit_sec": 40,
			"weekend_limit_sec": 40,
			"action":            "hard_block",
		},
	}, &ruleResp); code != http.StatusCreated {
		t.Fatalf("create app_group quota failed: %d", code)
	}
	st := waitForPolicyVersion(t, h, ctrl.URL, ruleResp.PolicyVersion)

	// Exhaust quota across com.ag.one (25s) + com.ag.two (20s) = 45s >= 40s.
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.ag.one", "category": "games"}, nil)
	h.doJSON(t, ctrl.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 25}, nil)
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.ag.two", "category": "games"}, nil)
	var tickExhaust agent.TickResult
	h.doJSON(t, ctrl.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 20}, &tickExhaust)
	if tickExhaust.Decision != eval.DecisionHardBlock {
		t.Fatalf("expected HARD_BLOCK after 45s in Heavy Games, got %+v", tickExhaust)
	}

	// (a) Live PUT adding com.ag.three -> policy_version bumps -> active agent immediately blocks com.ag.three!
	prevVer := st.PolicyVersion
	if code := h.doJSON(t, h.httpSrv.URL, "PUT", agBase+"/"+agHeavy.ID, h.adminJWT, map[string]any{
		"name": "Heavy Games", "packages": []string{"com.ag.one", "com.ag.two", "com.ag.three"},
	}, nil); code != http.StatusOK {
		t.Fatalf("PUT Heavy Games failed: %d", code)
	}
	st = waitForPolicyVersion(t, h, ctrl.URL, prevVer+1)

	var swThree eval.EvalResult
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.ag.three", "category": "games"}, &swThree)
	if swThree.Decision != eval.DecisionHardBlock || swThree.Reason != "daily_quota_exhausted" {
		t.Fatalf("expected live PUT app-group to immediately HARD_BLOCK com.ag.three, got %+v", swThree)
	}

	// (b) Create BlockGroup + app_block -> active agent blocks com.bg.a -> live DELETE removes ghost block!
	var agBlock struct {
		ID string `json:"id"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", agBase, h.adminJWT, map[string]any{
		"name": "BlockGroup", "packages": []string{"com.bg.a", "com.bg.b"},
	}, &agBlock); code != http.StatusCreated {
		t.Fatalf("POST BlockGroup failed: %d", code)
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "blocklist", "schema_version": 1, "enabled": true, "priority": 100,
		"payload": map[string]any{
			"target": map[string]any{"type": "app_group", "value": agBlock.ID},
			"action": "hard_block",
		},
	}, &ruleResp); code != http.StatusCreated {
		t.Fatalf("create app_block on BlockGroup failed: %d", code)
	}
	st = waitForPolicyVersion(t, h, ctrl.URL, ruleResp.PolicyVersion)

	var swBGA eval.EvalResult
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.bg.a", "category": "games"}, &swBGA)
	if swBGA.Decision != eval.DecisionHardBlock {
		t.Fatalf("expected com.bg.a HARD_BLOCK via BlockGroup, got %+v", swBGA)
	}

	prevVer = st.PolicyVersion
	if code := h.doJSON(t, h.httpSrv.URL, "DELETE", agBase+"/"+agBlock.ID, h.adminJWT, nil, nil); code != http.StatusNoContent {
		t.Fatalf("DELETE BlockGroup failed: %d", code)
	}
	st = waitForPolicyVersion(t, h, ctrl.URL, prevVer+1)
	if st.LastDecision == nil || st.LastDecision.Decision != eval.DecisionAllow {
		t.Fatalf("expected live DELETE BlockGroup to refresh last_decision to ALLOW immediately, got %+v", st.LastDecision)
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.bg.a", "category": "games"}, &swBGA)
	if swBGA.Decision != eval.DecisionAllow {
		t.Fatalf("expected com.bg.a ALLOW after DELETE BlockGroup (no ghost block), got %+v", swBGA)
	}

	// (c) Enter STANDBY_SILENT -> mutate App Group -> strictly 0 bytes on proxy -> wake syncs cleanly!
	h.doJSON(t, ctrl.URL, "POST", "/control/standby/enter", "", map[string]any{"skip_debounce": true}, nil)
	time.Sleep(100 * time.Millisecond)
	h.proxy.Reset()

	if code := h.doJSON(t, h.httpSrv.URL, "PUT", agBase+"/"+agHeavy.ID, h.adminJWT, map[string]any{
		"name": "Heavy Games", "packages": []string{"com.ag.one", "com.ag.two", "com.ag.three", "com.ag.four"},
	}, nil); code != http.StatusOK {
		t.Fatalf("PUT Heavy Games during standby failed: %d", code)
	}
	time.Sleep(350 * time.Millisecond)
	conns, up, down := h.proxy.Totals()
	if conns != 0 || up != 0 || down != 0 {
		t.Fatalf("STANDBY VIOLATION on app_group mutation: conns=%d up=%d down=%d", conns, up, down)
	}

	// Wake -> syncs updated AppGroup synchronously before wake returns!
	var wakeRes agent.StandbyWakeResult
	h.doJSON(t, ctrl.URL, "POST", "/control/standby/wake", "", nil, &wakeRes)
	if wakeRes.PolicyVersion <= st.PolicyVersion {
		t.Fatalf("expected policy_version > %d on wake, got %d", st.PolicyVersion, wakeRes.PolicyVersion)
	}
	var swFour eval.EvalResult
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.ag.four", "category": "games"}, &swFour)
	if swFour.Decision != eval.DecisionHardBlock {
		t.Fatalf("expected com.ag.four HARD_BLOCK immediately after wake sync, got %+v", swFour)
	}
}

// TestAgentLiveWSPolicyEnforcementAndUnblockRefresh verifies Fix 4:
//  (a) Live WS app_block on running foreground app finalizes ActiveSession ("policy_blocked")
//      and urgently emits hard_block_triggered to server timeline.
//  (b) Live WS unlock grant approval immediately updates GET /control/status last_decision
//      from HARD_BLOCK to ALLOW without requiring another app-switch or tick.
func TestAgentLiveWSPolicyEnforcementAndUnblockRefresh(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
	})
	dataDir := t.TempDir()
	_, ctrl := startControlAgent(t, h.httpSrv.URL, dataDir)

	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	// Switch to com.live.fg (ALLOW) and tick 10s so ActiveSession has >=10s accumulated.
	var sw eval.EvalResult
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{
		"package_id": "com.live.fg", "display_name": "Live FG", "category": "games",
	}, &sw)
	if sw.Decision != eval.DecisionAllow {
		t.Fatalf("expected ALLOW for com.live.fg, got %+v", sw)
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 10}, nil)

	// (a) Guardian pushes live WS app_block (HARD_BLOCK) on com.live.fg!
	var ruleResp struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "blocklist", "schema_version": 1, "enabled": true, "priority": 100,
		"payload": map[string]any{"package_id": "com.live.fg", "action": "hard_block", "reason": "live_block_test"},
	}, &ruleResp); code != http.StatusCreated {
		t.Fatalf("create live app_block failed: %d", code)
	}
	st := waitForPolicyVersion(t, h, ctrl.URL, ruleResp.PolicyVersion)
	if st.LastDecision == nil || st.LastDecision.Decision != eval.DecisionHardBlock {
		t.Fatalf("expected live WS push to set last_decision HARD_BLOCK, got %+v", st.LastDecision)
	}

	// Verify ActiveSession was finalized (nil in usage_state.json on disk!).
	rawUsage, err := os.ReadFile(filepath.Join(dataDir, "usage_state.json"))
	if err != nil {
		t.Fatalf("read usage_state.json: %v", err)
	}
	var diskUsage agent.UsageState
	if err := json.Unmarshal(rawUsage, &diskUsage); err != nil {
		t.Fatalf("unmarshal usage_state.json: %v", err)
	}
	if diskUsage.ActiveSession != nil {
		t.Fatalf("expected ActiveSession finalized (nil) after live WS HARD_BLOCK, got %+v", diskUsage.ActiveSession)
	}

	// Verify BOTH finalized "policy_blocked" session AND urgent "hard_block_triggered" arrived in server timeline!
	var sawPolicyBlockedSession, sawHardBlockEvent bool
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var tl struct {
			Items []struct {
				ItemType          string `json:"item_type"`
				EventType         string `json:"event_type"`
				TerminationReason string `json:"termination_reason"`
				DurationMs        int64  `json:"duration_ms"`
			} `json:"items"`
		}
		h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/modules/app_usage/devices/"+pairRes.DeviceID+"/timeline?package_id=com.live.fg", h.adminJWT, nil, &tl)
		sawPolicyBlockedSession = false
		sawHardBlockEvent = false
		for _, it := range tl.Items {
			if it.ItemType == "session" && it.TerminationReason == "policy_blocked" && it.DurationMs >= 10000 {
				sawPolicyBlockedSession = true
			}
			if it.ItemType == "enforcement" && it.EventType == "hard_block_triggered" {
				sawHardBlockEvent = true
			}
		}
		if sawPolicyBlockedSession && sawHardBlockEvent {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !sawPolicyBlockedSession || !sawHardBlockEvent {
		t.Fatalf("expected both policy_blocked session (%v) and hard_block_triggered (%v) on timeline", sawPolicyBlockedSession, sawHardBlockEvent)
	}

	// Verify an unrelated live policy_update while com.live.fg is already HARD_BLOCKed on the same rule
	// does NOT emit a duplicate hard_block_triggered event!
	var unrelatedRuleResp struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "blocklist", "schema_version": 1, "enabled": true, "priority": 100,
		"payload": map[string]any{"package_id": "com.other.unrelated", "action": "hard_block"},
	}, &unrelatedRuleResp); code != http.StatusCreated {
		t.Fatalf("create unrelated rule failed: %d", code)
	}
	waitForPolicyVersion(t, h, ctrl.URL, unrelatedRuleResp.PolicyVersion)
	time.Sleep(100 * time.Millisecond)
	var tlDedup struct {
		Items []struct {
			EventType string `json:"event_type"`
		} `json:"items"`
	}
	h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/modules/app_usage/devices/"+pairRes.DeviceID+"/timeline?package_id=com.live.fg", h.adminJWT, nil, &tlDedup)
	hbCount := 0
	for _, it := range tlDedup.Items {
		if it.EventType == "hard_block_triggered" {
			hbCount++
		}
	}
	if hbCount != 1 {
		t.Fatalf("expected exactly 1 hard_block_triggered (no duplicate spam on unrelated policy_update), got %d", hbCount)
	}

	// (b) Live WS unlock grant approval (override_hard_block: true) while com.live.fg is blocked (ActiveSession == nil)
	// MUST immediately refresh GET /control/status last_decision to ALLOW!
	var ulr struct {
		ID string `json:"id"`
	}
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/unlock-request", "", map[string]any{
		"package_id": "com.live.fg", "requested_sec": 600, "reason": "need more time",
	}, &ulr); code != http.StatusOK || ulr.ID == "" {
		t.Fatalf("control/unlock-request failed: %d %+v", code, ulr)
	}
	var decResp struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/modules/app_usage/unlock-requests/"+ulr.ID+"/decision", h.adminJWT, map[string]any{
		"decision": "approve", "granted_sec": 600, "override_hard_block": true, "note": "approved",
	}, &decResp); code != http.StatusOK {
		t.Fatalf("approve unlock request failed: %d", code)
	}
	st = waitForPolicyVersion(t, h, ctrl.URL, decResp.PolicyVersion)
	if st.LastDecision == nil || st.LastDecision.Decision != eval.DecisionAllow || st.LastDecision.Tier != 2 {
		t.Fatalf("expected live WS unlock approval to refresh last_decision to Tier 2 ALLOW immediately, got %+v", st.LastDecision)
	}
}

// TestAgentWakeSingleBatchFlushNoDedupAndStandbyHardBlockNoBlockedBump verifies Fix 8 and Polish 5:
//  - Offline HARD_BLOCK during STANDBY_SILENT does NOT increment standby_blocked_attempts.
//  - Waking with queued outbox events transmits EXACTLY 1 telemetry_batch (total_events_deduplicated == 0).
func TestAgentWakeSingleBatchFlushNoDedupAndStandbyHardBlockNoBlockedBump(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
		c.StandbyDebounceMs = 0
	})
	_, ctrl := startControlAgent(t, h.httpSrv.URL, t.TempDir())

	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	// Install app_block so we can trigger offline HARD_BLOCK in STANDBY_SILENT too.
	var ruleResp struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "blocklist", "schema_version": 1, "enabled": true, "priority": 100,
		"payload": map[string]any{"package_id": "com.blocked.standby", "action": "hard_block"},
	}, &ruleResp)
	waitForPolicyVersion(t, h, ctrl.URL, ruleResp.PolicyVersion)

	// Enter STANDBY_SILENT
	h.doJSON(t, ctrl.URL, "POST", "/control/standby/enter", "", map[string]any{"skip_debounce": true}, nil)

	var stBefore agent.StatusSnapshot
	h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &stBefore)

	// Queue multiple events while in STANDBY_SILENT including an offline HARD_BLOCK!
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.edu.one", "category": "education"}, nil)
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.edu.two", "category": "education", "advance_sec": 30}, nil)
	var blkRes eval.EvalResult
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.blocked.standby", "category": "games", "advance_sec": 20}, &blkRes)
	if blkRes.Decision != eval.DecisionHardBlock {
		t.Fatalf("expected offline HARD_BLOCK in standby, got %+v", blkRes)
	}
	time.Sleep(80 * time.Millisecond)

	var stStandby agent.StatusSnapshot
	h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &stStandby)
	if stStandby.StandbyBlockedAttempts != stBefore.StandbyBlockedAttempts {
		t.Fatalf("Polish 5 failed: offline HARD_BLOCK in standby incremented standby_blocked_attempts from %d to %d",
			stBefore.StandbyBlockedAttempts, stStandby.StandbyBlockedAttempts)
	}
	if stStandby.OutboxLen < 3 {
		t.Fatalf("expected >= 3 queued outbox events before wake, got %d", stStandby.OutboxLen)
	}

	var mBefore struct {
		TotalTelemetryBatches   int64 `json:"total_telemetry_batches"`
		TotalEventsIngested     int64 `json:"total_events_ingested"`
		TotalEventsDeduplicated int64 `json:"total_events_deduplicated"`
	}
	h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/admin/metrics", h.adminJWT, nil, &mBefore)

	// Wake -> flushMu serializes wake flush so EXACTLY 1 telemetry_batch is transmitted with 0 duplicates!
	h.doJSON(t, ctrl.URL, "POST", "/control/standby/wake", "", nil, nil)
	time.Sleep(150 * time.Millisecond)

	var stAfter agent.StatusSnapshot
	h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &stAfter)
	if stAfter.OutboxLen != 0 {
		t.Fatalf("expected outbox drained to 0 after wake, got %d", stAfter.OutboxLen)
	}

	var mAfter struct {
		TotalTelemetryBatches   int64 `json:"total_telemetry_batches"`
		TotalEventsIngested     int64 `json:"total_events_ingested"`
		TotalEventsDeduplicated int64 `json:"total_events_deduplicated"`
	}
	h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/admin/metrics", h.adminJWT, nil, &mAfter)
	batchDelta := mAfter.TotalTelemetryBatches - mBefore.TotalTelemetryBatches
	dedupDelta := mAfter.TotalEventsDeduplicated - mBefore.TotalEventsDeduplicated
	if batchDelta != 1 {
		t.Fatalf("expected EXACTLY 1 telemetry_batch transmitted on wake, got %d (before=%+v after=%+v)", batchDelta, mBefore, mAfter)
	}
	if dedupDelta != 0 {
		t.Fatalf("expected 0 deduplicated events on wake, got %d", dedupDelta)
	}
}

// TestAgentSIGKILLVirtualTickClampAndCleanShutdownFinalization verifies Fix 9:
//  (a) /control/tick {"elapsed_sec": 300} + SIGKILL crash reconciliation clamps ended_at <= now,
//      emits 0 tamper.clock_skew alerts, and writes zero future-hour analytics.
//  (b) Clean Close() and PrepareTerminate() with an active session finalize ActiveSession to nil on disk.
func TestAgentSIGKILLVirtualTickClampAndCleanShutdownFinalization(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
		c.ClockSkewThresholdSec = 60
	})

	// (a) Simulate SIGKILL right after /control/tick {"elapsed_sec": 300}
	dataDir := t.TempDir()
	rt1, ctrl1 := startControlAgent(t, h.httpSrv.URL, dataDir)
	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl1.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	h.doJSON(t, ctrl1.URL, "POST", "/control/app-switch", "", map[string]any{
		"package_id": "com.tick.crash", "display_name": "Tick Crash", "category": "games",
	}, nil)
	h.doJSON(t, ctrl1.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 300}, nil)

	// Snapshot the live crash state (clean_exit=false, active_session with 300000ms accumulated) into a fresh dir
	// BEFORE closing rt1 cleanly, faithfully simulating an abrupt SIGKILL!
	crashDir := t.TempDir()
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dataDir, ent.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", ent.Name(), err)
		}
		if err := os.WriteFile(filepath.Join(crashDir, ent.Name()), b, 0o600); err != nil {
			t.Fatalf("write %s: %v", ent.Name(), err)
		}
	}

	// Also verify (b1): Clean Close() on rt1 finalizes its ActiveSession to nil on disk!
	ctrl1.Close()
	rt1.Close("clean_signal")
	rawAfterClose, err := os.ReadFile(filepath.Join(dataDir, "usage_state.json"))
	if err != nil {
		t.Fatalf("read usage_state after Close: %v", err)
	}
	var usageAfterClose agent.UsageState
	if err := json.Unmarshal(rawAfterClose, &usageAfterClose); err != nil {
		t.Fatalf("unmarshal usage_state after Close: %v", err)
	}
	if usageAfterClose.ActiveSession != nil {
		t.Fatalf("expected Close() to finalize ActiveSession to nil, got %+v", usageAfterClose.ActiveSession)
	}

	// Boot fresh runtime rt2 against crashDir (reconciling the 300s virtual-tick SIGKILL!)
	beforeBoot := time.Now().UTC().Add(2 * time.Second)
	rt2, ctrl2 := startControlAgent(t, h.httpSrv.URL, crashDir)

	// Flush reconciled session to server
	var flushRes agent.FlushResult
	if code := h.doJSON(t, ctrl2.URL, "POST", "/control/flush", "", nil, &flushRes); code != http.StatusOK || flushRes.OutboxLen != 0 {
		t.Fatalf("flush after crash recovery failed: code=%d res=%+v", code, flushRes)
	}

	// Verify ZERO tamper.clock_skew alerts!
	var alertsResp struct {
		Alerts []protocol.AlertEnvelope `json:"alerts"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/groups/"+h.groupID+"/alerts", h.adminJWT, nil, &alertsResp); code != http.StatusOK {
		t.Fatalf("GET alerts failed: %d", code)
	}
	for _, al := range alertsResp.Alerts {
		if al.AlertType == "tamper.clock_skew" {
			t.Fatalf("unexpected false-positive tamper.clock_skew alert after virtual-tick SIGKILL reconciliation: %+v", al)
		}
	}

	// Verify timeline session has duration_ms >= 300000 and ended_at <= now!
	var tl struct {
		Items []struct {
			ItemType          string    `json:"item_type"`
			TerminationReason string    `json:"termination_reason"`
			DurationMs        int64     `json:"duration_ms"`
			EndedAt           time.Time `json:"ended_at"`
		} `json:"items"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/modules/app_usage/devices/"+pairRes.DeviceID+"/timeline?package_id=com.tick.crash", h.adminJWT, nil, &tl); code != http.StatusOK {
		t.Fatalf("GET timeline failed: %d", code)
	}
	foundReconciled := false
	for _, it := range tl.Items {
		if it.ItemType == "session" && it.TerminationReason == "process_restarted_reconciled" {
			foundReconciled = true
			if it.DurationMs < 300000 {
				t.Fatalf("expected reconciled duration_ms >= 300000, got %d", it.DurationMs)
			}
			if it.EndedAt.After(beforeBoot) {
				t.Fatalf("expected reconciled ended_at <= now (%v), got future %v", beforeBoot, it.EndedAt)
			}
		}
	}
	if !foundReconciled {
		t.Fatalf("reconciled session missing from timeline: %+v", tl.Items)
	}

	// Verify (b2): PrepareTerminate with an active session finalizes ActiveSession to nil on disk!
	h.doJSON(t, ctrl2.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.term.app", "category": "other"}, nil)
	h.doJSON(t, ctrl2.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 5}, nil)
	rt2.PrepareTerminate(context.Background(), "task_removed")
	ctrl2.Close()

	rawAfterTerm, err := os.ReadFile(filepath.Join(crashDir, "usage_state.json"))
	if err != nil {
		t.Fatalf("read usage_state after PrepareTerminate: %v", err)
	}
	var usageAfterTerm agent.UsageState
	if err := json.Unmarshal(rawAfterTerm, &usageAfterTerm); err != nil {
		t.Fatalf("unmarshal usage_state after PrepareTerminate: %v", err)
	}
	if usageAfterTerm.ActiveSession != nil {
		t.Fatalf("expected PrepareTerminate() to finalize ActiveSession to nil, got %+v", usageAfterTerm.ActiveSession)
	}
}

// TestAgentAutonomousQuotaTimerAndFlushErrorMapping verifies Polish 6 & Polish 8:
//  - Autonomous 1s real-wall-clock quotaTimer fires WARN (arming flush timer!) then HARD_BLOCK without /control/tick.
//  - POST /control/flush returns 503 UPSTREAM_UNAVAILABLE on offline transport errors and 409 STANDBY_NETWORK_BLOCKED in standby.
func TestAgentAutonomousQuotaTimerAndFlushErrorMapping(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
		c.BatchFlushIntervalSec = 1
		c.StandbyDebounceMs = 0
	})
	_, ctrl := startControlAgent(t, h.httpSrv.URL, t.TempDir())

	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	var ruleResp struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "daily_quota", "schema_version": 1, "enabled": true, "priority": 10,
		"payload": map[string]any{
			"package_id":          "com.timer.live",
			"weekday_limit_sec":   2,
			"weekend_limit_sec":   2,
			"warn_thresholds_sec": []int{1},
			"action":              "hard_block",
		},
	}, &ruleResp); code != http.StatusCreated {
		t.Fatalf("create 2s quota failed: %d", code)
	}
	waitForPolicyVersion(t, h, ctrl.URL, ruleResp.PolicyVersion)

	// Switch to com.timer.live and do NOT call /control/tick — let real-wall-clock quotaTimer fire!
	var sw eval.EvalResult
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.timer.live", "category": "games"}, &sw)
	if sw.Decision != eval.DecisionAllow || sw.RemainingSec != 2 {
		t.Fatalf("expected ALLOW with RemainingSec=2, got %+v", sw)
	}
	var stInit agent.StatusSnapshot
	h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &stInit)
	if stInit.LastDecision == nil || stInit.LastDecision.NextDeadlineSec != 1 {
		t.Fatalf("expected initial last_decision.NextDeadlineSec=1, got %+v", stInit.LastDecision)
	}

	// Poll until autonomous quotaTimer fires WARN at ~1s and HARD_BLOCK at ~2s!
	var sawWarn, sawHardBlock bool
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		var st agent.StatusSnapshot
		h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &st)
		if st.LastDecision != nil {
			if st.LastDecision.Decision == eval.DecisionWarn {
				sawWarn = true
			}
			if st.LastDecision.Decision == eval.DecisionHardBlock {
				sawHardBlock = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawHardBlock {
		t.Fatalf("expected autonomous quotaTimer to trigger HARD_BLOCK in real wall time (sawWarn=%v)", sawWarn)
	}

	// Verify both quota_warning and hard_block_triggered flushed to server timeline!
	var sawWarnTimeline, sawHardBlockTimeline bool
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var tl struct {
			Items []struct {
				EventType string `json:"event_type"`
			} `json:"items"`
		}
		h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/modules/app_usage/devices/"+pairRes.DeviceID+"/timeline?package_id=com.timer.live", h.adminJWT, nil, &tl)
		for _, it := range tl.Items {
			if it.EventType == "quota_warning" {
				sawWarnTimeline = true
			}
			if it.EventType == "hard_block_triggered" {
				sawHardBlockTimeline = true
			}
		}
		if sawWarnTimeline && sawHardBlockTimeline {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawWarnTimeline || !sawHardBlockTimeline {
		t.Fatalf("expected autonomous quota_warning (%v) & hard_block_triggered (%v) on timeline", sawWarnTimeline, sawHardBlockTimeline)
	}

	// Polish 8: Shut down server (both presence WS hub and HTTP listener) ->
	// POST /control/flush while ACTIVE_ONLINE MUST return 503 UPSTREAM_UNAVAILABLE (not 500)!
	h.srv.Close()
	h.httpSrv.Close()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var st agent.StatusSnapshot
		h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &st)
		if !st.WSConnected {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.offline.one", "category": "other"}, nil)
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.offline.two", "category": "other", "advance_sec": 10}, nil)
	var errBody protocol.ErrorResponse
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/flush", "", nil, &errBody); code != http.StatusServiceUnavailable || errBody.Error.Code != "UPSTREAM_UNAVAILABLE" {
		t.Fatalf("expected 503 UPSTREAM_UNAVAILABLE on offline flush, got code=%d body=%+v", code, errBody)
	}

	// Enter standby -> POST /control/flush MUST return 409 STANDBY_NETWORK_BLOCKED!
	h.doJSON(t, ctrl.URL, "POST", "/control/standby/enter", "", map[string]any{"skip_debounce": true}, nil)
	errBody = protocol.ErrorResponse{}
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/flush", "", nil, &errBody); code != http.StatusConflict || errBody.Error.Code != "STANDBY_NETWORK_BLOCKED" {
		t.Fatalf("expected 409 STANDBY_NETWORK_BLOCKED in standby, got code=%d body=%+v", code, errBody)
	}
}

// TestAgentServerGrantAfterLongVirtualTickAndExpiry verifies Fix It2-D4:
//  1. Exhausting an 1800s daily_quota via /control/tick 1805 + Guardian approving a 600s unlock
//     immediately refreshes BOTH GET /control/status (last_decision) and POST /control/app-switch
//     to Tier 2 ALLOW with remaining_sec in [585, 605], and ticking +605s cleanly expires the grant
//     back to HARD_BLOCK (daily_quota_exhausted).
//  2. Exhausting a 300s daily_quota via /control/tick 305 + Guardian creating a direct 600s grant
//     yields remaining_sec in [585, 605] (no silent truncation to ~295s).
func TestAgentServerGrantAfterLongVirtualTickAndExpiry(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
	})

	// Part A: 1800s quota + /control/tick 1805 + 600s unlock approval + +605s expiry
	_, ctrlA := startControlAgent(t, h.httpSrv.URL, t.TempDir())
	var pairA struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrlA.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairA)

	var ruleA struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairA.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "daily_quota", "schema_version": 1, "enabled": true, "priority": 10,
		"payload": map[string]any{
			"package_id":        "com.thirtymin.game",
			"weekday_limit_sec": 1800,
			"weekend_limit_sec": 1800,
			"action":            "hard_block",
		},
	}, &ruleA); code != http.StatusCreated {
		t.Fatalf("create 1800s daily_quota failed: %d", code)
	}
	waitForPolicyVersion(t, h, ctrlA.URL, ruleA.PolicyVersion)

	var swA eval.EvalResult
	h.doJSON(t, ctrlA.URL, "POST", "/control/app-switch", "", map[string]any{
		"package_id": "com.thirtymin.game", "display_name": "ThirtyMin Game", "category": "games",
	}, &swA)
	if swA.Decision != eval.DecisionAllow {
		t.Fatalf("expected initial ALLOW for com.thirtymin.game, got %+v", swA)
	}

	var tickExhaust agent.TickResult
	h.doJSON(t, ctrlA.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 1805}, &tickExhaust)
	if tickExhaust.Decision != eval.DecisionHardBlock || tickExhaust.Reason != "daily_quota_exhausted" {
		t.Fatalf("expected HARD_BLOCK daily_quota_exhausted after 1805s tick, got %+v", tickExhaust)
	}

	var ulr struct {
		ID string `json:"id"`
	}
	if code := h.doJSON(t, ctrlA.URL, "POST", "/control/unlock-request", "", map[string]any{
		"package_id": "com.thirtymin.game", "requested_sec": 900, "reason": "ten more minutes",
	}, &ulr); code != http.StatusOK || ulr.ID == "" {
		t.Fatalf("control/unlock-request failed: %d %+v", code, ulr)
	}

	var decResp struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/modules/app_usage/unlock-requests/"+ulr.ID+"/decision", h.adminJWT, map[string]any{
		"decision": "approve", "granted_sec": 600, "note": "approved 10m",
	}, &decResp); code != http.StatusOK {
		t.Fatalf("approve unlock request failed: %d", code)
	}

	stA := waitForPolicyVersion(t, h, ctrlA.URL, decResp.PolicyVersion)
	if stA.LastDecision == nil ||
		stA.LastDecision.Decision != eval.DecisionAllow ||
		stA.LastDecision.Tier != 2 ||
		stA.LastDecision.Reason != "temporary_grant" ||
		stA.LastDecision.RemainingSec < 585 || stA.LastDecision.RemainingSec > 605 {
		t.Fatalf("expected GET /control/status last_decision Tier 2 ALLOW temporary_grant remaining_sec in [585,605], got %+v", stA.LastDecision)
	}

	var swUnlocked eval.EvalResult
	h.doJSON(t, ctrlA.URL, "POST", "/control/app-switch", "", map[string]any{
		"package_id": "com.thirtymin.game", "category": "games",
	}, &swUnlocked)
	if swUnlocked.Decision != eval.DecisionAllow ||
		swUnlocked.Reason != "temporary_grant" ||
		swUnlocked.RemainingSec < 585 || swUnlocked.RemainingSec > 605 {
		t.Fatalf("expected POST /control/app-switch ALLOW temporary_grant remaining_sec in [585,605], got %+v", swUnlocked)
	}
	var stAfterSwitchA agent.StatusSnapshot
	h.doJSON(t, ctrlA.URL, "GET", "/control/status", "", nil, &stAfterSwitchA)
	if stAfterSwitchA.LastDecision == nil || stAfterSwitchA.LastDecision.Tier != 2 || stAfterSwitchA.LastDecision.Decision != eval.DecisionAllow {
		t.Fatalf("expected status last_decision Tier 2 ALLOW after app-switch, got %+v", stAfterSwitchA.LastDecision)
	}

	// Tick +605s -> grant MUST cleanly expire back to HARD_BLOCK (daily_quota_exhausted)!
	var tickExpire agent.TickResult
	h.doJSON(t, ctrlA.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 605}, &tickExpire)
	if tickExpire.Decision != eval.DecisionHardBlock || tickExpire.Reason != "daily_quota_exhausted" {
		t.Fatalf("expected grant expiry back to HARD_BLOCK daily_quota_exhausted after +605s tick, got %+v", tickExpire)
	}
	var stExpired agent.StatusSnapshot
	h.doJSON(t, ctrlA.URL, "GET", "/control/status", "", nil, &stExpired)
	if stExpired.LastDecision == nil || stExpired.LastDecision.Decision != eval.DecisionHardBlock || stExpired.LastDecision.Reason != "daily_quota_exhausted" {
		t.Fatalf("expected status last_decision HARD_BLOCK daily_quota_exhausted after grant expiry, got %+v", stExpired.LastDecision)
	}

	// Part B: 300s quota + /control/tick 305 + direct 600s grant -> remaining_sec in [585, 605] (zero silent truncation!)
	_, ctrlB := startControlAgent(t, h.httpSrv.URL, t.TempDir())
	var pairB struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrlB.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairB)

	var ruleB struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairB.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "daily_quota", "schema_version": 1, "enabled": true, "priority": 10,
		"payload": map[string]any{
			"package_id":        "com.trunc.game",
			"weekday_limit_sec": 300,
			"weekend_limit_sec": 300,
			"action":            "hard_block",
		},
	}, &ruleB); code != http.StatusCreated {
		t.Fatalf("create 300s daily_quota failed: %d", code)
	}
	waitForPolicyVersion(t, h, ctrlB.URL, ruleB.PolicyVersion)

	h.doJSON(t, ctrlB.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.trunc.game", "category": "games"}, nil)
	var tickB agent.TickResult
	h.doJSON(t, ctrlB.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 305}, &tickB)
	if tickB.Decision != eval.DecisionHardBlock {
		t.Fatalf("expected HARD_BLOCK after 305s tick on 300s quota, got %+v", tickB)
	}

	var grantResp struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairB.DeviceID+"/grants", h.adminJWT, map[string]any{
		"module_id":           "app_usage",
		"grant_type":          "extra_time",
		"duration_sec":        600,
		"override_hard_block": false,
		"payload":             map[string]any{"package_id": "com.trunc.game"},
	}, &grantResp); code != http.StatusCreated {
		t.Fatalf("create direct 600s grant failed: %d", code)
	}

	stB := waitForPolicyVersion(t, h, ctrlB.URL, grantResp.PolicyVersion)
	if stB.LastDecision == nil ||
		stB.LastDecision.Decision != eval.DecisionAllow ||
		stB.LastDecision.Tier != 2 ||
		stB.LastDecision.Reason != "temporary_grant" ||
		stB.LastDecision.RemainingSec < 585 || stB.LastDecision.RemainingSec > 605 {
		t.Fatalf("expected direct 600s grant after 305s tick to have remaining_sec in [585,605] (not truncated!), got %+v", stB.LastDecision)
	}

	var swB eval.EvalResult
	h.doJSON(t, ctrlB.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.trunc.game", "category": "games"}, &swB)
	if swB.Decision != eval.DecisionAllow || swB.Reason != "temporary_grant" || swB.RemainingSec < 585 || swB.RemainingSec > 605 {
		t.Fatalf("expected app-switch after direct 600s grant ALLOW temporary_grant remaining_sec in [585,605], got %+v", swB)
	}
}

// TestAgentAppGroupTargetedGrantWithoutAppGroupRule verifies Fix It2-D5:
// When PolicyBundle.Rules has ZERO app_group rules (only a category app_block on "games"),
// creating an app_group-targeted TemporaryGrant (override_hard_block: true) MUST trigger
// AppGroup sync so member packages immediately unlock to Tier 2 ALLOW while non-members stay HARD_BLOCK.
func TestAgentAppGroupTargetedGrantWithoutAppGroupRule(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
	})
	_, ctrl := startControlAgent(t, h.httpSrv.URL, t.TempDir())

	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	// Install ONLY a multi-package blocklist (ZERO app_group rules in PolicyBundle.Rules!).
	var ruleResp struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "blocklist", "schema_version": 1, "enabled": true, "priority": 100,
		"payload": map[string]any{
			"target": map[string]any{"type": "packages", "packages": []string{"com.aggrant.game", "com.other.game"}},
			"action": "hard_block",
			"label":  "games_blocked",
		},
	}, &ruleResp); code != http.StatusCreated {
		t.Fatalf("create multi-package blocklist failed: %d", code)
	}
	waitForPolicyVersion(t, h, ctrl.URL, ruleResp.PolicyVersion)

	// Verify com.aggrant.game is initially HARD_BLOCK.
	var swInit eval.EvalResult
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{
		"package_id": "com.aggrant.game", "display_name": "AG Grant Game", "category": "games",
	}, &swInit)
	if swInit.Decision != eval.DecisionHardBlock {
		t.Fatalf("expected com.aggrant.game HARD_BLOCK before grant, got %+v", swInit)
	}

	// Guardian creates AppGroup "GrantOnlyGroup" containing ["com.aggrant.game"].
	var agResp struct {
		ID string `json:"id"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/modules/app_usage/groups/"+h.groupID+"/app-groups", h.adminJWT, map[string]any{
		"name":     "GrantOnlyGroup",
		"packages": []string{"com.aggrant.game"},
	}, &agResp); code != http.StatusCreated || agResp.ID == "" {
		t.Fatalf("create GrantOnlyGroup failed: code=%d resp=%+v", code, agResp)
	}

	// Guardian creates app_group-targeted TemporaryGrant with override_hard_block: true.
	var grantResp struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/grants", h.adminJWT, map[string]any{
		"module_id":           "app_usage",
		"grant_type":          "extra_time",
		"duration_sec":        600,
		"override_hard_block": true,
		"payload": map[string]any{
			"target": map[string]any{"type": "app_group", "value": agResp.ID},
		},
	}, &grantResp); code != http.StatusCreated {
		t.Fatalf("create app_group TemporaryGrant failed: %d", code)
	}

	// Live WS push MUST sync AppGroups AND immediately refresh last_decision to Tier 2 ALLOW!
	st := waitForPolicyVersion(t, h, ctrl.URL, grantResp.PolicyVersion)
	if st.LastDecision == nil || st.LastDecision.Decision != eval.DecisionAllow || st.LastDecision.Tier != 2 || st.LastDecision.Reason != "temporary_grant" {
		t.Fatalf("expected live app_group grant to refresh last_decision to Tier 2 ALLOW, got %+v", st.LastDecision)
	}

	var swMember eval.EvalResult
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{
		"package_id": "com.aggrant.game", "category": "games",
	}, &swMember)
	if swMember.Decision != eval.DecisionAllow || swMember.Reason != "temporary_grant" {
		t.Fatalf("expected com.aggrant.game ALLOW temporary_grant, got %+v", swMember)
	}
	var stMember agent.StatusSnapshot
	h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &stMember)
	if stMember.LastDecision == nil || stMember.LastDecision.Tier != 2 || stMember.LastDecision.Decision != eval.DecisionAllow {
		t.Fatalf("expected com.aggrant.game status last_decision Tier 2 ALLOW, got %+v", stMember.LastDecision)
	}

	// Non-member game in same category MUST remain HARD_BLOCK!
	var swOther eval.EvalResult
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{
		"package_id": "com.other.game", "category": "games",
	}, &swOther)
	if swOther.Decision != eval.DecisionHardBlock {
		t.Fatalf("expected non-member com.other.game to remain HARD_BLOCK, got %+v", swOther)
	}
}

func TestOfflineUnlockHonorsVirtualTickAndIgnoresClockSkew(t *testing.T) {
	// Ensure we are safely away from a 300-second HMAC slot boundary before minting 3 codes in slot S.
	if rem := 300 - (time.Now().Unix() % 300); rem < 10 {
		time.Sleep(time.Duration(rem+1) * time.Second)
	}

	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
	})
	_, ctrl := startControlAgent(t, h.httpSrv.URL, t.TempDir())

	pairCode := h.createPairCode(t)
	var pairRes struct {
		DeviceID string `json:"device_id"`
		Paired   bool   `json:"paired"`
	}
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{
		"pairing_code": pairCode, "device_name": "OfflineSlotAgent",
	}, &pairRes); code != http.StatusOK || !pairRes.Paired {
		t.Fatalf("pair failed: %d %+v", code, pairRes)
	}

	// Block 3 distinct packages so each bucket code can be redeemed independently.
	var lastVer int64
	for _, pkg := range []string{"com.slot.s0", "com.slot.s1", "com.slot.s2"} {
		var rResp struct {
			PolicyVersion int64 `json:"policy_version"`
		}
		if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
			"module_id": "app_usage",
			"rule_type": "blocklist",
			"payload":   map[string]any{"package_id": pkg, "action": "hard_block"},
		}, &rResp); code != http.StatusCreated {
			t.Fatalf("create app_block for %s failed: %d", pkg, code)
		}
		lastVer = rResp.PolicyVersion
	}
	waitForPolicyVersion(t, h, ctrl.URL, lastVer)

	// Mint 3 codes in the current slot S (buckets 15, 30, 60).
	mint := func(bucket int) string {
		var resp struct {
			Code string `json:"code"`
		}
		if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/offline-unlock-code", h.adminJWT, map[string]any{
			"duration_bucket_min": bucket,
		}, &resp); code != http.StatusOK || len(resp.Code) != 8 {
			t.Fatalf("mint bucket %d failed: %d %+v", bucket, code, resp)
		}
		return resp.Code
	}
	c15 := mint(15)
	c30 := mint(30)
	c60 := mint(60)

	// Enter STANDBY_SILENT so all verification is 100% offline.
	h.doJSON(t, ctrl.URL, "POST", "/control/standby/enter", "", map[string]any{"skip_debounce": true}, nil)

	// Slot S: c15 accepted (200).
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/offline-unlock", "", map[string]any{
		"code": c15, "package_id": "com.slot.s0",
	}, nil); code != http.StatusOK {
		t.Fatalf("slot S code c15 expected 200, got %d", code)
	}

	// Advance virtual clock +300s -> slot S+1: c30 (slot - 1) accepted (200).
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.slot.idle"}, nil)
	h.doJSON(t, ctrl.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 300}, nil)
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/offline-unlock", "", map[string]any{
		"code": c30, "package_id": "com.slot.s1",
	}, nil); code != http.StatusOK {
		t.Fatalf("slot S+1 (slot-1) code c30 expected 200, got %d", code)
	}

	// Advance virtual clock another +300s -> slot S+2: c60 (slot - 2) expired -> 401 INVALID_OFFLINE_CODE!
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{"package_id": "com.slot.idle"}, nil)
	h.doJSON(t, ctrl.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 300}, nil)
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/offline-unlock", "", map[string]any{
		"code": c60, "package_id": "com.slot.s2",
	}, nil); code != http.StatusUnauthorized {
		t.Fatalf("slot S+2 (expired slot-2) code c60 expected 401, got %d", code)
	}

	// Security check: setting /control/clock-skew {-600} MUST NOT bypass expiry of c60!
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/clock-skew", "", map[string]any{"skew_sec": -600}, nil); code != http.StatusOK {
		t.Fatalf("clock-skew failed: %d", code)
	}
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/offline-unlock", "", map[string]any{
		"code": c60, "package_id": "com.slot.s2",
	}, nil); code != http.StatusUnauthorized {
		t.Fatalf("clock-skew MUST NOT bypass expired offline unlock slot: expected 401, got %d", code)
	}
}

// toggleTCPProxy forwards TCP traffic between agent and server and can cut/restore links deterministically.
type toggleTCPProxy struct {
	ln           net.Listener
	upstreamAddr string
	blocked      atomic.Bool
	mu           sync.Mutex
	activeConns  map[net.Conn]struct{}
}

func startToggleProxy(t *testing.T, upstreamURL string) *toggleTCPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("toggle proxy listen: %v", err)
	}
	p := &toggleTCPProxy{
		ln:           ln,
		upstreamAddr: strings.TrimPrefix(upstreamURL, "http://"),
		activeConns:  make(map[net.Conn]struct{}),
	}
	t.Cleanup(func() {
		p.Cut()
		_ = ln.Close()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if p.blocked.Load() {
				_ = c.Close()
				continue
			}
			go func(client net.Conn) {
				up, err := net.DialTimeout("tcp", p.upstreamAddr, 2*time.Second)
				if err != nil {
					_ = client.Close()
					return
				}
				p.mu.Lock()
				if p.blocked.Load() {
					p.mu.Unlock()
					_ = client.Close()
					_ = up.Close()
					return
				}
				p.activeConns[client] = struct{}{}
				p.activeConns[up] = struct{}{}
				p.mu.Unlock()

				defer func() {
					p.mu.Lock()
					delete(p.activeConns, client)
					delete(p.activeConns, up)
					p.mu.Unlock()
					_ = client.Close()
					_ = up.Close()
				}()

				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(up, client)
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(client, up)
					done <- struct{}{}
				}()
				<-done
			}(c)
		}
	}()
	return p
}

func (p *toggleTCPProxy) URL() string { return "http://" + p.ln.Addr().String() }

func (p *toggleTCPProxy) Cut() {
	p.blocked.Store(true)
	p.mu.Lock()
	for c := range p.activeConns {
		_ = c.Close()
	}
	p.mu.Unlock()
}

func (p *toggleTCPProxy) Restore() {
	p.blocked.Store(false)
}

// TestOfflineBufferedDynamicExtensionEventsAndPayloadHoisting verifies BE-01 and BE-08a end-to-end:
//  - Online payload.severity / payload.title hoisting & top-level precedence.
//  - Proxy cut -> POST /control/extension-event queues to outbox preserving severity/title ->
//    restore proxy -> POST /control/flush creates persisted alert with exact severity/title AND
//    broadcasts BOTH alert.created and extension.event on Guardian WS.
//  - Disabled dynamic module emits 0 alerts without failing co-batched app_usage events.
func TestOfflineBufferedDynamicExtensionEventsAndPayloadHoisting(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
		c.GraceWindowSec = 5
	})
	tProxy := startToggleProxy(t, h.httpSrv.URL)

	// Register enabled dynamic module "focus_break" and disabled module "muted_ext".
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/modules", h.adminJWT, map[string]any{
		"id": "focus_break", "name": "Focus Break", "version": "1.0.0",
		"enabled": true, "capabilities": []string{"focus_break.v1"}, "event_types": []string{"break_triggered"},
	}, nil); code != http.StatusCreated {
		t.Fatalf("create focus_break module failed: %d", code)
	}
	if code := h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/modules", h.adminJWT, map[string]any{
		"id": "muted_ext", "name": "Muted Ext", "version": "1.0.0",
		"enabled": false, "capabilities": []string{"muted_ext.v1"}, "event_types": []string{"ping"},
	}, nil); code != http.StatusCreated {
		t.Fatalf("create muted_ext module failed: %d", code)
	}

	_, ctrl := startControlAgent(t, tProxy.URL(), t.TempDir())
	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{
		"pairing_code": h.createPairCode(t), "device_name": "ExtOfflineAgent",
	}, &pairRes); code != http.StatusOK {
		t.Fatalf("pair failed: %d", code)
	}

	// BE-08a (1): Online payload hoisting when top-level severity/title omitted.
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/extension-event", "", map[string]any{
		"module_id": "focus_break", "event_type": "break_triggered",
		"payload": map[string]any{"severity": "warning", "title": "Stretch Now", "minutes": 30},
	}, nil); code != http.StatusOK {
		t.Fatalf("online hoisted extension-event failed: %d", code)
	}

	// BE-08a (2): Top-level severity/title MUST take strict precedence over payload fields.
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/extension-event", "", map[string]any{
		"module_id": "focus_break", "event_type": "break_triggered",
		"severity": "critical", "title": "Top Level Wins",
		"payload": map[string]any{"severity": "info", "title": "Payload Loses"},
	}, nil); code != http.StatusOK {
		t.Fatalf("online precedence extension-event failed: %d", code)
	}

	// Connect Guardian WS to observe real-time alert.created + extension.event on offline flush.
	gwsURL := "ws" + strings.TrimPrefix(h.httpSrv.URL, "http") + "/api/v1/ws/guardian?token=" + h.adminJWT
	gws, _, err := websocket.DefaultDialer.Dial(gwsURL, nil)
	if err != nil {
		t.Fatalf("dial guardian ws: %v", err)
	}
	defer gws.Close()
	_ = gws.SetReadDeadline(time.Now().Add(time.Second))
	_, _, _ = gws.ReadMessage() // drain initial snapshot

	// Cut proxy link -> send enabled + disabled extension events offline + co-batched app_usage switch!
	tProxy.Cut()
	var offlineResp struct {
		EventID      string `json:"event_id"`
		AlertCreated bool   `json:"alert_created"`
		Queued       bool   `json:"queued"`
	}
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/extension-event", "", map[string]any{
		"module_id": "focus_break", "event_type": "break_triggered",
		"payload": map[string]any{"severity": "warning", "title": "Offline Break Reminder", "minutes": 25},
	}, &offlineResp); code != http.StatusOK || !offlineResp.Queued {
		t.Fatalf("expected queued=true offline extension event, got code=%d resp=%+v", code, offlineResp)
	}
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/extension-event", "", map[string]any{
		"module_id": "muted_ext", "event_type": "ping",
		"severity": "critical", "title": "Disabled Must Not Alert",
		"payload": map[string]any{"ok": true},
	}, nil); code != http.StatusOK {
		t.Fatalf("offline disabled extension event failed: %d", code)
	}

	// Restore proxy and flush outbox!
	tProxy.Restore()
	var flushRes agent.FlushResult
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/flush", "", nil, &flushRes); code != http.StatusOK || !flushRes.Flushed || flushRes.OutboxLen != 0 {
		t.Fatalf("flush after restore failed: code=%d res=%+v", code, flushRes)
	}

	// Verify Guardian WS received BOTH alert.created AND extension.event for "Offline Break Reminder".
	var gotAlertCreated, gotExtEvent bool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (!gotAlertCreated || !gotExtEvent) {
		_ = gws.SetReadDeadline(deadline)
		_, raw, err := gws.ReadMessage()
		if err != nil {
			break
		}
		var ev struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(raw, &ev) != nil {
			continue
		}
		if ev.Type == protocol.EventAlertCreated && strings.Contains(string(ev.Payload), "Offline Break Reminder") {
			gotAlertCreated = true
		}
		if ev.Type == protocol.EventExtensionEvent && strings.Contains(string(ev.Payload), "Offline Break Reminder") {
			gotExtEvent = true
		}
	}
	if !gotAlertCreated || !gotExtEvent {
		t.Fatalf("expected BOTH alert.created (%v) and extension.event (%v) on Guardian WS after offline flush", gotAlertCreated, gotExtEvent)
	}

	// Verify persisted alerts: exact 3 focus_break alerts (hoisted online, precedence online, offline flushed) and 0 muted_ext alerts!
	var alertsResp struct {
		Alerts []protocol.AlertEnvelope `json:"alerts"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/groups/"+h.groupID+"/alerts?module_id=focus_break", h.adminJWT, nil, &alertsResp); code != http.StatusOK {
		t.Fatalf("GET focus_break alerts failed: %d", code)
	}
	foundByTitle := make(map[string]protocol.AlertSeverity)
	for _, a := range alertsResp.Alerts {
		foundByTitle[a.Title] = a.Severity
	}
	if foundByTitle["Stretch Now"] != protocol.SeverityWarning {
		t.Fatalf("missing hoisted online alert 'Stretch Now' (warning): %+v", foundByTitle)
	}
	if foundByTitle["Top Level Wins"] != protocol.SeverityCritical {
		t.Fatalf("missing precedence online alert 'Top Level Wins' (critical): %+v", foundByTitle)
	}
	if foundByTitle["Offline Break Reminder"] != protocol.SeverityWarning {
		t.Fatalf("missing offline-flushed alert 'Offline Break Reminder' (warning): %+v", foundByTitle)
	}

	var mutedResp struct {
		Alerts []protocol.AlertEnvelope `json:"alerts"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/groups/"+h.groupID+"/alerts?module_id=muted_ext", h.adminJWT, nil, &mutedResp); code != http.StatusOK {
		t.Fatalf("GET muted_ext alerts failed: %d", code)
	}
	if len(mutedResp.Alerts) != 0 {
		t.Fatalf("disabled module muted_ext emitted unexpected alerts: %+v", mutedResp.Alerts)
	}
}

// TestAutonomousQuotaTimerWarnDoesNotClobberHardBlock verifies BE-02 live on AgentRuntime:
// session_limit(1s, cooldown=0, action="warn") + daily_quota(3s, action="hard_block")
// fires WARN at ~1s with NextDeadlineSec > 0 and autonomously escalates to HARD_BLOCK at ~3s with ZERO /control/tick!
func TestAutonomousQuotaTimerWarnDoesNotClobberHardBlock(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
	})
	_, ctrl := startControlAgent(t, h.httpSrv.URL, t.TempDir())
	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	var r1, r2 struct {
		PolicyVersion int64 `json:"policy_version"`
	}
	h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "session_limit", "enabled": true, "priority": 10,
		"payload": map[string]any{
			"package_id": "com.warnclobber.live", "max_continuous_sec": 1, "cooldown_sec": 0, "action": "warn",
		},
	}, &r1)
	h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
		"module_id": "app_usage", "rule_type": "daily_quota", "enabled": true, "priority": 10,
		"payload": map[string]any{
			"package_id": "com.warnclobber.live", "weekday_limit_sec": 3, "weekend_limit_sec": 3, "action": "hard_block",
		},
	}, &r2)
	waitForPolicyVersion(t, h, ctrl.URL, r2.PolicyVersion)

	var sw eval.EvalResult
	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{
		"package_id": "com.warnclobber.live", "display_name": "WarnClobber", "category": "games",
	}, &sw)
	if sw.Decision != eval.DecisionAllow {
		t.Fatalf("expected initial ALLOW, got %+v", sw)
	}

	// Wait up to 2.2s for autonomous Tier 5 WARN (verifying NextDeadlineSec > 0 was folded).
	sawWarn := false
	warnDeadline := time.Now().Add(2200 * time.Millisecond)
	for time.Now().Before(warnDeadline) {
		var st agent.StatusSnapshot
		h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &st)
		if st.LastDecision != nil && st.LastDecision.Decision == eval.DecisionWarn && st.LastDecision.Tier == 5 {
			if st.LastDecision.NextDeadlineSec <= 0 {
				t.Fatalf("Tier 5 WARN clobbered NextDeadlineSec to %d (want >0)", st.LastDecision.NextDeadlineSec)
			}
			sawWarn = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !sawWarn {
		t.Fatal("autonomous quotaTimer did not fire Tier 5 WARN within 2.2s")
	}

	// Wait up to 3.5s more (zero /control/tick!) for autonomous Tier 4 HARD_BLOCK!
	sawHardBlock := false
	blockDeadline := time.Now().Add(3500 * time.Millisecond)
	for time.Now().Before(blockDeadline) {
		var st agent.StatusSnapshot
		h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &st)
		if st.LastDecision != nil && st.LastDecision.Decision == eval.DecisionHardBlock && st.LastDecision.Tier == 4 {
			sawHardBlock = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !sawHardBlock {
		var st agent.StatusSnapshot
		h.doJSON(t, ctrl.URL, "GET", "/control/status", "", nil, &st)
		t.Fatalf("autonomous quotaTimer never escalated to Tier 4 HARD_BLOCK; last_decision=%+v", st.LastDecision)
	}
}

// TestOnlineToOfflinePINLockoutContinuity verifies BE-03:
//  (a) 2 online wrong PINs -> enter standby -> 1 offline wrong PIN immediately triggers 429 PIN_LOCKED (NOT 3 fresh attempts).
//  (b) 3 online wrong PINs (429 PIN_LOCKED) -> enter standby -> BOTH wrong and valid PINs return 429 PIN_LOCKED until lockout expires!
func TestOnlineToOfflinePINLockoutContinuity(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
		c.StandbyDebounceMs = 0
	})
	if code := h.doJSON(t, h.httpSrv.URL, "PUT", "/api/v1/groups/"+h.groupID+"/protection-pin", h.adminJWT, map[string]any{
		"pin": "246810",
	}, nil); code != http.StatusOK {
		t.Fatalf("set protection pin failed: %d", code)
	}

	// Subcase (a): 2 online wrong PINs -> standby -> 1 offline wrong PIN locks immediately!
	t.Run("two_online_failures_then_one_offline_locks", func(t *testing.T) {
		_, ctrl := startControlAgent(t, h.httpSrv.URL, t.TempDir())
		h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, nil)

		for i, wantRem := range []float64{2, 1} {
			var body map[string]any
			code := h.doJSON(t, ctrl.URL, "POST", "/control/verify-pin", "", map[string]any{"pin": "000000"}, &body)
			if code != http.StatusUnauthorized || body["attempts_remaining"] != wantRem {
				t.Fatalf("online attempt #%d: code=%d body=%+v, want 401 rem=%.0f", i+1, code, body, wantRem)
			}
		}
		h.doJSON(t, ctrl.URL, "POST", "/control/standby/enter", "", map[string]any{"skip_debounce": true}, nil)

		// 3rd total attempt while offline in STANDBY_SILENT MUST lock immediately with 429!
		var offBody map[string]any
		code := h.doJSON(t, ctrl.URL, "POST", "/control/verify-pin", "", map[string]any{"pin": "000000"}, &offBody)
		if code != http.StatusTooManyRequests || offBody["verified_offline"] != true {
			t.Fatalf("expected 429 PIN_LOCKED on 3rd failure after 2 online failures, got code=%d body=%+v", code, offBody)
		}
	})

	// Subcase (b): 3 online failures (429) -> standby -> valid PIN MUST STILL return 429!
	t.Run("three_online_failures_lock_blocks_valid_pin_offline", func(t *testing.T) {
		_, ctrl := startControlAgent(t, h.httpSrv.URL, t.TempDir())
		h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, nil)

		for i := 0; i < 2; i++ {
			if code := h.doJSON(t, ctrl.URL, "POST", "/control/verify-pin", "", map[string]any{"pin": "999999"}, nil); code != http.StatusUnauthorized {
				t.Fatalf("online failure #%d expected 401, got %d", i+1, code)
			}
		}
		if code := h.doJSON(t, ctrl.URL, "POST", "/control/verify-pin", "", map[string]any{"pin": "999999"}, nil); code != http.StatusTooManyRequests {
			t.Fatalf("online failure #3 expected 429, got %d", code)
		}

		// Immediately enter STANDBY_SILENT while online 30s lockout is active.
		h.doJSON(t, ctrl.URL, "POST", "/control/standby/enter", "", map[string]any{"skip_debounce": true}, nil)

		for _, pin := range []string{"999999", "246810"} {
			var body map[string]any
			code := h.doJSON(t, ctrl.URL, "POST", "/control/verify-pin", "", map[string]any{"pin": pin}, &body)
			if code != http.StatusTooManyRequests || body["verified_offline"] != true {
				t.Fatalf("pin=%q during mirrored online lockout expected 429 offline, got code=%d body=%+v", pin, code, body)
			}
		}
	})
}

// TestSIGKILLRealTimeSessionCreditsLocalDailyQuotaWithoutDoubleCountingVirtualTicks verifies BE-04:
//  (a) Real-time active session (SegmentAccumulatedMs == 0, 2.2s real time) -> SIGKILL -> restart
//      credits local DailyAppUsedMs >= 2000ms so remaining_sec <= 2 and +2s tick triggers HARD_BLOCK!
//  (b) Virtual-ticked session (SegmentAccumulatedMs == 3000ms already credited) -> SIGKILL -> restart
//      does NOT double-count DailyAppUsedMs!
func TestSIGKILLRealTimeSessionCreditsLocalDailyQuotaWithoutDoubleCountingVirtualTicks(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
	})

	copyDirFiles := func(t *testing.T, src, dst string) {
		t.Helper()
		entries, err := os.ReadDir(src)
		if err != nil {
			t.Fatalf("readdir %s: %v", src, err)
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			b, err := os.ReadFile(filepath.Join(src, ent.Name()))
			if err != nil {
				t.Fatalf("read %s: %v", ent.Name(), err)
			}
			if err := os.WriteFile(filepath.Join(dst, ent.Name()), b, 0o600); err != nil {
				t.Fatalf("write %s: %v", ent.Name(), err)
			}
		}
	}

	// Subcase (a): Real-time session with SegmentAccumulatedMs == 0 -> SIGKILL -> credits local daily usage!
	t.Run("realtime_sigkill_credits_daily_app_used_ms", func(t *testing.T) {
		dir1 := t.TempDir()
		rt1, ctrl1 := startControlAgent(t, h.httpSrv.URL, dir1)
		var pairRes struct {
			DeviceID string `json:"device_id"`
		}
		h.doJSON(t, ctrl1.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

		var rResp struct {
			PolicyVersion int64 `json:"policy_version"`
		}
		h.doJSON(t, h.httpSrv.URL, "POST", "/api/v1/devices/"+pairRes.DeviceID+"/policy/rules", h.adminJWT, map[string]any{
			"module_id": "app_usage", "rule_type": "daily_quota", "enabled": true, "priority": 10,
			"payload": map[string]any{
				"package_id": "com.sigkill.bypass", "weekday_limit_sec": 4, "weekend_limit_sec": 4, "action": "hard_block",
			},
		}, &rResp)
		waitForPolicyVersion(t, h, ctrl1.URL, rResp.PolicyVersion)

		h.doJSON(t, ctrl1.URL, "POST", "/control/app-switch", "", map[string]any{
			"package_id": "com.sigkill.bypass", "display_name": "BypassGame", "category": "games",
		}, nil)
		// Sleep 2.2 real seconds WITHOUT calling /control/tick (so SegmentAccumulatedMs == 0 on disk).
		time.Sleep(2200 * time.Millisecond)

		crashDir := t.TempDir()
		copyDirFiles(t, dir1, crashDir)
		ctrl1.Close()
		rt1.Close("test_cleanup")

		// Restart fresh runtime on crashDir (reconciling the real-time SIGKILL).
		_, ctrl2 := startControlAgent(t, h.httpSrv.URL, crashDir)
		rawUsage, err := os.ReadFile(filepath.Join(crashDir, "usage_state.json"))
		if err != nil {
			t.Fatalf("read reconciled usage_state.json: %v", err)
		}
		var u agent.UsageState
		if err := json.Unmarshal(rawUsage, &u); err != nil {
			t.Fatalf("unmarshal usage_state.json: %v", err)
		}
		if u.DailyAppUsedMs["com.sigkill.bypass"] < 2000 {
			t.Fatalf("expected reconciled DailyAppUsedMs[com.sigkill.bypass] >= 2000, got %d", u.DailyAppUsedMs["com.sigkill.bypass"])
		}
		if u.DailyCategoryUsedMs["games"] < 2000 || u.DailyGlobalUsedMs < 2000 {
			t.Fatalf("expected reconciled category/global used >= 2000, got cat=%d global=%d", u.DailyCategoryUsedMs["games"], u.DailyGlobalUsedMs)
		}

		// Re-open app -> remaining_sec MUST be <= 2, and +2s tick MUST trigger HARD_BLOCK!
		var sw eval.EvalResult
		h.doJSON(t, ctrl2.URL, "POST", "/control/app-switch", "", map[string]any{
			"package_id": "com.sigkill.bypass", "category": "games",
		}, &sw)
		if sw.RemainingSec > 2 || sw.RemainingSec < 0 {
			t.Fatalf("expected remaining_sec <= 2 after 2.2s real-time SIGKILL recovery, got %+v", sw)
		}
		var tickRes agent.TickResult
		h.doJSON(t, ctrl2.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 2}, &tickRes)
		if tickRes.Decision != eval.DecisionHardBlock {
			t.Fatalf("expected HARD_BLOCK after +2s tick post-SIGKILL (total >=4.2s > 4s limit), got %+v", tickRes)
		}
	})

	// Subcase (b): Virtual-ticked session (SegmentAccumulatedMs == 3000ms) -> SIGKILL -> ZERO double-counting!
	t.Run("virtual_tick_sigkill_does_not_double_count", func(t *testing.T) {
		dir1 := t.TempDir()
		rt1, ctrl1 := startControlAgent(t, h.httpSrv.URL, dir1)
		h.doJSON(t, ctrl1.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, nil)

		h.doJSON(t, ctrl1.URL, "POST", "/control/app-switch", "", map[string]any{
			"package_id": "com.sigkill.nodbl", "category": "games",
		}, nil)
		h.doJSON(t, ctrl1.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 3}, nil)

		crashDir := t.TempDir()
		copyDirFiles(t, dir1, crashDir)
		ctrl1.Close()
		rt1.Close("test_cleanup")

		_, _ = startControlAgent(t, h.httpSrv.URL, crashDir)
		rawUsage, _ := os.ReadFile(filepath.Join(crashDir, "usage_state.json"))
		var u agent.UsageState
		_ = json.Unmarshal(rawUsage, &u)
		// Should remain ~3000ms (strictly < 5000ms, never 6000ms double-counted!).
		if got := u.DailyAppUsedMs["com.sigkill.nodbl"]; got < 3000 || got >= 5000 {
			t.Fatalf("expected ~3000ms (no double counting), got %dms", got)
		}
	})
}

// TestVirtualTickNearLocalMidnightDoesNotSpillToYesterday verifies BE-06 part 2:
// At real local time 00:02, ticking +600s and flushing attributes 100% of the 600s session
// to Today on the server's daily summary (0ms spilled to Yesterday) with 0 tamper.clock_skew alerts!
func TestVirtualTickNearLocalMidnightDoesNotSpillToYesterday(t *testing.T) {
	h := setupHarness(t, func(c *config.Config) {
		c.HeartbeatIntervalSec = 30
		c.HeartbeatTimeoutSec = 90
		c.ClockSkewThresholdSec = 60
	})

	// Choose timezone_offset_min in [-720..840] so real UTC now is ~00:02 local time!
	nowUTC := time.Now().UTC()
	utcMin := nowUTC.Hour()*60 + nowUTC.Minute()
	tzMin := 2 - utcMin
	for tzMin < -720 {
		tzMin += 1440
	}
	for tzMin > 840 {
		tzMin -= 1440
	}
	loc := time.FixedZone("device", tzMin*60)
	localToday := nowUTC.In(loc).Format("2006-01-02")
	localYesterday := nowUTC.In(loc).AddDate(0, 0, -1).Format("2006-01-02")

	dataDir := t.TempDir()
	st, err := agent.OpenLocalStore(dataDir)
	if err != nil {
		t.Fatalf("OpenLocalStore: %v", err)
	}
	initUsage, err := st.LoadUsageState(nowUTC)
	if err != nil {
		t.Fatalf("LoadUsageState: %v", err)
	}
	initUsage.TimezoneOffsetMin = tzMin
	initUsage.LocalDate = localToday
	if err := st.SaveUsageState(initUsage); err != nil {
		t.Fatalf("SaveUsageState: %v", err)
	}

	_, ctrl := startControlAgent(t, h.httpSrv.URL, dataDir)
	var pairRes struct {
		DeviceID string `json:"device_id"`
	}
	h.doJSON(t, ctrl.URL, "POST", "/control/pair", "", map[string]any{"pairing_code": h.createPairCode(t)}, &pairRes)

	h.doJSON(t, ctrl.URL, "POST", "/control/app-switch", "", map[string]any{
		"package_id": "com.midnight.tick", "display_name": "MidnightTick", "category": "games",
	}, nil)
	h.doJSON(t, ctrl.URL, "POST", "/control/tick", "", map[string]any{"elapsed_sec": 600}, nil)
	var flushRes agent.FlushResult
	if code := h.doJSON(t, ctrl.URL, "POST", "/control/flush", "", nil, &flushRes); code != http.StatusOK || !flushRes.Flushed {
		t.Fatalf("flush failed: code=%d res=%+v", code, flushRes)
	}

	var sumToday, sumYesterday struct {
		TotalDurationMs int64 `json:"total_duration_ms"`
	}
	if code := h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/modules/app_usage/devices/"+pairRes.DeviceID+"/summary?period=daily&date="+localToday, h.adminJWT, nil, &sumToday); code != http.StatusOK {
		t.Fatalf("GET today summary failed: %d", code)
	}
	if code := h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/modules/app_usage/devices/"+pairRes.DeviceID+"/summary?period=daily&date="+localYesterday, h.adminJWT, nil, &sumYesterday); code != http.StatusOK {
		t.Fatalf("GET yesterday summary failed: %d", code)
	}
	if sumToday.TotalDurationMs < 600000 {
		t.Fatalf("expected >= 600000ms on today (%s), got %dms (yesterday=%dms)", localToday, sumToday.TotalDurationMs, sumYesterday.TotalDurationMs)
	}
	if sumYesterday.TotalDurationMs != 0 {
		t.Fatalf("expected 0ms spilled backwards to yesterday (%s), got %dms", localYesterday, sumYesterday.TotalDurationMs)
	}

	// Verify 0 tamper.clock_skew alerts.
	var alertsResp struct {
		Alerts []protocol.AlertEnvelope `json:"alerts"`
	}
	h.doJSON(t, h.httpSrv.URL, "GET", "/api/v1/groups/"+h.groupID+"/alerts", h.adminJWT, nil, &alertsResp)
	for _, a := range alertsResp.Alerts {
		if a.AlertType == "tamper.clock_skew" {
			t.Fatalf("unexpected tamper.clock_skew alert: %+v", a)
		}
	}
}



