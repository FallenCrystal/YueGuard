package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/fallencrystal/yueguard/internal/modules/appusage/eval"
	"github.com/fallencrystal/yueguard/internal/protocol"
)

// TestEnterStandbyClosesUnackedWSAndCancelsInFlightPreStandbyHTTP verifies Fix 5:
//  1. Calling EnterStandby while WS is dialed and awaiting HELLO_ACK (activeConn != nil, wsConnected == false)
//     MUST close the socket, await readDone, clear activeConn, and leak zero sockets/goroutines into STANDBY_SILENT.
//  2. NetworkGate.DoHTTP entered during PRE_STANDBY_FLUSH MUST still bind activeCtx so EnterStandbySilent()
//     aborts in-flight HTTP calls immediately.
func TestEnterStandbyClosesUnackedWSAndCancelsInFlightPreStandbyHTTP(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	helloReceived := make(chan struct{}, 1)
	serverReadClosed := make(chan struct{}, 1)
	var wsDials atomic.Int64

	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/ws/device" {
			wsDials.Add(1)
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			// Read HELLO and intentionally hold WITHOUT sending HELLO_ACK!
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
			select {
			case helloReceived <- struct{}{}:
			default:
			}
			// Wait until client closes the socket.
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					select {
					case serverReadClosed <- struct{}{}:
					default:
					}
					return
				}
			}
		}
		if r.URL.Path == "/slow-http" {
			// Hang until client cancels request context.
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockSrv.Close()

	rt, err := NewRuntime(Config{
		ServerURL:   mockSrv.URL,
		DataDir:     t.TempDir(),
		ControlAddr: "127.0.0.1:0",
		DeviceName:  "unacked-standby-test",
		Platform:    "linux",
	}, nil)
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer rt.Close("test_done")

	rt.mu.Lock()
	rt.creds = Credentials{
		Paired:      true,
		DeviceID:    "dev_unacked_1",
		DeviceToken: "tok_unacked_1",
		Platform:    "linux",
	}
	rt.protocolCfg.StandbyDebounceMs = 0
	rt.mu.Unlock()

	// Start connectWS in background; server will accept & read HELLO but withhold HELLO_ACK.
	connErrCh := make(chan error, 1)
	go func() {
		connErrCh <- rt.connectWS(context.Background(), true)
	}()

	select {
	case <-helloReceived:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for mock WS server to receive HELLO")
	}

	// Confirm un-ACKed state: activeConn != nil while wsConnected == false.
	rt.mu.Lock()
	sess := rt.activeConn
	wsConn := rt.wsConnected
	rt.mu.Unlock()
	if sess == nil || wsConn {
		t.Fatalf("expected activeConn != nil and wsConnected == false before EnterStandby, got sess=%v wsConn=%v", sess != nil, wsConn)
	}

	// EnterStandby MUST tear down the un-ACKed wsSession and wait for readDone BEFORE STANDBY_SILENT.
	res, err := rt.EnterStandby(context.Background(), "screen_off", true)
	if err != nil {
		t.Fatalf("EnterStandby: %v", err)
	}
	if res.NetworkGateState != GateStandbySilent || res.StandbyAckReceived {
		t.Fatalf("expected STANDBY_SILENT without standby_ack, got %+v", res)
	}

	// readDone MUST already be closed (zero leaked readPump goroutine in STANDBY_SILENT!).
	select {
	case <-sess.readDone:
	default:
		t.Fatal("un-ACKed wsSession readDone was NOT closed before EnterStandby returned")
	}

	// Server side MUST observe TCP/WS close promptly.
	select {
	case <-serverReadClosed:
	case <-time.After(1 * time.Second):
		t.Fatal("server never observed un-ACKed WS socket closure on EnterStandby")
	}

	// connectWS MUST exit cleanly with errNoReconnect / ErrStandbyNetworkBlocked (no reconnect timer!).
	select {
	case cErr := <-connErrCh:
		if !errors.Is(cErr, errNoReconnect) && !errors.Is(cErr, ErrStandbyNetworkBlocked) {
			t.Fatalf("expected errNoReconnect or ErrStandbyNetworkBlocked from connectWS, got %v", cErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("connectWS did not return after EnterStandby closed un-ACKed WS")
	}

	rt.mu.Lock()
	leakedConn := rt.activeConn
	leakedReconn := rt.reconnectTimer
	rt.mu.Unlock()
	if leakedConn != nil || leakedReconn != nil {
		t.Fatalf("expected nil activeConn & reconnectTimer in STANDBY_SILENT, got conn=%v reconn=%v", leakedConn != nil, leakedReconn != nil)
	}

	// Part B: Verify NetworkGate.DoHTTP entered during PRE_STANDBY_FLUSH binds activeCtx and aborts on EnterStandbySilent!
	gate := NewNetworkGate()
	defer gate.Close()
	if already := gate.BeginPreStandbyFlush(); already {
		t.Fatal("expected BeginPreStandbyFlush already=false")
	}
	req, err := http.NewRequest(http.MethodGet, mockSrv.URL+"/slow-http", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	httpDone := make(chan error, 1)
	go func() {
		resp, doErr := gate.DoHTTP(context.Background(), req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		httpDone <- doErr
	}()

	time.Sleep(60 * time.Millisecond)
	gate.EnterStandbySilent()

	select {
	case doErr := <-httpDone:
		if doErr == nil {
			t.Fatal("expected in-flight PRE_STANDBY_FLUSH HTTP call to abort on EnterStandbySilent")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("in-flight PRE_STANDBY_FLUSH HTTP call was NOT aborted by EnterStandbySilent!")
	}
}

// TestAlignedEvalClockAcrossLocalMidnightWithServerTimeOffset verifies Fix 6:
// When serverTimeOffset places alignedEvalNow on a different local calendar date than raw evalNow,
// HandleAppSwitch and HandleTick MUST NOT fight over LocalDate or wipe accumulated daily usage.
func TestAlignedEvalClockAcrossLocalMidnightWithServerTimeOffset(t *testing.T) {
	rt, err := NewRuntime(Config{
		ServerURL:   "http://127.0.0.1:1",
		DataDir:     t.TempDir(),
		ControlAddr: "127.0.0.1:0",
		DeviceName:  "midnight-offset-test",
		Platform:    "linux",
	}, nil)
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer rt.Close("test_done")

	rt.mu.Lock()
	// Shift serverTimeOffset by +25 hours so alignedEvalNow is GUARANTEED to be on the next local date
	// relative to raw evalNow at every hour of the day!
	rt.serverTimeOffset = 25 * time.Hour
	rt.usage.TimezoneOffsetMin = 0
	rt.bundle = protocol.PolicyBundle{
		PolicyVersion: 1,
		Rules: []protocol.PolicyRule{
			{
				ID:            "r_dq_mid",
				ModuleID:      eval.ModuleID,
				RuleType:      eval.RuleTypeDailyQuota,
				SchemaVersion: 1,
				Enabled:       true,
				Priority:      10,
				Payload:       json.RawMessage(`{"package_id":"com.midnight.game","weekday_limit_sec":30,"weekend_limit_sec":30,"action":"hard_block"}`),
			},
		},
	}
	rt.mu.Unlock()

	ctx := context.Background()

	// Session 1: switch to com.midnight.game and tick 15s
	res1, err := rt.HandleAppSwitch(ctx, AppSwitchEvent{PackageID: "com.midnight.game", Category: "games"})
	if err != nil || res1.Decision != eval.DecisionAllow {
		t.Fatalf("switch 1 expected ALLOW, got err=%v res=%+v", err, res1)
	}
	tick1, err := rt.HandleTick(ctx, 15)
	if err != nil || tick1.Decision != eval.DecisionAllow || tick1.UsedTodaySec < 15 {
		t.Fatalf("tick 1 expected ALLOW with used>=15s, got err=%v res=%+v", err, tick1)
	}

	// Switch away and back (previously wiped DailyAppUsedMs to 0 when serverTimeOffset crossed midnight!).
	if _, err := rt.HandleAppSwitch(ctx, AppSwitchEvent{PackageID: "com.other.app", Category: "other"}); err != nil {
		t.Fatalf("switch away: %v", err)
	}
	res2, err := rt.HandleAppSwitch(ctx, AppSwitchEvent{PackageID: "com.midnight.game", Category: "games"})
	if err != nil || res2.Decision != eval.DecisionAllow {
		t.Fatalf("switch back expected ALLOW, got err=%v res=%+v", err, res2)
	}

	rt.mu.Lock()
	accumMs := rt.usage.DailyAppUsedMs["com.midnight.game"]
	rt.mu.Unlock()
	if accumMs < 15000 {
		t.Fatalf("expected DailyAppUsedMs >= 15000ms preserved across app switches with serverTimeOffset, got %dms", accumMs)
	}

	// Tick another 15s -> total 30s -> MUST trigger HARD_BLOCK daily_quota_exhausted!
	tick2, err := rt.HandleTick(ctx, 15)
	if err != nil {
		t.Fatalf("tick 2: %v", err)
	}
	if tick2.Decision != eval.DecisionHardBlock || tick2.Reason != "daily_quota_exhausted" || tick2.UsedTodaySec < 30 {
		t.Fatalf("expected HARD_BLOCK daily_quota_exhausted at >=30s, got %+v", tick2)
	}
}

// TestCloseCodes4004And4005And4002AbortReconnectDuringHello verifies Fix 7:
// Mock WS server closing HELLO with 4004, 4005, or 4002 MUST NOT trigger a reconnect loop
// on Start(), WakeFromStandby(), or Pair() (strictly wsDialCount == 1 per attempt).
func TestCloseCodes4004And4005And4002AbortReconnectDuringHello(t *testing.T) {
	cases := []struct {
		name      string
		closeCode int
		reason    string
		wantState protocol.PresenceState
	}{
		{"4004_AUTH_INVALID", protocol.CloseAuthInvalid, protocol.CloseReasonAuthInvalid, protocol.StateActive},
		{"4005_MONITORING_PAUSED", protocol.CloseMonitoringPaused, protocol.CloseReasonMonitoringPaused, protocol.StatePaused},
		{"4002_SUPERSEDED_CONNECTION", protocol.CloseSupersededConn, protocol.CloseReasonSupersededConn, protocol.StateActive},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
			var wsDialCount atomic.Int64

			mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/ws/device" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				wsDialCount.Add(1)
				conn, err := upgrader.Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				_, _, _ = conn.ReadMessage() // Read HELLO
				msg := websocket.FormatCloseMessage(tc.closeCode, tc.reason)
				_ = conn.WriteControl(websocket.CloseMessage, msg, time.Now().Add(time.Second))
				time.Sleep(50 * time.Millisecond)
			}))
			defer mockSrv.Close()

			dataDir := t.TempDir()
			st, err := OpenLocalStore(dataDir)
			if err != nil {
				t.Fatalf("OpenLocalStore: %v", err)
			}
			_ = st.SaveCredentials(Credentials{
				Paired:      true,
				DeviceID:    "dev_close_test",
				DeviceToken: "tok_close_test",
				Platform:    "linux",
			})

			rt, err := NewRuntime(Config{
				ServerURL:   mockSrv.URL,
				DataDir:     dataDir,
				ControlAddr: "127.0.0.1:0",
				DeviceName:  "close-code-test",
				Platform:    "linux",
			}, nil)
			if err != nil {
				t.Fatalf("NewRuntime: %v", err)
			}
			defer rt.Close("test_done")

			// Set fast grace window so any accidental reconnect backoff would fire within 100-250ms.
			rt.mu.Lock()
			rt.protocolCfg.GraceWindowSec = 1
			rt.protocolCfg.StandbyDebounceMs = 0
			rt.mu.Unlock()

			// 1. Start() -> dials ONCE, receives tc.closeCode, MUST NOT schedule reconnect!
			if err := rt.Start(context.Background()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			time.Sleep(500 * time.Millisecond)
			if got := wsDialCount.Load(); got != 1 {
				t.Fatalf("%s on Start(): expected wsDialCount == 1 (zero reconnect loop), got %d", tc.name, got)
			}
			rt.mu.Lock()
			reconnTimer := rt.reconnectTimer
			pres := rt.presenceState
			rt.mu.Unlock()
			if reconnTimer != nil {
				t.Fatalf("%s on Start(): expected nil reconnectTimer", tc.name)
			}
			if pres != tc.wantState {
				t.Fatalf("%s on Start(): expected presence=%s, got %s", tc.name, tc.wantState, pres)
			}

			// 2. EnterStandby + WakeFromStandby() -> dials ONCE more (total == 2), MUST NOT schedule reconnect!
			if _, err := rt.EnterStandby(context.Background(), "screen_off", true); err != nil {
				t.Fatalf("EnterStandby: %v", err)
			}
			if _, err := rt.WakeFromStandby(context.Background()); err != nil {
				t.Fatalf("WakeFromStandby: %v", err)
			}
			time.Sleep(500 * time.Millisecond)
			if got := wsDialCount.Load(); got != 2 {
				t.Fatalf("%s on WakeFromStandby(): expected wsDialCount == 2 (1 on Start + 1 on Wake, zero loop), got %d", tc.name, got)
			}
			rt.mu.Lock()
			reconnTimer = rt.reconnectTimer
			rt.mu.Unlock()
			if reconnTimer != nil {
				t.Fatalf("%s on WakeFromStandby(): expected nil reconnectTimer", tc.name)
			}
		})
	}
}

// TestExpiredServerGrantNeverRevivedByVirtualTickOffset verifies Fix It2-D4 safety invariants:
//  1. An already-expired server grant (ExpiresAt <= serverAdjustedRealNow) arriving while
//     virtualTickOffset > 0 MUST receive offset 0 and MUST NEVER be revived.
//  2. A valid server grant observed BEFORE a virtual tick (offset 0) MUST expire once
//     virtualTickOffset advances past its duration (never retroactively shifted).
//  3. Removing a grant from bundle.ActiveGrants prunes its entry from serverGrantVirtualOffset.
func TestExpiredServerGrantNeverRevivedByVirtualTickOffset(t *testing.T) {
	rt, err := NewRuntime(Config{
		ServerURL:   "http://127.0.0.1:1",
		DataDir:     t.TempDir(),
		ControlAddr: "127.0.0.1:0",
		DeviceName:  "expired-grant-test",
		Platform:    "linux",
	}, nil)
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer rt.Close("test_done")

	blockRule := protocol.PolicyRule{
		ID:            "r_blk_1",
		ModuleID:      eval.ModuleID,
		RuleType:      eval.RuleTypeBlocklist,
		SchemaVersion: 1,
		Enabled:       true,
		Priority:      100,
		Payload:       json.RawMessage(`{"package_id":"com.exp.game","action":"hard_block"}`),
	}

	// Case 1: Agent already ticked +1805s; an ALREADY-EXPIRED grant (ExpiresAt = now - 5s) arrives -> NEVER revived!
	rt.mu.Lock()
	rt.virtualTickOffset = 1805 * time.Second
	nowServer := rt.serverAdjustedRealNowLocked()
	rt.bundle = protocol.PolicyBundle{
		PolicyVersion: 2,
		Rules:         []protocol.PolicyRule{blockRule},
		ActiveGrants: []protocol.TemporaryGrant{
			{
				ID:                "grt_already_expired",
				ModuleID:          eval.ModuleID,
				GrantType:         "extra_time",
				DurationSec:       600,
				OverrideHardBlock: true,
				ExpiresAt:         nowServer.Add(-5 * time.Second),
				Payload:           json.RawMessage(`{"package_id":"com.exp.game"}`),
			},
		},
	}
	rt.syncServerGrantOffsetsLocked(rt.bundle)
	if off := rt.serverGrantVirtualOffset["grt_already_expired"]; off != 0 {
		rt.mu.Unlock()
		t.Fatalf("expected offset 0 for already-expired server grant, got %v", off)
	}
	resExpired := rt.evaluateCurrentLocked("com.exp.game", "games")
	rt.mu.Unlock()
	if resExpired.Decision != eval.DecisionHardBlock {
		t.Fatalf("already-expired server grant was wrongly revived under virtualTickOffset! got %+v", resExpired)
	}

	// Case 2: Valid grant installed BEFORE tick (virtualTickOffset == 0) gets offset 0 and MUST expire after +605s tick.
	rt.mu.Lock()
	rt.virtualTickOffset = 0
	nowServer = rt.serverAdjustedRealNowLocked()
	rt.bundle = protocol.PolicyBundle{
		PolicyVersion: 3,
		Rules:         []protocol.PolicyRule{blockRule},
		ActiveGrants: []protocol.TemporaryGrant{
			{
				ID:                "grt_before_tick",
				ModuleID:          eval.ModuleID,
				GrantType:         "extra_time",
				DurationSec:       600,
				OverrideHardBlock: true,
				ExpiresAt:         nowServer.Add(600 * time.Second),
				Payload:           json.RawMessage(`{"package_id":"com.exp.game"}`),
			},
		},
	}
	rt.syncServerGrantOffsetsLocked(rt.bundle)
	if _, pruned := rt.serverGrantVirtualOffset["grt_already_expired"]; pruned {
		rt.mu.Unlock()
		t.Fatal("expected removed grant grt_already_expired to be pruned from serverGrantVirtualOffset")
	}
	if off := rt.serverGrantVirtualOffset["grt_before_tick"]; off != 0 {
		rt.mu.Unlock()
		t.Fatalf("expected offset 0 for grant observed at virtualTickOffset=0, got %v", off)
	}
	resBeforeTick := rt.evaluateCurrentLocked("com.exp.game", "games")
	if resBeforeTick.Decision != eval.DecisionAllow || resBeforeTick.Tier != 2 {
		rt.mu.Unlock()
		t.Fatalf("expected Tier 2 ALLOW before tick, got %+v", resBeforeTick)
	}

	// Advance virtualTickOffset by +605s -> grt_before_tick MUST expire (NOT get shifted retroactively!).
	rt.virtualTickOffset = 605 * time.Second
	resAfterTick := rt.evaluateCurrentLocked("com.exp.game", "games")
	rt.mu.Unlock()
	if resAfterTick.Decision != eval.DecisionHardBlock {
		t.Fatalf("expected grant observed before tick to expire after +605s tick, got %+v", resAfterTick)
	}
}

// TestBundleNeedsAppGroupsForGrants verifies Fix It2-D5 across nested target, flat target_type,
// shorthand app_group_id (even with empty package_id), and unrelated module grants.
func TestBundleNeedsAppGroupsForGrants(t *testing.T) {
	cases := []struct {
		name   string
		bundle protocol.PolicyBundle
		want   bool
	}{
		{
			name: "nested target app_group in grant",
			bundle: protocol.PolicyBundle{
				ActiveGrants: []protocol.TemporaryGrant{
					{ID: "g1", ModuleID: eval.ModuleID, Payload: json.RawMessage(`{"target":{"type":"app_group","value":"ag_1"}}`)},
				},
			},
			want: true,
		},
		{
			name: "flat target_type app_group in grant",
			bundle: protocol.PolicyBundle{
				ActiveGrants: []protocol.TemporaryGrant{
					{ID: "g2", ModuleID: eval.ModuleID, Payload: json.RawMessage(`{"target_type":"app_group","target_value":"ag_2"}`)},
				},
			},
			want: true,
		},
		{
			name: "shorthand app_group_id in grant",
			bundle: protocol.PolicyBundle{
				ActiveGrants: []protocol.TemporaryGrant{
					{ID: "g3", ModuleID: eval.ModuleID, Payload: json.RawMessage(`{"app_group_id":"ag_3"}`)},
				},
			},
			want: true,
		},
		{
			name: "shorthand app_group_id alongside empty package_id",
			bundle: protocol.PolicyBundle{
				ActiveGrants: []protocol.TemporaryGrant{
					{ID: "g4", ModuleID: eval.ModuleID, Payload: json.RawMessage(`{"package_id":"","app_group_id":"ag_4"}`)},
				},
			},
			want: true,
		},
		{
			name: "package grant only does not need app groups",
			bundle: protocol.PolicyBundle{
				ActiveGrants: []protocol.TemporaryGrant{
					{ID: "g5", ModuleID: eval.ModuleID, Payload: json.RawMessage(`{"package_id":"com.foo.bar"}`)},
				},
			},
			want: false,
		},
		{
			name: "other module app_group grant ignored",
			bundle: protocol.PolicyBundle{
				ActiveGrants: []protocol.TemporaryGrant{
					{ID: "g6", ModuleID: "other_mod", Payload: json.RawMessage(`{"app_group_id":"ag_6"}`)},
				},
			},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := bundleNeedsAppGroups(tc.bundle); got != tc.want {
				t.Fatalf("bundleNeedsAppGroups(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

// TestLocalMidnightRolloverOnAppSwitchAndQuotaTimer verifies BE-06 part 1:
//  1. HandleAppSwitch(advance_sec=600) spanning 23:55 -> 00:05 rolls LocalDate to Day 2
//     and credits the ~300s post-midnight slice to Day 2 instead of wiping it to 0.
//  2. onQuotaTimerFired across local midnight similarly rolls LocalDate and preserves post-midnight usage.
func TestLocalMidnightRolloverOnAppSwitchAndQuotaTimer(t *testing.T) {
	computeTZForLocalMinute := func(targetMinOfDay int) (int, string, string) {
		nowUTC := time.Now().UTC()
		utcMin := nowUTC.Hour()*60 + nowUTC.Minute()
		tzMin := targetMinOfDay - utcMin
		for tzMin < -720 {
			tzMin += 1440
		}
		for tzMin > 840 {
			tzMin -= 1440
		}
		loc := time.FixedZone("device", tzMin*60)
		day1 := nowUTC.In(loc).Format("2006-01-02")
		day2 := nowUTC.In(loc).AddDate(0, 0, 1).Format("2006-01-02")
		return tzMin, day1, day2
	}

	t.Run("HandleAppSwitch_advance_sec_across_midnight_credits_day2", func(t *testing.T) {
		rt, err := NewRuntime(Config{
			ServerURL:   "http://127.0.0.1:1",
			DataDir:     t.TempDir(),
			ControlAddr: "127.0.0.1:0",
			DeviceName:  "midnight-switch-test",
			Platform:    "linux",
		}, nil)
		if err != nil {
			t.Fatalf("NewRuntime: %v", err)
		}
		defer rt.Close("test_done")

		tzMin, day1, day2 := computeTZForLocalMinute(23*60 + 55) // 23:55 local
		rt.mu.Lock()
		rt.usage.TimezoneOffsetMin = tzMin
		rt.usage.LocalDate = day1
		rt.bundle = protocol.PolicyBundle{
			PolicyVersion: 1,
			Rules: []protocol.PolicyRule{{
				ID: "r_dq_600", ModuleID: eval.ModuleID, RuleType: eval.RuleTypeDailyQuota,
				SchemaVersion: 1, Enabled: true, Priority: 10,
				Payload: json.RawMessage(`{"package_id":"com.mid.app","weekday_limit_sec":600,"weekend_limit_sec":600,"action":"hard_block"}`),
			}},
		}
		rt.mu.Unlock()

		// Open com.mid.app at 23:55 local (Day 1).
		res1, err := rt.HandleAppSwitch(context.Background(), AppSwitchEvent{
			PackageID: "com.mid.app", DisplayName: "MidApp", Category: "games",
		})
		if err != nil || res1.Decision != eval.DecisionAllow || res1.RemainingSec != 600 {
			t.Fatalf("initial switch expected ALLOW rem=600, got res=%+v err=%v", res1, err)
		}

		// Switch with advance_sec=600 (23:55 -> 00:05 Day 2).
		res2, err := rt.HandleAppSwitch(context.Background(), AppSwitchEvent{
			PackageID: "com.mid.app", DisplayName: "MidApp", Category: "games", AdvanceSec: 600,
		})
		if err != nil {
			t.Fatalf("advance_sec switch: %v", err)
		}

		rt.mu.Lock()
		gotDate := rt.usage.LocalDate
		gotDay2Ms := rt.usage.DailyAppUsedMs["com.mid.app"]
		rt.mu.Unlock()

		if gotDate != day2 {
			t.Fatalf("expected LocalDate rolled to %s, got %s", day2, gotDate)
		}
		// 23:55:xx + 600s -> 00:05:xx (~300s to 360s post-midnight); MUST NOT be wiped to 0!
		if gotDay2Ms < 240_000 || gotDay2Ms > 365_000 {
			t.Fatalf("expected Day 2 DailyAppUsedMs in [240000..365000]ms, got %dms", gotDay2Ms)
		}
		if res2.RemainingSec > 360 || res2.RemainingSec < 235 {
			t.Fatalf("expected remaining_sec on Day 2 in [235..360], got %+v", res2)
		}
	})

	t.Run("onQuotaTimerFired_across_midnight_preserves_day2_usage", func(t *testing.T) {
		rt, err := NewRuntime(Config{
			ServerURL:   "http://127.0.0.1:1",
			DataDir:     t.TempDir(),
			ControlAddr: "127.0.0.1:0",
			DeviceName:  "midnight-timer-test",
			Platform:    "linux",
		}, nil)
		if err != nil {
			t.Fatalf("NewRuntime: %v", err)
		}
		defer rt.Close("test_done")

		tzMin, day1, day2 := computeTZForLocalMinute(23*60 + 55) // 23:55 local
		rt.mu.Lock()
		rt.usage.TimezoneOffsetMin = tzMin
		rt.usage.LocalDate = day1
		rt.bundle = protocol.PolicyBundle{
			PolicyVersion: 1,
			Rules: []protocol.PolicyRule{{
				ID: "r_dq_600", ModuleID: eval.ModuleID, RuleType: eval.RuleTypeDailyQuota,
				SchemaVersion: 1, Enabled: true, Priority: 10,
				Payload: json.RawMessage(`{"package_id":"com.mid.timer","weekday_limit_sec":600,"weekend_limit_sec":600,"action":"hard_block"}`),
			}},
		}
		rt.mu.Unlock()

		if _, err := rt.HandleAppSwitch(context.Background(), AppSwitchEvent{
			PackageID: "com.mid.timer", Category: "games",
		}); err != nil {
			t.Fatalf("initial switch: %v", err)
		}

		// Simulate clock advancing across midnight before quotaTimer callback fires.
		rt.mu.Lock()
		rt.virtualTickOffset += 600 * time.Second
		gen := rt.quotaGen
		rt.mu.Unlock()

		rt.onQuotaTimerFired(gen)

		rt.mu.Lock()
		gotDate := rt.usage.LocalDate
		gotDay2Ms := rt.usage.DailyAppUsedMs["com.mid.timer"]
		dec := rt.lastDecision
		rt.mu.Unlock()

		if gotDate != day2 {
			t.Fatalf("expected LocalDate=%s after quotaTimer across midnight, got %s", day2, gotDate)
		}
		if gotDay2Ms < 240_000 || gotDay2Ms > 365_000 {
			t.Fatalf("expected Day 2 usage ~300s preserved by onQuotaTimerFired, got %dms", gotDay2Ms)
		}
		if dec == nil || dec.RemainingSec > 360 || dec.RemainingSec < 235 {
			t.Fatalf("expected Day 2 remaining_sec ~300s after onQuotaTimerFired, got %+v", dec)
		}
	})
}


