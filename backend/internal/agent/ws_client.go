package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

const wsWriteTimeout = 3 * time.Second

// errNoReconnect marks terminal or server-directed close codes (4001-4005, HTTP 401)
// where automatic reconnect backoff must NOT be scheduled.
var errNoReconnect = errors.New("reconnect suppressed")

// wsSession encapsulates one dialed Device WebSocket connection and its per-connection ack waiters.
type wsSession struct {
	connID string
	conn   *websocket.Conn
	gate   *NetworkGate

	writeMu sync.Mutex

	ackMu         sync.Mutex
	telemetryAcks map[string]chan protocol.TelemetryAckMessage
	standbyAcks   map[int64]chan protocol.StandbyAckMessage
	helloAckCh    chan protocol.HelloAckMessage

	closeCode atomic.Int32
	closeOnce sync.Once
	closedCh  chan struct{}
	readDone  chan struct{}
}

func newWSSession(conn *websocket.Conn, gate *NetworkGate) *wsSession {
	return &wsSession{
		connID:        "conn_" + uuid.NewString(),
		conn:          conn,
		gate:          gate,
		telemetryAcks: make(map[string]chan protocol.TelemetryAckMessage),
		standbyAcks:   make(map[int64]chan protocol.StandbyAckMessage),
		helloAckCh:    make(chan protocol.HelloAckMessage, 1),
		closedCh:      make(chan struct{}),
		readDone:      make(chan struct{}),
	}
}

func (s *wsSession) writeJSON(v any, allowPreStandby bool) error {
	if err := s.gate.AllowWSFrame(allowPreStandby); err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	return s.conn.WriteJSON(v)
}

func (s *wsSession) writeCloseFrame(code int, reason string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	msg := websocket.FormatCloseMessage(code, reason)
	return s.conn.WriteControl(websocket.CloseMessage, msg, time.Now().Add(500*time.Millisecond))
}

func (s *wsSession) closeSocket() {
	s.closeOnce.Do(func() {
		close(s.closedCh)
		_ = s.conn.Close()
	})
}

func (s *wsSession) registerTelemetryAck(batchID string) chan protocol.TelemetryAckMessage {
	ch := make(chan protocol.TelemetryAckMessage, 1)
	s.ackMu.Lock()
	s.telemetryAcks[batchID] = ch
	s.ackMu.Unlock()
	return ch
}

func (s *wsSession) unregisterTelemetryAck(batchID string) {
	s.ackMu.Lock()
	delete(s.telemetryAcks, batchID)
	s.ackMu.Unlock()
}

func (s *wsSession) deliverTelemetryAck(ack protocol.TelemetryAckMessage) {
	s.ackMu.Lock()
	ch, ok := s.telemetryAcks[ack.BatchID]
	if ok {
		delete(s.telemetryAcks, ack.BatchID)
	}
	s.ackMu.Unlock()
	if ok {
		select {
		case ch <- ack:
		default:
		}
	}
}

func (s *wsSession) registerStandbyAck(seq int64) chan protocol.StandbyAckMessage {
	ch := make(chan protocol.StandbyAckMessage, 1)
	s.ackMu.Lock()
	s.standbyAcks[seq] = ch
	s.ackMu.Unlock()
	return ch
}

func (s *wsSession) unregisterStandbyAck(seq int64) {
	s.ackMu.Lock()
	delete(s.standbyAcks, seq)
	s.ackMu.Unlock()
}

func (s *wsSession) deliverStandbyAck(ack protocol.StandbyAckMessage) {
	s.ackMu.Lock()
	ch, ok := s.standbyAcks[ack.StateSeq]
	if ok {
		delete(s.standbyAcks, ack.StateSeq)
	}
	s.ackMu.Unlock()
	if ok {
		select {
		case ch <- ack:
		default:
		}
	}
}

// ComputeReconnectDelay calculates grace-window-aware jittered exponential backoff.
// attempt == 0 targets rapid transient handoff well inside grace_window_sec/2;
// attempt >= 1 grows exponentially capped at 60s, jittered in [0.5, 1.0).
func ComputeReconnectDelay(attempt int, graceWindowSec int, rngFloat float64) time.Duration {
	if rngFloat < 0 {
		rngFloat = 0
	}
	if rngFloat > 1 {
		rngFloat = 1
	}
	jitter := 0.5 + 0.5*rngFloat

	if attempt <= 0 {
		if graceWindowSec <= 0 {
			graceWindowSec = 10
		}
		base := time.Duration(graceWindowSec) * 250 * time.Millisecond // grace / 4
		if base < 200*time.Millisecond {
			base = 200 * time.Millisecond
		}
		if base > time.Second {
			base = time.Second
		}
		return time.Duration(float64(base) * jitter)
	}

	exp := math.Pow(2, float64(attempt))
	baseSec := math.Min(60.0, exp)
	return time.Duration(baseSec * jitter * float64(time.Second))
}

// connectWS dials the Device WebSocket via NetworkGate, sends HELLO, and waits for HELLO_ACK.
// When autoFlush is true, handleHelloAck triggers an async outbox flush if queued events exist.
func (rt *AgentRuntime) connectWS(ctx context.Context, autoFlush bool) error {
	if rt.gate.State() != GateActiveOnline {
		return ErrStandbyNetworkBlocked
	}

	rt.mu.Lock()
	creds := rt.creds
	bundle := rt.bundle
	usage := rt.usage
	monoMs := rt.monoNowMsLocked()
	wallNow := rt.reportedWallTimeLocked()
	perms := usage.Permissions
	var lastExit *protocol.LastExitInfo
	if usage.PendingLastExitInfo != nil {
		cp := *usage.PendingLastExitInfo
		lastExit = &cp
	}
	rt.mu.Unlock()

	if !creds.Paired || creds.DeviceToken == "" {
		return fmt.Errorf("device is not paired: %w", errNoReconnect)
	}

	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+creds.DeviceToken)

	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()

	conn, resp, err := rt.gate.DialWS(dialCtx, rt.wsURL, hdr)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			rt.handlePermanentUnpair("http_401_ws_dial")
			return fmt.Errorf("device token rejected (401): %w: %w", errNoReconnect, err)
		}
		return err
	}

	sess := newWSSession(conn, rt.gate)

	// Install session (superseding any previous connection cleanly).
	rt.mu.Lock()
	if rt.gate.State() != GateActiveOnline || rt.closed {
		rt.mu.Unlock()
		sess.closeSocket()
		return ErrStandbyNetworkBlocked
	}
	prev := rt.activeConn
	rt.activeConn = sess
	rt.mu.Unlock()

	if prev != nil {
		prev.closeSocket()
	}

	// Start readPump before sending HELLO so hello_ack is never missed.
	go rt.readPump(sess)

	hello := protocol.HelloMessage{
		Type:              protocol.MsgTypeHello,
		ProtocolVersion:   1,
		ConnectionID:      sess.connID,
		AppVersion:        AgentVersion,
		Platform:          creds.Platform,
		Capabilities:      append([]string(nil), DefaultCapabilities...),
		PolicyVersion:     bundle.PolicyVersion,
		TimezoneOffsetMin: usage.TimezoneOffsetMin,
		DeviceWallTime:    &wallNow,
		MonotonicUptimeMs: monoMs,
		Permissions:       &perms,
		LastExitInfo:      lastExit,
	}
	if err := sess.writeJSON(hello, false); err != nil {
		sess.closeSocket()
		return err
	}

	waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
	defer waitCancel()

	select {
	case ack := <-sess.helloAckCh:
		rt.handleHelloAck(sess, ack, autoFlush)
		return nil
	case <-sess.closedCh:
		code := int(sess.closeCode.Load())
		switch code {
		case protocol.CloseStandbyQuiesce,
			protocol.CloseSupersededConn,
			protocol.CloseDeviceUnpaired,
			protocol.CloseAuthInvalid,
			protocol.CloseMonitoringPaused:
			return fmt.Errorf("websocket closed before hello_ack (code %d): %w", code, errNoReconnect)
		}
		if rt.gate.State() != GateActiveOnline {
			return fmt.Errorf("websocket closed during standby transition: %w", errNoReconnect)
		}
		return errors.New("websocket closed before hello_ack")
	case <-waitCtx.Done():
		sess.closeSocket()
		return waitCtx.Err()
	}
}

func (rt *AgentRuntime) readPump(sess *wsSession) {
	defer close(sess.readDone)
	defer sess.closeSocket()

	sess.conn.SetReadLimit(2 << 20)
	var closeCode int
	for {
		_, data, err := sess.conn.ReadMessage()
		if err != nil {
			var ce *websocket.CloseError
			if errors.As(err, &ce) {
				closeCode = ce.Code
			}
			break
		}

		// Traffic-piggybacked adaptive heartbeat: reset timer on EVERY inbound WS frame!
		rt.resetHeartbeatTimer()

		var frame protocol.WSFrame
		if err := json.Unmarshal(data, &frame); err != nil {
			continue
		}

		switch frame.Type {
		case protocol.MsgTypeHelloAck:
			var ack protocol.HelloAckMessage
			if err := json.Unmarshal(data, &ack); err == nil {
				select {
				case sess.helloAckCh <- ack:
				default:
				}
			}
		case protocol.MsgTypePong:
			// Heartbeat timer already reset above.
		case protocol.MsgTypeTelemetryAck:
			var ack protocol.TelemetryAckMessage
			if err := json.Unmarshal(data, &ack); err == nil {
				sess.deliverTelemetryAck(ack)
			}
		case protocol.MsgTypeStandbyAck:
			var ack protocol.StandbyAckMessage
			if err := json.Unmarshal(data, &ack); err == nil {
				sess.deliverStandbyAck(ack)
			}
		case protocol.MsgTypePolicyUpdate:
			var msg protocol.PolicyUpdateMessage
			if err := json.Unmarshal(data, &msg); err == nil && msg.PolicyBundle != nil {
				rt.handleIncomingPolicyBundle(sess, *msg.PolicyBundle)
			}
		case protocol.MsgTypeControlCommand:
			var cmd protocol.ControlCommandMessage
			if err := json.Unmarshal(data, &cmd); err == nil {
				rt.handleControlCommand(cmd)
			}
		case protocol.MsgTypeWSError:
			var wsErr protocol.WSErrorMessage
			if err := json.Unmarshal(data, &wsErr); err == nil {
				rt.logger.Warn("server sent ws error frame", "code", wsErr.Code, "message", wsErr.Message)
			}
		}
	}

	// Store closeCode strictly BEFORE defer sess.closeSocket() closes sess.closedCh
	// so connectWS waiters observing <-sess.closedCh always see the authoritative close code.
	if closeCode != 0 {
		sess.closeCode.CompareAndSwap(0, int32(closeCode))
	}
	rt.onWSClosed(sess, closeCode)
}

func (rt *AgentRuntime) sessionOnlineContext(sess *wsSession, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(rt.gate.OnlineContext(), timeout)
	done := make(chan struct{})
	go func() {
		select {
		case <-sess.closedCh:
			cancel()
		case <-done:
		}
	}()
	return ctx, func() {
		close(done)
		cancel()
	}
}

func (rt *AgentRuntime) handleHelloAck(sess *wsSession, ack protocol.HelloAckMessage, autoFlush bool) {
	realNow := rt.realNow()
	var (
		hasIncomingBundle bool
		incomingBundle    protocol.PolicyBundle
		needGroupSync     bool
		hasMissingPerms   bool
	)

	rt.mu.Lock()
	if rt.activeConn != sess {
		rt.mu.Unlock()
		return
	}
	rt.wsConnected = true
	rt.reconnectAttempt = 0
	if ack.Config.HeartbeatIntervalSec > 0 {
		rt.protocolCfg = ack.Config
	}
	if !ack.ServerTime.IsZero() {
		rt.serverTimeOffset = ack.ServerTime.UTC().Sub(realNow)
	}
	if rt.usage.PendingLastExitInfo != nil {
		rt.usage.PendingLastExitInfo = nil
		_ = rt.store.SaveUsageState(rt.usage)
	}
	hasMissingPerms = len(rt.usage.Permissions.Missing()) > 0
	if hasMissingPerms {
		rt.presenceState = protocol.StatePermissionRevoked
	} else {
		rt.presenceState = protocol.StateActive
	}
	targetBundle := rt.bundle
	if !ack.PolicyUpToDate && ack.PolicyBundle != nil {
		incomingBundle = normalizeBundle(*ack.PolicyBundle)
		hasIncomingBundle = true
		targetBundle = incomingBundle
	}
	needGroupSync = (bundleNeedsAppGroups(targetBundle) || len(rt.usage.AppGroups) > 0) &&
		rt.gate.State() == GateActiveOnline && !rt.closed
	rt.mu.Unlock()

	// Synchronously refresh AppGroups BEFORE exposing updated PolicyVersion and sending policy_ack
	// so callers waking from STANDBY or polling policy_version never race stale app_groups.
	if needGroupSync {
		syncCtx, syncCancel := rt.sessionOnlineContext(sess, 2*time.Second)
		_ = rt.fetchAppGroupsOnly(syncCtx)
		syncCancel()
	}

	var (
		needPolicyAck bool
		polVersion    int64
		needFlush     bool
	)
	rt.mu.Lock()
	if rt.activeConn != sess || rt.closed {
		rt.mu.Unlock()
		return
	}
	if hasIncomingBundle {
		rt.bundle = incomingBundle
		rt.syncServerGrantOffsetsLocked(rt.bundle)
		_ = rt.store.SavePolicyBundle(rt.bundle)
		needPolicyAck = true
		polVersion = rt.bundle.PolicyVersion
	}

	// Arm traffic-piggybacked heartbeat timer and re-evaluate active foreground app (including blocked apps!).
	rt.resetHeartbeatTimerLocked()
	urgentFlush, batchFlush := rt.reevaluateActiveAppOnPolicyChangeLocked()
	_ = rt.store.SaveUsageState(rt.usage)

	if autoFlush && rt.gate.State() == GateActiveOnline && rt.creds.Paired {
		needFlush = urgentFlush || batchFlush || len(rt.outbox.Events) > 0
	}
	rt.mu.Unlock()

	if needPolicyAck {
		_ = sess.writeJSON(protocol.PolicyAckMessage{
			Type:          protocol.MsgTypePolicyAck,
			PolicyVersion: polVersion,
		}, false)
		rt.resetHeartbeatTimer()
	}

	if needFlush {
		go rt.flushOutboxAsync(5 * time.Second)
	}
}

func (rt *AgentRuntime) handleIncomingPolicyBundle(sess *wsSession, bundle protocol.PolicyBundle) {
	bundle = normalizeBundle(bundle)

	rt.mu.Lock()
	if rt.closed || rt.activeConn != sess {
		rt.mu.Unlock()
		return
	}
	needGroupSync := (bundleNeedsAppGroups(bundle) || len(rt.usage.AppGroups) > 0) &&
		rt.gate.State() == GateActiveOnline && !rt.closed
	rt.mu.Unlock()

	// Refresh AppGroups before publishing the new bundle and sending policy_ack so live
	// PUT/DELETE app-group mutations propagate immediately with zero race window.
	if needGroupSync {
		syncCtx, syncCancel := rt.sessionOnlineContext(sess, 2*time.Second)
		_ = rt.fetchAppGroupsOnly(syncCtx)
		syncCancel()
	}

	var shouldFlush bool
	rt.mu.Lock()
	if rt.closed || rt.activeConn != sess {
		rt.mu.Unlock()
		return
	}
	rt.bundle = bundle
	rt.syncServerGrantOffsetsLocked(rt.bundle)
	_ = rt.store.SavePolicyBundle(rt.bundle)
	urgentFlush, batchFlush := rt.reevaluateActiveAppOnPolicyChangeLocked()
	_ = rt.store.SaveUsageState(rt.usage)
	if (urgentFlush || batchFlush) && rt.gate.State() == GateActiveOnline && rt.creds.Paired {
		shouldFlush = true
	}
	rt.mu.Unlock()

	_ = sess.writeJSON(protocol.PolicyAckMessage{
		Type:          protocol.MsgTypePolicyAck,
		PolicyVersion: bundle.PolicyVersion,
	}, false)
	rt.resetHeartbeatTimer()

	if shouldFlush {
		go rt.flushOutboxAsync(5 * time.Second)
	}
}

func (rt *AgentRuntime) handleControlCommand(cmd protocol.ControlCommandMessage) {
	switch cmd.CommandType {
	case "pause":
		var payload struct {
			ResumeAt *time.Time `json:"resume_at"`
		}
		_ = json.Unmarshal(cmd.Payload, &payload)
		rt.mu.Lock()
		rt.presenceState = protocol.StatePaused
		rt.pausedUntil = payload.ResumeAt
		rt.mu.Unlock()
	case "unpair":
		rt.handlePermanentUnpair("control_command_unpair")
	case "sync_inventory":
		go func() {
			ctx, cancel := context.WithTimeout(rt.gate.ActiveContext(), 4*time.Second)
			defer cancel()
			_ = rt.syncInventoryToServer(ctx)
		}()
	}
}

func (rt *AgentRuntime) onWSClosed(sess *wsSession, closeCode int) {
	rt.mu.Lock()
	// Pointer fencing: stale superseded connections NEVER mutate current state or schedule reconnects.
	if rt.activeConn != sess {
		rt.mu.Unlock()
		return
	}
	rt.activeConn = nil
	rt.wsConnected = false
	rt.stopHeartbeatTimerLocked()

	if rt.closed || rt.gate.State() != GateActiveOnline {
		rt.mu.Unlock()
		return
	}

	switch closeCode {
	case protocol.CloseStandbyQuiesce: // 4001
		rt.mu.Unlock()
		return
	case protocol.CloseSupersededConn: // 4002
		rt.mu.Unlock()
		return
	case protocol.CloseDeviceUnpaired: // 4003
		rt.mu.Unlock()
		rt.handlePermanentUnpair("ws_4003_unpaired")
		return
	case protocol.CloseAuthInvalid: // 4004
		rt.mu.Unlock()
		return
	case protocol.CloseMonitoringPaused: // 4005
		rt.presenceState = protocol.StatePaused
		rt.stopReconnectTimerLocked()
		if rt.pausedUntil != nil {
			delay := time.Until(*rt.pausedUntil) + 150*time.Millisecond
			if delay < 50*time.Millisecond {
				delay = 50 * time.Millisecond
			}
			rt.armPauseResumeTimerLocked(delay)
		}
		rt.mu.Unlock()
		return
	default:
		if !rt.creds.Paired {
			rt.mu.Unlock()
			return
		}
		rt.scheduleReconnectLocked()
		rt.mu.Unlock()
	}
}

func (rt *AgentRuntime) handlePermanentUnpair(reason string) {
	rt.mu.Lock()
	prev := rt.activeConn
	rt.activeConn = nil
	rt.wsConnected = false
	rt.presenceState = protocol.StateUnpaired
	rt.creds = Credentials{}
	rt.cancelAllTimersLocked()
	_ = rt.store.SaveCredentials(rt.creds)
	rt.mu.Unlock()

	if prev != nil {
		prev.closeSocket()
	}
	rt.logger.Info("device unpaired permanently", "reason", reason)
}

func (rt *AgentRuntime) sendPing(gen uint64) {
	rt.mu.Lock()
	if rt.closed || rt.gate.State() != GateActiveOnline || rt.heartbeatGen != gen || rt.activeConn == nil || !rt.wsConnected {
		rt.mu.Unlock()
		return
	}
	sess := rt.activeConn
	rt.pingSeq++
	seq := rt.pingSeq
	rt.resetHeartbeatTimerLocked()
	rt.mu.Unlock()

	if err := sess.writeJSON(protocol.PingMessage{
		Type: protocol.MsgTypePing,
		Seq:  seq,
	}, false); err != nil {
		sess.closeSocket()
	}
}
