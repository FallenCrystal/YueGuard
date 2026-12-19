package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/fallencrystal/yueguard/internal/modules/appusage/eval"
	"github.com/fallencrystal/yueguard/internal/protocol"
)

const maxTelemetryBatchEvents = 500

// StatusSnapshot is returned by GET /control/status.
type StatusSnapshot struct {
	Paired                 bool                       `json:"paired"`
	DeviceID               string                     `json:"device_id"`
	PresenceState          protocol.PresenceState     `json:"presence_state"`
	NetworkGateState       GateState                  `json:"network_gate_state"`
	WSConnected            bool                       `json:"ws_connected"`
	PolicyVersion          int64                      `json:"policy_version"`
	PolicyHash             string                     `json:"policy_hash"`
	ActiveApp              string                     `json:"active_app"`
	StandbyBlockedAttempts int64                      `json:"standby_blocked_attempts"`
	OutboxLen              int                        `json:"outbox_len"`
	NetworkRequestsSent    int64                      `json:"network_requests_sent"`
	WSFramesSent           int64                      `json:"ws_frames_sent"`
	Permissions            protocol.DevicePermissions `json:"permissions"`
	LastDecision           *eval.EvalResult           `json:"last_decision"`
}

// TickResult is returned by POST /control/tick.
type TickResult struct {
	ActiveApp        string        `json:"active_app"`
	Decision         eval.Decision `json:"decision"`
	RuleID           string        `json:"rule_id,omitempty"`
	RuleType         string        `json:"rule_type,omitempty"`
	Reason           string        `json:"reason"`
	UsedTodaySec     int64         `json:"used_today_sec"`
	RemainingSec     int64         `json:"remaining_sec"`
	WarnThresholdSec int64         `json:"warn_threshold_sec,omitempty"`
}

// FlushResult is returned by POST /control/flush.
type FlushResult struct {
	Flushed      bool `json:"flushed"`
	Accepted     int  `json:"accepted"`
	Deduplicated int  `json:"deduplicated"`
	OutboxLen    int  `json:"outbox_len"`
}

// OfflineUnlockResult is returned by POST /control/offline-unlock.
type OfflineUnlockResult struct {
	Unlocked          bool                    `json:"unlocked"`
	DurationBucketMin int                     `json:"duration_bucket_min"`
	DurationSec       int                     `json:"duration_sec"`
	Grant             protocol.TemporaryGrant `json:"grant"`
	Decision          *eval.EvalResult        `json:"decision,omitempty"`
}

// VerifyPINResponse captures online or offline Guardian PIN verification output.
type VerifyPINResponse struct {
	StatusCode        int
	Body              map[string]any
}

// AgentRuntime executes the complete Guarded runtime (NetworkGate, durable store, offline 7-tier enforcer,
// single-timer quota scheduler, coalesced outbox, adaptive heartbeat, and SIGKILL recovery).
type AgentRuntime struct {
	cfg    Config
	wsURL  string
	store  *LocalStore
	gate   *NetworkGate
	logger *slog.Logger

	bootMono time.Time

	// Strict acyclic lock hierarchy:
	// standbyMu -> flushMu -> mu -> gate.mu (leaf)
	// debounceMu, wsSession.writeMu, wsSession.ackMu are independent leaf locks.
	standbyMu sync.Mutex // serializes EnterStandby / WakeFromStandby network sequences
	flushMu   sync.Mutex // serializes FlushOutbox so concurrent callers never transmit duplicate batches

	mu sync.Mutex

	creds        Credentials
	bundle       protocol.PolicyBundle
	outbox       OutboxFile
	redeemed     RedeemedCodesFile
	usage        UsageState
	protocolCfg  protocol.ProtocolConfig

	presenceState     protocol.PresenceState
	pausedUntil       *time.Time
	wsConnected       bool
	activeConn        *wsSession
	activeApp         string
	activeAppCategory string
	lastDecision      *eval.EvalResult
	lastStandbyAck    bool
	pingSeq           int64

	// Strictly separated clocks (see Explorer 2 Discovery A):
	// - virtualTickOffset: mutated ONLY by /control/tick & /control/app-switch{advance_sec}
	// - clockSkewOffset:   mutated ONLY by /control/clock-skew (affects DeviceWallTime & OccurredAt)
	// - serverTimeOffset:  learned from hello_ack.server_time - realNow (used for HMAC offline unlock)
	virtualTickOffset time.Duration
	clockSkewOffset   time.Duration
	serverTimeOffset  time.Duration

	// Strictly in-memory per-grant virtualTickOffset snapshot (NEVER persisted to disk, matching
	// virtualTickOffset which resets to 0 on process restart) so server-issued TemporaryGrants
	// arriving after /control/tick align with alignedEvalNowLocked() without reviving expired grants.
	serverGrantVirtualOffset map[string]time.Duration

	// Single-shot generation-guarded timers (ZERO time.NewTicker loops anywhere!)
	heartbeatTimer *time.Timer
	heartbeatGen   uint64

	flushTimer *time.Timer
	flushGen   uint64

	quotaTimer *time.Timer
	quotaGen   uint64

	reconnectTimer   *time.Timer
	reconnectGen     uint64
	reconnectAttempt int

	pauseTimer *time.Timer
	pauseGen   uint64

	debounceMu       sync.Mutex
	debounceCancelCh chan struct{}

	lastAccountedMonoMs   int64
	lastAccountedRealNano int64
	lastAccountedEvalUTC  time.Time

	closed      bool
	shutdownCh  chan struct{}
	shutdownOnce sync.Once
}

// NewRuntime initializes AgentRuntime, loads durable state from --data-dir, and performs SIGKILL crash recovery.
func NewRuntime(cfg Config, logger *slog.Logger) (*AgentRuntime, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	wsURL, err := DeriveWSURL(cfg.ServerURL)
	if err != nil {
		return nil, err
	}
	st, err := OpenLocalStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}

	now := time.Now().UTC()
	creds, err := st.LoadCredentials()
	if err != nil {
		return nil, fmt.Errorf("load credentials: %w", err)
	}
	bundle, err := st.LoadPolicyBundle()
	if err != nil {
		return nil, fmt.Errorf("load policy_bundle: %w", err)
	}
	outbox, err := st.LoadOutbox()
	if err != nil {
		return nil, fmt.Errorf("load outbox: %w", err)
	}
	redeemed, err := st.LoadRedeemedCodes()
	if err != nil {
		return nil, fmt.Errorf("load redeemed codes: %w", err)
	}
	usage, err := st.LoadUsageState(now)
	if err != nil {
		return nil, fmt.Errorf("load usage state: %w", err)
	}

	// Genuine SIGKILL / ungraceful crash detection!
	var dirtyUsage bool
	if prevMarker, exists, err := st.LoadRuntimeMarker(); err == nil && exists && !prevMarker.CleanExit {
		if !prevMarker.WasStandby {
			exitTS := prevMarker.LastSeenAt
			if exitTS.IsZero() {
				exitTS = now
			}
			usage.PendingLastExitInfo = &protocol.LastExitInfo{
				Reason:      "sigkill",
				ExitTS:      exitTS.UTC().Format(time.RFC3339),
				Description: fmt.Sprintf("previous agent pid %d exited ungracefully", prevMarker.PID),
			}
			dirtyUsage = true
		}
	}

	// Defensively reconcile any lingering ActiveSession regardless of prevMarker.CleanExit
	// so stale bootMono references NEVER survive restarts, and clamp endedAt <= now so virtual
	// /control/tick durations or backward wall-clock steps NEVER emit future-dated telemetry.
	if usage.ActiveSession != nil {
		s := usage.ActiveSession
		hadAccumulated := s.SegmentAccumulatedMs > 0
		durMs := s.SegmentAccumulatedMs
		if durMs <= 0 {
			elapsed := now.Sub(s.SegmentStartedAt).Milliseconds()
			if elapsed > 0 && elapsed < 7*24*3600*1000 {
				durMs = elapsed
			} else {
				durMs = 1000
			}
		}
		if durMs > 7*24*3600*1000 {
			durMs = 7 * 24 * 3600 * 1000
		}
		startedAt := s.SegmentStartedAt
		if startedAt.IsZero() {
			startedAt = now.Add(-time.Duration(durMs) * time.Millisecond)
		}
		endedAt := startedAt.Add(time.Duration(durMs) * time.Millisecond)
		if endedAt.After(now) {
			endedAt = now
			startedAt = endedAt.Add(-time.Duration(durMs) * time.Millisecond)
		}
		// Credit real-time recovered sessions (where SegmentAccumulatedMs == 0 and no tick/checkpoint
		// had credited DailyAppUsedMs prior to SIGKILL) to endedAt's local calendar day without
		// double-counting already-accumulated virtual-ticked sessions.
		if !hadAccumulated && durMs > 0 {
			loc := time.FixedZone("device", usage.TimezoneOffsetMin*60)
			localEnd := endedAt.UTC().In(loc)
			endedLocalDate := localEnd.Format("2006-01-02")
			if usage.LocalDate != endedLocalDate {
				usage.LocalDate = endedLocalDate
				usage.DailyAppUsedMs = make(map[string]int64)
				usage.DailyCategoryUsedMs = make(map[string]int64)
				usage.DailyGlobalUsedMs = 0
				usage.FiredWarnThresholds = make(map[string]bool)
			}
			dayStartUTC := time.Date(localEnd.Year(), localEnd.Month(), localEnd.Day(), 0, 0, 0, 0, loc).UTC()
			creditStart := startedAt.UTC()
			if creditStart.Before(dayStartUTC) {
				creditStart = dayStartUTC
			}
			creditMs := endedAt.UTC().Sub(creditStart).Milliseconds()
			if creditMs > durMs {
				creditMs = durMs
			}
			if creditMs > 0 {
				usage.DailyAppUsedMs[s.PackageID] += creditMs
				if s.Category != "" {
					usage.DailyCategoryUsedMs[s.Category] += creditMs
				}
				usage.DailyGlobalUsedMs += creditMs
			}
		}
		payloadBytes, _ := json.Marshal(map[string]any{
			"session_id":          s.SessionID,
			"package_id":          s.PackageID,
			"display_name":        s.DisplayName,
			"category":            s.Category,
			"started_at":          startedAt.UTC().Format(time.RFC3339Nano),
			"ended_at":            endedAt.UTC().Format(time.RFC3339Nano),
			"duration_ms":         durMs,
			"timezone_offset_min": usage.TimezoneOffsetMin,
			"termination_reason":  "process_restarted_reconciled",
			"source":              "realtime_event",
		})
		outbox.Events = append(outbox.Events, protocol.TelemetryEnvelope{
			EventID:       "evt_" + uuid.NewString(),
			DeviceID:      creds.DeviceID,
			ModuleID:      eval.ModuleID,
			EventType:     "usage_session_recorded",
			SchemaVersion: 1,
			OccurredAt:    endedAt.UTC(),
			MonotonicMs:   durMs,
			Payload:       payloadBytes,
		})
		usage.ActiveSession = nil
		dirtyUsage = true
		_ = st.SaveOutbox(outbox)
	}
	if dirtyUsage {
		_ = st.SaveUsageState(usage)
	}

	// Write fresh unclean runtime_marker.json (marked clean_exit=true only on graceful shutdown / terminate).
	_ = st.SaveRuntimeMarker(RuntimeMarker{
		CleanExit:  false,
		PID:        os.Getpid(),
		StartedAt:  now,
		LastSeenAt: now,
		WasStandby: false,
	})

	initPresence := protocol.StateUnpaired
	if creds.Paired {
		initPresence = protocol.StateActive
	}

	rt := &AgentRuntime{
		cfg:      cfg,
		wsURL:    wsURL,
		store:    st,
		gate:     NewNetworkGate(),
		logger:   logger,
		bootMono: time.Now(),
		creds:    creds,
		bundle:   bundle,
		outbox:   outbox,
		redeemed: redeemed,
		usage:    usage,
		protocolCfg: protocol.ProtocolConfig{
			HeartbeatIntervalSec:  60,
			HeartbeatTimeoutSec:   135,
			GraceWindowSec:        10,
			BatchFlushIntervalSec: 300,
			BatchMaxEvents:        20,
			StandbyDebounceMs:     2000,
			StandbyFlushTimeoutMs: 2000,
		},
		presenceState:            initPresence,
		serverGrantVirtualOffset: make(map[string]time.Duration),
		shutdownCh:               make(chan struct{}),
	}
	rt.syncServerGrantOffsetsLocked(rt.bundle)
	return rt, nil
}

// Gate exposes the underlying NetworkGate (for inspection/tests).
func (rt *AgentRuntime) Gate() *NetworkGate { return rt.gate }

// ShutdownCh returns a channel closed when /control/terminate or Close() triggers graceful exit.
func (rt *AgentRuntime) ShutdownCh() <-chan struct{} { return rt.shutdownCh }

// Start connects WS if already paired (non-fatal if offline — jittered backoff handles reconnect).
func (rt *AgentRuntime) Start(ctx context.Context) error {
	rt.mu.Lock()
	paired := rt.creds.Paired
	rt.mu.Unlock()

	if !paired && rt.cfg.PairCode != "" {
		pairCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if _, err := rt.Pair(pairCtx, rt.cfg.PairCode, rt.cfg.DeviceName); err != nil {
			return fmt.Errorf("auto-pair on boot: %w", err)
		}
		return nil
	}

	if paired {
		connCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()
		if err := rt.connectWS(connCtx, true); err != nil {
			// Offline-first: do NOT fail startup if server is unreachable; schedule jittered backoff
			// unless server closed with a terminal/non-retryable close code (4001-4005 / HTTP 401).
			rt.maybeScheduleReconnectAfterConnectErr(err)
		}
	}
	return nil
}

// Close cleanly shuts down all timers, finalizes any active session into local durable state,
// closes sockets, and marks runtime_marker.json clean_exit=true.
// Emits ZERO network calls if already in STANDBY_SILENT.
func (rt *AgentRuntime) Close(exitReason string) {
	rt.mu.Lock()
	if rt.closed {
		rt.mu.Unlock()
		return
	}
	rt.closed = true
	wasStandby := rt.gate.State() == GateStandbySilent
	sess := rt.activeConn
	rt.activeConn = nil
	rt.wsConnected = false
	rt.cancelAllTimersLocked()
	rt.finalizeActiveSessionLocked("process_restarted_reconciled")
	_ = rt.store.SaveUsageState(rt.usage)
	_ = rt.store.SaveOutbox(rt.outbox)
	_ = rt.store.SaveRuntimeMarker(RuntimeMarker{
		CleanExit:  true,
		PID:        os.Getpid(),
		StartedAt:  rt.bootMono.UTC(),
		LastSeenAt: time.Now().UTC(),
		WasStandby: wasStandby,
		ExitReason: exitReason,
	})
	rt.mu.Unlock()

	rt.cancelPendingDebounce()
	if sess != nil {
		sess.closeSocket()
	}
	rt.gate.Close()
	rt.shutdownOnce.Do(func() { close(rt.shutdownCh) })
}

// --- Clock Helpers (Strictly Separated Offsets) ---

func (rt *AgentRuntime) realNow() time.Time {
	return time.Now().UTC()
}

func (rt *AgentRuntime) monoNowMsLocked() int64 {
	return time.Since(rt.bootMono).Milliseconds() + rt.virtualTickOffset.Milliseconds()
}

func (rt *AgentRuntime) evalNowLocked() time.Time {
	return time.Now().UTC().Add(rt.virtualTickOffset)
}

// alignedEvalNowLocked returns the single authoritative server-time-aligned evaluation clock
// used consistently across local-midnight rollover, daily quotas, grants, and cooldowns.
func (rt *AgentRuntime) alignedEvalNowLocked() time.Time {
	return rt.evalNowLocked().Add(rt.serverTimeOffset)
}

func (rt *AgentRuntime) reportedWallTimeLocked() time.Time {
	return time.Now().UTC().Add(rt.clockSkewOffset)
}

func (rt *AgentRuntime) serverAdjustedRealNowLocked() time.Time {
	return time.Now().UTC().Add(rt.serverTimeOffset)
}

func (rt *AgentRuntime) localDateForLocked(utc time.Time) string {
	loc := time.FixedZone("device", rt.usage.TimezoneOffsetMin*60)
	return utc.In(loc).Format("2006-01-02")
}

func (rt *AgentRuntime) maybeRollLocalMidnightLocked(evalNow time.Time) {
	today := rt.localDateForLocked(evalNow)
	if rt.usage.LocalDate != today {
		rt.usage.LocalDate = today
		rt.usage.DailyAppUsedMs = make(map[string]int64)
		rt.usage.DailyCategoryUsedMs = make(map[string]int64)
		rt.usage.DailyGlobalUsedMs = 0
		rt.usage.FiredWarnThresholds = make(map[string]bool)
	}
}

// --- Single-Shot Generation-Guarded Timer Helpers ---

func (rt *AgentRuntime) stopHeartbeatTimerLocked() {
	rt.heartbeatGen++
	if rt.heartbeatTimer != nil {
		rt.heartbeatTimer.Stop()
		rt.heartbeatTimer = nil
	}
}

func (rt *AgentRuntime) resetHeartbeatTimer() {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.closed || rt.gate.State() != GateActiveOnline || rt.activeConn == nil || !rt.wsConnected {
		return
	}
	rt.resetHeartbeatTimerLocked()
}

func (rt *AgentRuntime) resetHeartbeatTimerLocked() {
	rt.stopHeartbeatTimerLocked()
	if rt.closed || rt.gate.State() != GateActiveOnline || rt.activeConn == nil || !rt.wsConnected {
		return
	}
	sec := rt.protocolCfg.HeartbeatIntervalSec
	if sec <= 0 {
		sec = 60
	}
	gen := rt.heartbeatGen
	rt.heartbeatTimer = time.AfterFunc(time.Duration(sec)*time.Second, func() {
		rt.sendPing(gen)
	})
}

func (rt *AgentRuntime) stopFlushTimerLocked() {
	rt.flushGen++
	if rt.flushTimer != nil {
		rt.flushTimer.Stop()
		rt.flushTimer = nil
	}
}

func (rt *AgentRuntime) armFlushTimerIfNeededLocked() {
	if rt.closed || rt.gate.State() != GateActiveOnline || !rt.creds.Paired || len(rt.outbox.Events) == 0 {
		return
	}
	if rt.flushTimer != nil {
		return
	}
	sec := rt.protocolCfg.BatchFlushIntervalSec
	if sec <= 0 {
		sec = 300
	}
	rt.flushGen++
	gen := rt.flushGen
	rt.flushTimer = time.AfterFunc(time.Duration(sec)*time.Second, func() {
		rt.mu.Lock()
		if rt.closed || rt.flushGen != gen || rt.gate.State() != GateActiveOnline {
			rt.mu.Unlock()
			return
		}
		rt.flushTimer = nil
		rt.mu.Unlock()

		rt.flushOutboxAsync(5 * time.Second)
	})
}

func (rt *AgentRuntime) stopQuotaTimerLocked() {
	rt.quotaGen++
	if rt.quotaTimer != nil {
		rt.quotaTimer.Stop()
		rt.quotaTimer = nil
	}
}

func (rt *AgentRuntime) armQuotaTimerLocked(nextDeadlineSec int64) {
	rt.stopQuotaTimerLocked()
	if rt.closed || rt.gate.State() != GateActiveOnline || rt.usage.ActiveSession == nil || nextDeadlineSec <= 0 {
		return
	}
	gen := rt.quotaGen
	// Add a tiny 25ms cushion so integer-second millisecond division crosses the exact deadline on first fire.
	d := time.Duration(nextDeadlineSec)*time.Second + 25*time.Millisecond
	rt.quotaTimer = time.AfterFunc(d, func() {
		rt.onQuotaTimerFired(gen)
	})
}

func (rt *AgentRuntime) onQuotaTimerFired(gen uint64) {
	var needFlush bool
	rt.mu.Lock()
	if rt.closed || rt.quotaGen != gen || rt.gate.State() != GateActiveOnline || rt.usage.ActiveSession == nil {
		rt.mu.Unlock()
		return
	}
	rt.quotaTimer = nil
	rt.accountActiveSessionLocked()
	sess := rt.usage.ActiveSession
	res := rt.evaluateCurrentLocked(sess.PackageID, sess.Category)
	rt.lastDecision = &res
	urgentFlush := rt.applyDecisionSideEffectsLocked(sess.PackageID, sess.Category, res)
	if rt.usage.ActiveSession != nil {
		rt.armQuotaTimerLocked(res.NextDeadlineSec)
	} else {
		rt.stopQuotaTimerLocked()
	}
	if rt.gate.State() == GateActiveOnline && rt.creds.Paired {
		if urgentFlush {
			needFlush = true
		} else {
			maxEv := rt.protocolCfg.BatchMaxEvents
			if maxEv <= 0 {
				maxEv = 20
			}
			if len(rt.outbox.Events) >= maxEv {
				needFlush = true
			} else if len(rt.outbox.Events) > 0 {
				rt.armFlushTimerIfNeededLocked()
			}
		}
	}
	_ = rt.store.SaveUsageState(rt.usage)
	rt.mu.Unlock()

	if needFlush {
		go rt.flushOutboxAsync(5 * time.Second)
	}
}

func (rt *AgentRuntime) stopReconnectTimerLocked() {
	rt.reconnectGen++
	if rt.reconnectTimer != nil {
		rt.reconnectTimer.Stop()
		rt.reconnectTimer = nil
	}
}

func (rt *AgentRuntime) maybeScheduleReconnectAfterConnectErr(err error) {
	if err == nil || errors.Is(err, errNoReconnect) || errors.Is(err, ErrStandbyNetworkBlocked) {
		return
	}
	rt.mu.Lock()
	if !rt.closed &&
		rt.gate.State() == GateActiveOnline &&
		rt.creds.Paired &&
		rt.activeConn == nil &&
		rt.presenceState != protocol.StatePaused {
		rt.scheduleReconnectLocked()
	}
	rt.mu.Unlock()
}

func (rt *AgentRuntime) scheduleReconnectLocked() {
	if rt.closed || rt.gate.State() != GateActiveOnline || !rt.creds.Paired || rt.activeConn != nil || rt.presenceState == protocol.StatePaused {
		return
	}
	if rt.reconnectTimer != nil {
		return
	}
	delay := ComputeReconnectDelay(rt.reconnectAttempt, rt.protocolCfg.GraceWindowSec, rand.Float64())
	rt.reconnectAttempt++
	rt.reconnectGen++
	gen := rt.reconnectGen
	rt.reconnectTimer = time.AfterFunc(delay, func() {
		rt.mu.Lock()
		if rt.closed || rt.reconnectGen != gen || rt.gate.State() != GateActiveOnline || !rt.creds.Paired || rt.presenceState == protocol.StatePaused {
			rt.mu.Unlock()
			return
		}
		rt.reconnectTimer = nil
		rt.mu.Unlock()

		ctx, cancel := context.WithTimeout(rt.gate.ActiveContext(), 6*time.Second)
		err := rt.connectWS(ctx, true)
		cancel()
		if err != nil {
			rt.maybeScheduleReconnectAfterConnectErr(err)
		}
	})
}

func (rt *AgentRuntime) stopPauseTimerLocked() {
	rt.pauseGen++
	if rt.pauseTimer != nil {
		rt.pauseTimer.Stop()
		rt.pauseTimer = nil
	}
}

func (rt *AgentRuntime) armPauseResumeTimerLocked(delay time.Duration) {
	rt.stopPauseTimerLocked()
	if rt.closed || rt.gate.State() != GateActiveOnline || !rt.creds.Paired {
		return
	}
	gen := rt.pauseGen
	rt.pauseTimer = time.AfterFunc(delay, func() {
		rt.mu.Lock()
		if rt.closed || rt.pauseGen != gen || rt.gate.State() != GateActiveOnline {
			rt.mu.Unlock()
			return
		}
		rt.pauseTimer = nil
		rt.mu.Unlock()

		ctx, cancel := context.WithTimeout(rt.gate.ActiveContext(), 5*time.Second)
		_ = rt.connectWS(ctx, true)
		cancel()
	})
}

func (rt *AgentRuntime) cancelAllTimersLocked() {
	rt.stopHeartbeatTimerLocked()
	rt.stopFlushTimerLocked()
	rt.stopQuotaTimerLocked()
	rt.stopReconnectTimerLocked()
	rt.stopPauseTimerLocked()
}

func (rt *AgentRuntime) cancelPendingDebounce() {
	rt.debounceMu.Lock()
	if rt.debounceCancelCh != nil {
		close(rt.debounceCancelCh)
		rt.debounceCancelCh = nil
	}
	rt.debounceMu.Unlock()
}

// --- Status ---

// Status returns a lock-safe snapshot for GET /control/status.
func (rt *AgentRuntime) Status() StatusSnapshot {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	var decCopy *eval.EvalResult
	if rt.lastDecision != nil {
		cp := *rt.lastDecision
		decCopy = &cp
	}
	return StatusSnapshot{
		Paired:                 rt.creds.Paired,
		DeviceID:               rt.creds.DeviceID,
		PresenceState:          rt.presenceState,
		NetworkGateState:       rt.gate.State(),
		WSConnected:            rt.wsConnected,
		PolicyVersion:          rt.bundle.PolicyVersion,
		PolicyHash:             rt.bundle.PolicyHash,
		ActiveApp:              rt.activeApp,
		StandbyBlockedAttempts: rt.gate.StandbyBlockedAttempts(),
		OutboxLen:              len(rt.outbox.Events),
		NetworkRequestsSent:    rt.gate.NetworkRequestsSent(),
		WSFramesSent:           rt.gate.WSFramesSent(),
		Permissions:            rt.usage.Permissions,
		LastDecision:           decCopy,
	}
}

// --- Pairing ---

// Pair redeems a pairing code through NetworkGate, persists credentials & policy_bundle, and connects WS.
func (rt *AgentRuntime) Pair(ctx context.Context, code, deviceName string) (StatusSnapshot, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return StatusSnapshot{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "pairing_code is required")
	}
	deviceName = strings.TrimSpace(deviceName)
	if deviceName == "" {
		deviceName = rt.cfg.DeviceName
	}

	reqBody, _ := json.Marshal(map[string]any{
		"code":         code,
		"device_name":  deviceName,
		"platform":     rt.cfg.Platform,
		"app_version":  AgentVersion,
		"capabilities": DefaultCapabilities,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rt.cfg.ServerURL+"/api/v1/devices/pair", bytes.NewReader(reqBody))
	if err != nil {
		return StatusSnapshot{}, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := rt.gate.DoHTTP(ctx, req)
	if err != nil {
		if errors.Is(err, ErrStandbyNetworkBlocked) {
			return StatusSnapshot{}, protocol.NewAPIError(http.StatusConflict, "STANDBY_NETWORK_BLOCKED", err.Error())
		}
		return StatusSnapshot{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return StatusSnapshot{}, parseServerAPIError(resp.StatusCode, raw)
	}

	var pairResp struct {
		Device              protocol.DeviceSummary `json:"device"`
		DeviceToken         string                 `json:"device_token"`
		OfflineUnlockSecret string                 `json:"offline_unlock_secret"`
		PolicyBundle        protocol.PolicyBundle  `json:"policy_bundle"`
	}
	if err := json.Unmarshal(raw, &pairResp); err != nil {
		return StatusSnapshot{}, fmt.Errorf("decode pair response: %w", err)
	}

	rt.mu.Lock()
	rt.creds = Credentials{
		Paired:              true,
		DeviceID:            pairResp.Device.ID,
		GroupID:             pairResp.Device.GroupID,
		DeviceName:          pairResp.Device.Name,
		Platform:            pairResp.Device.Platform,
		DeviceToken:         pairResp.DeviceToken,
		OfflineUnlockSecret: pairResp.OfflineUnlockSecret,
	}
	rt.bundle = normalizeBundle(pairResp.PolicyBundle)
	rt.syncServerGrantOffsetsLocked(rt.bundle)
	rt.presenceState = protocol.StateActive
	_ = rt.store.SaveCredentials(rt.creds)
	_ = rt.store.SavePolicyBundle(rt.bundle)
	rt.mu.Unlock()

	// Dial WS and wait for initial hello_ack (bounded 5s); schedule reconnect on transient failure.
	connCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	wsErr := rt.connectWS(connCtx, true)
	cancel()
	if wsErr != nil {
		rt.maybeScheduleReconnectAfterConnectErr(wsErr)
	}

	return rt.Status(), nil
}

// --- Active Session, App Switch & Virtual Tick ---

func (rt *AgentRuntime) accountActiveSessionLocked() {
	sess := rt.usage.ActiveSession
	if sess == nil {
		return
	}
	nowMono := rt.monoNowMsLocked()
	nowEval := rt.alignedEvalNowLocked()
	deltaMs := nowMono - rt.lastAccountedMonoMs
	if deltaMs <= 0 {
		rt.maybeRollLocalMidnightLocked(nowEval)
		rt.lastAccountedEvalUTC = nowEval
		return
	}

	sess.SegmentAccumulatedMs += deltaMs

	creditMs := deltaMs
	today := rt.localDateForLocked(nowEval)
	if rt.usage.LocalDate != today {
		// Crossed local midnight since last accounting: roll LocalDate to today and credit
		// strictly the post-midnight slice so Day 2 usage is never wiped by subsequent rollover checks.
		rt.maybeRollLocalMidnightLocked(nowEval)
		loc := time.FixedZone("device", rt.usage.TimezoneOffsetMin*60)
		localNew := nowEval.In(loc)
		midnightLocal := time.Date(localNew.Year(), localNew.Month(), localNew.Day(), 0, 0, 0, 0, loc)
		afterMidnightMs := localNew.Sub(midnightLocal).Milliseconds()
		if afterMidnightMs < 0 {
			afterMidnightMs = 0
		}
		if afterMidnightMs < creditMs {
			creditMs = afterMidnightMs
		}
	}

	if creditMs > 0 {
		rt.usage.DailyAppUsedMs[sess.PackageID] += creditMs
		if sess.Category != "" {
			rt.usage.DailyCategoryUsedMs[sess.Category] += creditMs
		}
		rt.usage.DailyGlobalUsedMs += creditMs
	}
	rt.lastAccountedMonoMs = nowMono
	rt.lastAccountedRealNano = time.Since(rt.bootMono).Nanoseconds()
	rt.lastAccountedEvalUTC = nowEval
}

// sessionIntervalLocked computes (startedAt, endedAt) for emitted usage_session_recorded telemetry.
// endedAt stays anchored at reportedWallTimeLocked() (preventing future-dated clock-skew alerts),
// while virtual-ticked same-day sessions shortly after local midnight clamp startedAt >= local midnight
// so server SplitSessionByLocalMidnight credits 100% to today instead of spilling backwards to yesterday.
func (rt *AgentRuntime) sessionIntervalLocked(durMs int64) (startedAt, endedAt time.Time) {
	endedAt = rt.reportedWallTimeLocked()
	startedAt = endedAt.Add(-time.Duration(durMs) * time.Millisecond)
	if rt.virtualTickOffset > 0 && durMs > 0 {
		evalEnd := rt.alignedEvalNowLocked()
		evalStart := evalEnd.Add(-time.Duration(durMs) * time.Millisecond)
		evalEndDate := rt.localDateForLocked(evalEnd)
		if rt.localDateForLocked(evalStart) == evalEndDate && rt.localDateForLocked(endedAt) == evalEndDate {
			loc := time.FixedZone("device", rt.usage.TimezoneOffsetMin*60)
			localEnd := endedAt.In(loc)
			midnightLocal := time.Date(localEnd.Year(), localEnd.Month(), localEnd.Day(), 0, 0, 0, 0, loc)
			if startedAt.Before(midnightLocal) {
				startedAt = midnightLocal.UTC()
			}
		}
	}
	return startedAt, endedAt
}

func (rt *AgentRuntime) finalizeActiveSessionLocked(reason string) (enqueued bool) {
	sess := rt.usage.ActiveSession
	if sess == nil {
		return false
	}
	rt.accountActiveSessionLocked()

	durMs := sess.SegmentAccumulatedMs
	// Prevent sub-millisecond rapid app switches from truncating to 0ms and dropping session telemetry.
	if durMs <= 0 && (reason == "app_switched" || reason == "screen_off_standby") &&
		time.Since(rt.bootMono).Nanoseconds() > rt.lastAccountedRealNano {
		durMs = 1
	}

	rt.usage.ActiveSession = nil
	if durMs <= 0 {
		return false
	}

	startedAt, endedAt := rt.sessionIntervalLocked(durMs)
	payloadBytes, _ := json.Marshal(map[string]any{
		"session_id":          sess.SessionID,
		"package_id":          sess.PackageID,
		"display_name":        sess.DisplayName,
		"category":            sess.Category,
		"started_at":          startedAt.UTC().Format(time.RFC3339Nano),
		"ended_at":            endedAt.UTC().Format(time.RFC3339Nano),
		"duration_ms":         durMs,
		"timezone_offset_min": rt.usage.TimezoneOffsetMin,
		"termination_reason":  reason,
		"source":              "realtime_event",
	})
	rt.appendOutboxLocked(protocol.TelemetryEnvelope{
		EventID:       "evt_" + uuid.NewString(),
		DeviceID:      rt.creds.DeviceID,
		ModuleID:      eval.ModuleID,
		EventType:     "usage_session_recorded",
		SchemaVersion: 1,
		OccurredAt:    endedAt.UTC(),
		MonotonicMs:   rt.monoNowMsLocked(),
		Payload:       payloadBytes,
	})
	return true
}

func (rt *AgentRuntime) checkpointActiveSessionLocked() bool {
	sess := rt.usage.ActiveSession
	if sess == nil {
		return false
	}
	rt.accountActiveSessionLocked()
	durMs := sess.SegmentAccumulatedMs
	if durMs <= 0 {
		return false
	}

	startedAt, endedAt := rt.sessionIntervalLocked(durMs)
	payloadBytes, _ := json.Marshal(map[string]any{
		"session_id":          "sess_" + uuid.NewString(),
		"package_id":          sess.PackageID,
		"display_name":        sess.DisplayName,
		"category":            sess.Category,
		"started_at":          startedAt.UTC().Format(time.RFC3339Nano),
		"ended_at":            endedAt.UTC().Format(time.RFC3339Nano),
		"duration_ms":         durMs,
		"timezone_offset_min": rt.usage.TimezoneOffsetMin,
		"termination_reason":  "checkpoint_flush",
		"source":              "realtime_event",
	})
	rt.appendOutboxLocked(protocol.TelemetryEnvelope{
		EventID:       "evt_" + uuid.NewString(),
		DeviceID:      rt.creds.DeviceID,
		ModuleID:      eval.ModuleID,
		EventType:     "usage_session_recorded",
		SchemaVersion: 1,
		OccurredAt:    endedAt.UTC(),
		MonotonicMs:   rt.monoNowMsLocked(),
		Payload:       payloadBytes,
	})
	// Reset ONLY segment counters — keep ContinuousStartedMonoMs intact for session_limit!
	sess.SegmentAccumulatedMs = 0
	sess.SegmentStartedMonoMs = rt.monoNowMsLocked()
	sess.SegmentStartedAt = endedAt
	return true
}

// syncServerGrantOffsetsLocked records the active virtualTickOffset for newly observed,
// non-expired server-issued TemporaryGrants and prunes grants no longer in bundle.ActiveGrants.
// Must be called with rt.mu held.
func (rt *AgentRuntime) syncServerGrantOffsetsLocked(bundle protocol.PolicyBundle) {
	if rt.serverGrantVirtualOffset == nil {
		rt.serverGrantVirtualOffset = make(map[string]time.Duration)
	}
	present := make(map[string]struct{}, len(bundle.ActiveGrants))
	serverRealNow := rt.serverAdjustedRealNowLocked()
	for _, g := range bundle.ActiveGrants {
		id := g.CanonicalID()
		if id == "" {
			continue
		}
		present[id] = struct{}{}
		if _, seen := rt.serverGrantVirtualOffset[id]; !seen {
			if rt.virtualTickOffset > 0 && g.ExpiresAt.After(serverRealNow) {
				rt.serverGrantVirtualOffset[id] = rt.virtualTickOffset
			} else {
				rt.serverGrantVirtualOffset[id] = 0
			}
		}
	}
	for id := range rt.serverGrantVirtualOffset {
		if _, ok := present[id]; !ok {
			delete(rt.serverGrantVirtualOffset, id)
		}
	}
}

func (rt *AgentRuntime) effectiveBundleLocked(nowAligned time.Time) protocol.PolicyBundle {
	rt.syncServerGrantOffsetsLocked(rt.bundle)
	merged := rt.bundle
	// Merge server grants (aligned with per-grant virtualTickOffset snapshot) + active local offline grants.
	activeLocal := make([]protocol.TemporaryGrant, 0, len(rt.usage.LocalGrants))
	for _, g := range rt.usage.LocalGrants {
		if g.ExpiresAt.After(nowAligned) {
			activeLocal = append(activeLocal, g)
		}
	}
	rt.usage.LocalGrants = activeLocal
	all := make([]protocol.TemporaryGrant, 0, len(rt.bundle.ActiveGrants)+len(activeLocal))
	for _, g := range rt.bundle.ActiveGrants {
		if id := g.CanonicalID(); id != "" {
			if off := rt.serverGrantVirtualOffset[id]; off > 0 {
				g.ExpiresAt = g.ExpiresAt.Add(off)
			}
		}
		all = append(all, g)
	}
	all = append(all, activeLocal...)
	merged.ActiveGrants = all
	return merged
}

func (rt *AgentRuntime) resolveActiveAppCategoryLocked(pkg string) string {
	if rt.usage.ActiveSession != nil && rt.usage.ActiveSession.PackageID == pkg && rt.usage.ActiveSession.Category != "" {
		return rt.usage.ActiveSession.Category
	}
	if rt.activeApp == pkg && rt.activeAppCategory != "" {
		return rt.activeAppCategory
	}
	if meta, ok := rt.usage.InstalledApps[pkg]; ok && meta.Category != "" {
		return meta.Category
	}
	return "other"
}

func (rt *AgentRuntime) evaluateCurrentLocked(pkg, _ string) eval.EvalResult {
	nowAligned := rt.alignedEvalNowLocked()
	rt.maybeRollLocalMidnightLocked(nowAligned)

	usedByPkg := make(map[string]int64, len(rt.usage.DailyAppUsedMs))
	usedByPkgMs := make(map[string]int64, len(rt.usage.DailyAppUsedMs))
	for p, ms := range rt.usage.DailyAppUsedMs {
		usedByPkg[p] = ms / 1000
		usedByPkgMs[p] = ms
	}
	grpSec := make(map[string]int64, len(rt.usage.AppGroups))
	for gKey, pkgs := range rt.usage.AppGroups {
		var sumMs int64
		for _, p := range pkgs {
			sumMs += rt.usage.DailyAppUsedMs[p]
		}
		grpSec[gKey] = sumMs / 1000
	}

	var contSec int64
	if rt.usage.ActiveSession != nil && rt.usage.ActiveSession.PackageID == pkg {
		contMs := rt.monoNowMsLocked() - rt.usage.ActiveSession.ContinuousStartedMonoMs
		if contMs > 0 {
			contSec = contMs / 1000
		}
	}

	bundle := rt.effectiveBundleLocked(nowAligned)
	return eval.Evaluate(eval.EvalInput{
		PackageID:             pkg,
		NowUTC:                nowAligned,
		ServerSkewMs:          0, // serverTimeOffset already yields skew-immune UTC
		TimezoneOffsetMin:     rt.usage.TimezoneOffsetMin,
		PackageUsedTodaySec:   rt.usage.DailyAppUsedMs[pkg] / 1000,
		UsedTodayByPackageSec: usedByPkg,
		UsedTodayByPackageMs:  usedByPkgMs,
		GroupUsedTodaySec:     grpSec,
		GlobalUsedTodaySec:    rt.usage.DailyGlobalUsedMs / 1000,
		ContinuousSessionSec:  contSec,
		CooldownUntilByRule:   rt.usage.CooldownUntilByRule,
		AppGroups:             rt.usage.AppGroups,
		FiredWarnings:         rt.usage.FiredWarnThresholds,
	}, bundle)
}

func (rt *AgentRuntime) applyDecisionSideEffectsLocked(pkg, category string, res eval.EvalResult) (urgentFlush bool) {
	nowWall := rt.reportedWallTimeLocked()
	monoMs := rt.monoNowMsLocked()

	switch res.Decision {
	case eval.DecisionWarn:
		if res.WarnKey != "" {
			rt.usage.FiredWarnThresholds[res.WarnKey] = true
		}
		payloadBytes, _ := json.Marshal(map[string]any{
			"package_id":         pkg,
			"category":           category,
			"rule_id":            res.RuleID,
			"remaining_sec":      res.RemainingSec,
			"warn_threshold_sec": res.WarnThresholdSec,
			"reason":             res.Reason,
		})
		rt.appendOutboxLocked(protocol.TelemetryEnvelope{
			EventID:       "evt_" + uuid.NewString(),
			DeviceID:      rt.creds.DeviceID,
			ModuleID:      eval.ModuleID,
			EventType:     "quota_warning",
			SchemaVersion: 1,
			OccurredAt:    nowWall,
			MonotonicMs:   monoMs,
			Payload:       payloadBytes,
		})
		return false

	case eval.DecisionHardBlock, eval.DecisionSoftBlock:
		if rt.usage.ActiveSession != nil && rt.usage.ActiveSession.PackageID == pkg {
			rt.finalizeActiveSessionLocked("policy_blocked")
		}
		if res.RuleType == eval.RuleTypeSessionLimit && res.RuleID != "" && res.CooldownSec > 0 && res.Reason == "session_limit_exhausted" {
			until := rt.alignedEvalNowLocked().Add(time.Duration(res.CooldownSec) * time.Second)
			rt.usage.CooldownUntilByRule[res.RuleID] = until
		}
		if res.Decision == eval.DecisionHardBlock {
			payloadBytes, _ := json.Marshal(map[string]any{
				"package_id": pkg,
				"category":   category,
				"rule_id":    res.RuleID,
				"rule_type":  res.RuleType,
				"reason":     res.Reason,
			})
			rt.appendOutboxLocked(protocol.TelemetryEnvelope{
				EventID:       "evt_" + uuid.NewString(),
				DeviceID:      rt.creds.DeviceID,
				ModuleID:      eval.ModuleID,
				EventType:     "hard_block_triggered",
				SchemaVersion: 1,
				OccurredAt:    nowWall,
				MonotonicMs:   monoMs,
				Payload:       payloadBytes,
			})
			return true
		}
	}
	return false
}

// reevaluateActiveAppOnPolicyChangeLocked enforces live policy_update / hello_ack / app_group updates
// against the current foreground app (whether ActiveSession is running OR already blocked on screen).
func (rt *AgentRuntime) reevaluateActiveAppOnPolicyChangeLocked() (urgentFlush bool, batchFlush bool) {
	if rt.usage.ActiveSession == nil && rt.activeApp == "" {
		return false, false
	}

	var pkg, cat string
	hadActiveSession := rt.usage.ActiveSession != nil
	if hadActiveSession {
		rt.accountActiveSessionLocked()
		pkg = rt.usage.ActiveSession.PackageID
		cat = rt.usage.ActiveSession.Category
	} else {
		pkg = rt.activeApp
		cat = rt.resolveActiveAppCategoryLocked(pkg)
	}

	prevDec := rt.lastDecision
	res := rt.evaluateCurrentLocked(pkg, cat)
	rt.lastDecision = &res

	switch res.Decision {
	case eval.DecisionHardBlock, eval.DecisionSoftBlock:
		// Apply side effects (finalize ActiveSession as policy_blocked, enqueue hard_block_triggered)
		// whenever an active session is being blocked OR the blocking rule/decision changed;
		// skip re-emitting duplicate hard_block_triggered if already blocked by the exact same rule.
		sameBlock := !hadActiveSession && prevDec != nil &&
			prevDec.Decision == res.Decision &&
			prevDec.RuleID == res.RuleID &&
			prevDec.Reason == res.Reason
		if !sameBlock {
			if rt.applyDecisionSideEffectsLocked(pkg, cat, res) && rt.gate.State() == GateActiveOnline && rt.creds.Paired {
				urgentFlush = true
			}
		}
		rt.stopQuotaTimerLocked()

	case eval.DecisionWarn:
		rt.applyDecisionSideEffectsLocked(pkg, cat, res)
		if rt.usage.ActiveSession != nil {
			rt.armQuotaTimerLocked(res.NextDeadlineSec)
		} else {
			rt.stopQuotaTimerLocked()
		}

	default: // ALLOW (including unblock via TemporaryGrant or deleted AppGroup/rule)
		if rt.usage.ActiveSession != nil {
			rt.armQuotaTimerLocked(res.NextDeadlineSec)
		} else {
			rt.stopQuotaTimerLocked()
		}
	}

	if rt.gate.State() == GateActiveOnline && rt.creds.Paired && !urgentFlush {
		maxEv := rt.protocolCfg.BatchMaxEvents
		if maxEv <= 0 {
			maxEv = 20
		}
		if len(rt.outbox.Events) >= maxEv {
			batchFlush = true
		} else if len(rt.outbox.Events) > 0 {
			rt.armFlushTimerIfNeededLocked()
		}
	}
	return urgentFlush, batchFlush
}

// flushOutboxAsync runs FlushOutbox in the background ONLY while ACTIVE_ONLINE,
// preventing stray post-standby goroutines from incrementing standby_blocked_attempts.
func (rt *AgentRuntime) flushOutboxAsync(timeout time.Duration) {
	if rt.gate.State() != GateActiveOnline {
		return
	}
	ctx, cancel := context.WithTimeout(rt.gate.ActiveContext(), timeout)
	defer cancel()
	_, _ = rt.FlushOutbox(ctx, false)
}

// HandleAppSwitch drives a foreground app transition through the 7-tier local enforcer.
func (rt *AgentRuntime) HandleAppSwitch(ctx context.Context, ev AppSwitchEvent) (eval.EvalResult, error) {
	if ev.AdvanceSec < 0 {
		return eval.EvalResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "advance_sec must be >= 0")
	}

	pkg := strings.TrimSpace(ev.PackageID)
	cat := eval.NormalizeCategory(ev.Category)
	if cat == "" {
		cat = "other"
	}
	disp := strings.TrimSpace(ev.DisplayName)
	if disp == "" {
		disp = pkg
	}

	var (
		needUrgentFlush bool
		needBatchFlush  bool
	)

	rt.mu.Lock()
	if ev.AdvanceSec > 0 {
		rt.virtualTickOffset += time.Duration(ev.AdvanceSec) * time.Second
	}
	rt.accountActiveSessionLocked()
	rt.finalizeActiveSessionLocked("app_switched")

	rt.maybeRollLocalMidnightLocked(rt.alignedEvalNowLocked())

	if pkg == "" {
		rt.activeApp = ""
		rt.activeAppCategory = ""
		rt.stopQuotaTimerLocked()
		res := eval.EvalResult{Decision: eval.DecisionAllow, Tier: 7, Reason: "idle", RemainingSec: -1}
		rt.lastDecision = &res
		_ = rt.store.SaveUsageState(rt.usage)
		rt.mu.Unlock()
		return res, nil
	}

	// Track newly discovered apps in local inventory (synced via coalesced telemetry or sync_inventory command).
	if existing, ok := rt.usage.InstalledApps[pkg]; !ok {
		rt.usage.InstalledApps[pkg] = InstalledAppMeta{
			PackageID:   pkg,
			DisplayName: disp,
			Category:    cat,
			VersionName: "1.0",
		}
	} else {
		if ev.Category == "" && existing.Category != "" {
			cat = existing.Category
		} else if ev.Category != "" {
			existing.Category = cat
			if ev.DisplayName != "" {
				existing.DisplayName = disp
			}
			rt.usage.InstalledApps[pkg] = existing
		}
	}

	rt.activeApp = pkg
	rt.activeAppCategory = cat
	res := rt.evaluateCurrentLocked(pkg, cat)
	rt.lastDecision = &res

	if res.Decision == eval.DecisionAllow || res.Decision == eval.DecisionWarn {
		nowMono := rt.monoNowMsLocked()
		nowWall := rt.reportedWallTimeLocked()
		rt.usage.ActiveSession = &ActiveSessionState{
			SessionID:               "sess_" + uuid.NewString(),
			PackageID:               pkg,
			DisplayName:             disp,
			Category:                cat,
			StartedAt:               nowWall,
			ContinuousStartedMonoMs: nowMono,
			SegmentStartedMonoMs:    nowMono,
			SegmentStartedAt:        nowWall,
			SegmentAccumulatedMs:    0,
		}
		rt.lastAccountedMonoMs = nowMono
		rt.lastAccountedRealNano = time.Since(rt.bootMono).Nanoseconds()
		rt.lastAccountedEvalUTC = rt.alignedEvalNowLocked()
	}

	if rt.applyDecisionSideEffectsLocked(pkg, cat, res) && rt.gate.State() == GateActiveOnline && rt.creds.Paired {
		needUrgentFlush = true
	}

	if rt.usage.ActiveSession != nil {
		rt.armQuotaTimerLocked(res.NextDeadlineSec)
	} else {
		rt.stopQuotaTimerLocked()
	}

	if rt.gate.State() == GateActiveOnline && rt.creds.Paired {
		maxEv := rt.protocolCfg.BatchMaxEvents
		if maxEv <= 0 {
			maxEv = 20
		}
		if len(rt.outbox.Events) >= maxEv {
			needBatchFlush = true
		} else if len(rt.outbox.Events) > 0 {
			rt.armFlushTimerIfNeededLocked()
		}
	}

	_ = rt.store.SaveUsageState(rt.usage)
	rt.mu.Unlock()

	if needUrgentFlush || needBatchFlush {
		go rt.flushOutboxAsync(5 * time.Second)
	}

	return res, nil
}

// HandleTick advances virtualTickOffset (NOT reportedWallTime!), updates active session usage,
// and re-evaluates local 7-tier rules deterministically.
func (rt *AgentRuntime) HandleTick(ctx context.Context, elapsedSec int64) (TickResult, error) {
	if elapsedSec < 0 {
		return TickResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "elapsed_sec must be >= 0")
	}

	var (
		needUrgentFlush bool
		needBatchFlush  bool
		out             TickResult
	)

	rt.mu.Lock()
	// Account any tiny real time before virtual jump.
	rt.accountActiveSessionLocked()

	rt.virtualTickOffset += time.Duration(elapsedSec) * time.Second
	if rt.usage.ActiveSession != nil {
		rt.accountActiveSessionLocked()
	} else {
		rt.maybeRollLocalMidnightLocked(rt.alignedEvalNowLocked())
	}

	pkg := rt.activeApp
	if rt.usage.ActiveSession != nil {
		pkg = rt.usage.ActiveSession.PackageID
	}
	cat := rt.resolveActiveAppCategoryLocked(pkg)

	if pkg == "" {
		out = TickResult{
			ActiveApp:    "",
			Decision:     eval.DecisionAllow,
			Reason:       "idle",
			RemainingSec: -1,
		}
	} else {
		res := rt.evaluateCurrentLocked(pkg, cat)
		rt.lastDecision = &res
		if rt.applyDecisionSideEffectsLocked(pkg, cat, res) && rt.gate.State() == GateActiveOnline && rt.creds.Paired {
			needUrgentFlush = true
		}
		if rt.usage.ActiveSession != nil {
			rt.armQuotaTimerLocked(res.NextDeadlineSec)
		} else {
			rt.stopQuotaTimerLocked()
		}
		out = TickResult{
			ActiveApp:        pkg,
			Decision:         res.Decision,
			RuleID:           res.RuleID,
			RuleType:         res.RuleType,
			Reason:           res.Reason,
			UsedTodaySec:     rt.usage.DailyAppUsedMs[pkg] / 1000,
			RemainingSec:     res.RemainingSec,
			WarnThresholdSec: res.WarnThresholdSec,
		}
	}

	if rt.gate.State() == GateActiveOnline && rt.creds.Paired {
		maxEv := rt.protocolCfg.BatchMaxEvents
		if maxEv <= 0 {
			maxEv = 20
		}
		if len(rt.outbox.Events) >= maxEv {
			needBatchFlush = true
		} else if len(rt.outbox.Events) > 0 {
			rt.armFlushTimerIfNeededLocked()
		}
	}

	_ = rt.store.SaveUsageState(rt.usage)
	rt.mu.Unlock()

	if needUrgentFlush || needBatchFlush {
		go rt.flushOutboxAsync(5 * time.Second)
	}

	return out, nil
}

// --- Standby Enter & Wake ---

// EnterStandby runs debounce -> PRE_STANDBY_FLUSH -> STANDBY_ACK -> WS close 4001 -> STANDBY_SILENT.
func (rt *AgentRuntime) EnterStandby(ctx context.Context, reason string, skipDebounce bool) (StandbyEnterResult, error) {
	if strings.TrimSpace(reason) == "" {
		reason = "screen_off"
	}

	// Idempotent if already STANDBY_SILENT (strictly 0 network calls!).
	if rt.gate.State() == GateStandbySilent {
		rt.mu.Lock()
		ack := rt.lastStandbyAck
		rt.mu.Unlock()
		return StandbyEnterResult{
			NetworkGateState:   GateStandbySilent,
			StandbyAckReceived: ack,
		}, nil
	}

	// Screen-off debounce (cancellable immediately by WakeFromStandby!).
	rt.mu.Lock()
	debounceMs := rt.protocolCfg.StandbyDebounceMs
	flushTimeoutMs := rt.protocolCfg.StandbyFlushTimeoutMs
	rt.mu.Unlock()

	if !skipDebounce && debounceMs > 0 {
		ch := make(chan struct{})
		rt.debounceMu.Lock()
		if rt.debounceCancelCh != nil {
			close(rt.debounceCancelCh)
		}
		rt.debounceCancelCh = ch
		rt.debounceMu.Unlock()

		timer := time.NewTimer(time.Duration(debounceMs) * time.Millisecond)
		select {
		case <-timer.C:
			rt.debounceMu.Lock()
			if rt.debounceCancelCh == ch {
				rt.debounceCancelCh = nil
			}
			rt.debounceMu.Unlock()
		case <-ch:
			timer.Stop()
			return StandbyEnterResult{
				NetworkGateState:   rt.gate.State(),
				StandbyAckReceived: false,
			}, nil
		case <-ctx.Done():
			timer.Stop()
			return StandbyEnterResult{
				NetworkGateState:   rt.gate.State(),
				StandbyAckReceived: false,
			}, ctx.Err()
		}
	}

	rt.standbyMu.Lock()
	defer rt.standbyMu.Unlock()

	if already := rt.gate.BeginPreStandbyFlush(); already {
		rt.mu.Lock()
		ack := rt.lastStandbyAck
		rt.mu.Unlock()
		return StandbyEnterResult{
			NetworkGateState:   GateStandbySilent,
			StandbyAckReceived: ack,
		}, nil
	}

	// Cancel ALL timers immediately and finalize active session.
	rt.mu.Lock()
	rt.cancelAllTimersLocked()
	rt.finalizeActiveSessionLocked("screen_off_standby")
	sess := rt.activeConn
	wsUp := rt.wsConnected && sess != nil
	eventsCopy := append([]protocol.TelemetryEnvelope(nil), rt.outbox.Events...)
	wallNow := rt.reportedWallTimeLocked()
	_ = rt.store.SaveUsageState(rt.usage)
	rt.mu.Unlock()

	if flushTimeoutMs < 500 {
		flushTimeoutMs = 500
	}
	flushCtx, cancel := context.WithTimeout(ctx, time.Duration(flushTimeoutMs)*time.Millisecond)
	defer cancel()

	// Step 1: Flush up to 1 coalesced telemetry batch while in PRE_STANDBY_FLUSH.
	if wsUp && len(eventsCopy) > 0 {
		chunk := eventsCopy
		if len(chunk) > maxTelemetryBatchEvents {
			chunk = chunk[:maxTelemetryBatchEvents]
		}
		batchID := "b_prestandby_" + uuid.NewString()
		ackCh := sess.registerTelemetryAck(batchID)
		if err := sess.writeJSON(protocol.TelemetryBatchMessage{
			Type:           protocol.MsgTypeTelemetryBatch,
			BatchID:        batchID,
			DeviceWallTime: &wallNow,
			Events:         chunk,
		}, true); err == nil {
			rem := time.Until(deadlineOrDefault(flushCtx, 500*time.Millisecond))
			waitDur := rem / 2
			if rem-150*time.Millisecond > 0 && rem-150*time.Millisecond < waitDur {
				waitDur = rem - 150*time.Millisecond
			}
			if waitDur < 50*time.Millisecond {
				waitDur = 50 * time.Millisecond
			}
			tTimer := time.NewTimer(waitDur)
			select {
			case <-ackCh:
				tTimer.Stop()
				rt.pruneOutbox(chunk)
			case <-tTimer.C:
			case <-sess.closedCh:
				tTimer.Stop()
			case <-flushCtx.Done():
				tTimer.Stop()
			}
		}
		sess.unregisterTelemetryAck(batchID)
	}

	// Step 2: Send state_transition(STANDBY) and await standby_ack bounded by flushCtx (only when HELLO_ACK completed).
	standbyAckReceived := false
	if wsUp {
		rt.mu.Lock()
		rt.usage.StateSeq++
		seq := rt.usage.StateSeq
		clientTS := rt.reportedWallTimeLocked()
		_ = rt.store.SaveUsageState(rt.usage)
		rt.mu.Unlock()

		sAckCh := sess.registerStandbyAck(seq)
		if err := sess.writeJSON(protocol.StateTransitionMessage{
			Type:     protocol.MsgTypeStateTransition,
			StateSeq: seq,
			ToState:  protocol.StateStandby,
			Reason:   reason,
			ClientTS: &clientTS,
		}, true); err == nil {
			select {
			case <-sAckCh:
				standbyAckReceived = true
			case <-sess.closedCh:
			case <-flushCtx.Done():
			}
		}
		sess.unregisterStandbyAck(seq)
	}

	// Step 3: ALWAYS tear down any installed wsSession (even if un-ACKed awaiting HELLO_ACK!)
	// and wait for readPump exit barrier BEFORE entering STANDBY_SILENT so zero sockets leak.
	if sess != nil {
		if wsUp {
			_ = sess.writeCloseFrame(protocol.CloseStandbyQuiesce, protocol.CloseReasonStandbyQuiesce)
		}
		sess.closeSocket()
		select {
		case <-sess.readDone:
		case <-time.After(250 * time.Millisecond):
		}
	}

	// Step 4: Enter STANDBY_SILENT (cancels activeCtx + transport.CloseIdleConnections()!).
	rt.gate.EnterStandbySilent()

	rt.mu.Lock()
	rt.activeConn = nil
	rt.wsConnected = false
	rt.presenceState = protocol.StateStandby
	rt.lastStandbyAck = standbyAckReceived
	rt.cancelAllTimersLocked()
	_ = rt.store.SaveUsageState(rt.usage)
	_ = rt.store.SaveRuntimeMarker(RuntimeMarker{
		CleanExit:  false,
		PID:        os.Getpid(),
		StartedAt:  rt.bootMono.UTC(),
		LastSeenAt: time.Now().UTC(),
		WasStandby: true,
	})
	rt.mu.Unlock()

	return StandbyEnterResult{
		NetworkGateState:   GateStandbySilent,
		StandbyAckReceived: standbyAckReceived,
	}, nil
}

// WakeFromStandby wakes NetworkGate to ACTIVE_ONLINE, reconnects WS, syncs pending policy & outbox.
func (rt *AgentRuntime) WakeFromStandby(ctx context.Context) (StandbyWakeResult, error) {
	// Cancel any in-flight screen-off debounce immediately!
	rt.cancelPendingDebounce()

	rt.standbyMu.Lock()
	defer rt.standbyMu.Unlock()

	rt.gate.WakeToActive()

	rt.mu.Lock()
	rt.reconnectAttempt = 0
	paired := rt.creds.Paired
	alreadyWS := rt.wsConnected && rt.activeConn != nil
	_ = rt.store.SaveRuntimeMarker(RuntimeMarker{
		CleanExit:  false,
		PID:        os.Getpid(),
		StartedAt:  rt.bootMono.UTC(),
		LastSeenAt: time.Now().UTC(),
		WasStandby: false,
	})
	rt.mu.Unlock()

	if paired && !alreadyWS {
		connCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		// Pass autoFlush=false because WakeFromStandby synchronously flushes right below under flushMu.
		err := rt.connectWS(connCtx, false)
		cancel()
		if err != nil {
			rt.maybeScheduleReconnectAfterConnectErr(err)
		}
	}

	// Flush pending outbox synchronously on wake (bounded 3s) so callers observe synced telemetry immediately.
	if paired && rt.gate.State() == GateActiveOnline {
		rt.mu.Lock()
		hasEvents := len(rt.outbox.Events) > 0
		rt.mu.Unlock()
		if hasEvents {
			fCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			_, _ = rt.FlushOutbox(fCtx, false)
			cancel()
		}
	}

	rt.mu.Lock()
	res := StandbyWakeResult{
		NetworkGateState: rt.gate.State(),
		PolicyVersion:    rt.bundle.PolicyVersion,
		WSConnected:      rt.wsConnected,
		PresenceState:    rt.presenceState,
	}
	rt.mu.Unlock()
	return res, nil
}

// --- Permissions, Clock Skew, Unlock Request, Offline Unlock, Verify PIN, Soft-Block Bypass, Extension Event, Flush, Terminate ---

// UpdatePermissions updates OS permission flags and emits state_transition ONLY when ACTIVE_ONLINE & WS connected.
func (rt *AgentRuntime) UpdatePermissions(ctx context.Context, upd PermissionsUpdate) (PermissionsResult, error) {
	rt.mu.Lock()
	if upd.UsageStats != nil {
		rt.usage.Permissions.UsageStats = *upd.UsageStats
	}
	if upd.Overlay != nil {
		rt.usage.Permissions.Overlay = *upd.Overlay
	}
	if upd.Accessibility != nil {
		rt.usage.Permissions.Accessibility = *upd.Accessibility
	}
	perms := rt.usage.Permissions
	missing := perms.Missing()
	sess := rt.activeConn
	wsUp := rt.gate.State() == GateActiveOnline && rt.wsConnected && sess != nil
	var seq int64
	var clientTS time.Time
	toState := protocol.StateActive
	reason := "permissions_restored"
	if len(missing) > 0 {
		toState = protocol.StatePermissionRevoked
		reason = "permissions_revoked"
	}
	if rt.gate.State() == GateActiveOnline && rt.creds.Paired {
		rt.presenceState = toState
	}
	if wsUp {
		rt.usage.StateSeq++
		seq = rt.usage.StateSeq
		clientTS = rt.reportedWallTimeLocked()
	}
	_ = rt.store.SaveUsageState(rt.usage)
	pres := rt.presenceState
	rt.mu.Unlock()

	if wsUp {
		_ = sess.writeJSON(protocol.StateTransitionMessage{
			Type:               protocol.MsgTypeStateTransition,
			StateSeq:           seq,
			ToState:            toState,
			Reason:             reason,
			MissingPermissions: missing,
			ClientTS:           &clientTS,
		}, false)
		rt.resetHeartbeatTimer()
	}

	return PermissionsResult{
		Permissions:        perms,
		MissingPermissions: missing,
		PresenceState:      pres,
	}, nil
}

// SetClockSkew sets clockSkewOffset (strictly separate from virtualTickOffset!).
// If ACTIVE_ONLINE & paired, sends a single empty telemetry_batch with skewed device_wall_time
// to trigger genuine server-side CheckClockSkew. Zero network in STANDBY_SILENT!
func (rt *AgentRuntime) SetClockSkew(ctx context.Context, skewSec int64) (time.Time, error) {
	rt.mu.Lock()
	rt.clockSkewOffset = time.Duration(skewSec) * time.Second
	reported := rt.reportedWallTimeLocked()
	paired := rt.creds.Paired
	sess := rt.activeConn
	wsUp := rt.wsConnected && sess != nil
	rt.mu.Unlock()

	if paired && rt.gate.State() == GateActiveOnline {
		batchID := "b_skew_" + uuid.NewString()
		if wsUp {
			ackCh := sess.registerTelemetryAck(batchID)
			if err := sess.writeJSON(protocol.TelemetryBatchMessage{
				Type:           protocol.MsgTypeTelemetryBatch,
				BatchID:        batchID,
				DeviceWallTime: &reported,
				Events:         []protocol.TelemetryEnvelope{},
			}, false); err == nil {
				rt.resetHeartbeatTimer()
				select {
				case <-ackCh:
				case <-sess.closedCh:
				case <-time.After(2 * time.Second):
				case <-ctx.Done():
				}
			}
			sess.unregisterTelemetryAck(batchID)
		} else {
			_, _, _ = rt.sendTelemetryHTTP(ctx, batchID, reported, []protocol.TelemetryEnvelope{})
		}
	}
	return reported, nil
}

// SendUnlockRequest sends an urgent POST /api/v1/modules/app_usage/devices/{id}/unlock-requests through NetworkGate.
func (rt *AgentRuntime) SendUnlockRequest(ctx context.Context, packageID string, requestedSec int, reason string) (json.RawMessage, error) {
	if err := rt.gate.RequireActive(); err != nil {
		return nil, protocol.NewAPIError(http.StatusConflict, "STANDBY_NETWORK_BLOCKED", err.Error())
	}
	rt.mu.Lock()
	creds := rt.creds
	rt.mu.Unlock()
	if !creds.Paired {
		return nil, protocol.NewAPIError(http.StatusConflict, "NOT_PAIRED", "device is not paired")
	}

	body, _ := json.Marshal(map[string]any{
		"package_id":    strings.TrimSpace(packageID),
		"requested_sec": requestedSec,
		"reason":        strings.TrimSpace(reason),
	})
	url := fmt.Sprintf("%s/api/v1/modules/app_usage/devices/%s/unlock-requests", rt.cfg.ServerURL, creds.DeviceID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+creds.DeviceToken)

	resp, err := rt.gate.DoHTTP(ctx, req)
	if err != nil {
		if errors.Is(err, ErrStandbyNetworkBlocked) || rt.gate.State() == GateStandbySilent {
			return nil, protocol.NewAPIError(http.StatusConflict, "STANDBY_NETWORK_BLOCKED", ErrStandbyNetworkBlocked.Error())
		}
		return nil, protocol.NewAPIError(http.StatusServiceUnavailable, "UPSTREAM_UNAVAILABLE", fmt.Sprintf("unlock request failed: %v", err))
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, parseServerAPIError(resp.StatusCode, raw)
	}
	return json.RawMessage(raw), nil
}

// OfflineUnlock verifies an 8-digit HMAC unlock code 100% offline (0 network calls!),
// tracks single-use replay per (slot, code), grants local TemporaryGrant, and enqueues audit event.
func (rt *AgentRuntime) OfflineUnlock(code, packageID string) (OfflineUnlockResult, error) {
	code = strings.TrimSpace(code)
	if len(code) != 8 {
		return OfflineUnlockResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_OFFLINE_CODE", "offline unlock code must be 8 digits")
	}
	for i := 0; i < 8; i++ {
		if code[i] < '0' || code[i] > '9' {
			return OfflineUnlockResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_OFFLINE_CODE", "offline unlock code must be 8 digits")
		}
	}

	rt.mu.Lock()
	defer rt.mu.Unlock()

	if !rt.creds.Paired || rt.creds.OfflineUnlockSecret == "" {
		return OfflineUnlockResult{}, protocol.NewAPIError(http.StatusConflict, "NOT_PAIRED", "device is not paired")
	}

	verifyNow := rt.alignedEvalNowLocked()
	bucketMin, matchedSlot, ok := protocol.VerifyOfflineUnlockCode(rt.creds.OfflineUnlockSecret, rt.creds.DeviceID, code, verifyNow)
	if !ok {
		return OfflineUnlockResult{}, protocol.NewAPIError(http.StatusUnauthorized, "INVALID_OFFLINE_CODE", "invalid or expired offline unlock code")
	}

	key := fmt.Sprintf("%d:%s", matchedSlot, code)
	if _, used := rt.redeemed.Codes[key]; used {
		return OfflineUnlockResult{}, protocol.NewAPIError(http.StatusConflict, "OFFLINE_CODE_ALREADY_USED", "offline unlock code has already been redeemed")
	}

	pkg := strings.TrimSpace(packageID)
	if pkg == "" {
		pkg = "*"
	}
	durSec := bucketMin * 60
	nowAligned := rt.alignedEvalNowLocked()
	nowWall := rt.reportedWallTimeLocked()
	grantPayload, _ := json.Marshal(map[string]any{
		"package_id": pkg,
		"extra_sec":  durSec,
		"offline":    true,
	})
	grant := protocol.TemporaryGrant{
		ID:                "grt_off_" + uuid.NewString(),
		DeviceID:          rt.creds.DeviceID,
		ModuleID:          eval.ModuleID,
		GrantType:         "offline_unlock",
		DurationSec:       durSec,
		OverrideHardBlock: true,
		ExpiresAt:         nowAligned.Add(time.Duration(durSec) * time.Second),
		CreatedAt:         nowWall,
		Payload:           grantPayload,
	}
	grant.GrantID = grant.ID

	rt.redeemed.Codes[key] = RedeemedCodeRecord{
		Slot:       matchedSlot,
		Code:       code,
		BucketMin:  bucketMin,
		PackageID:  pkg,
		RedeemedAt: nowWall,
	}
	_ = rt.store.SaveRedeemedCodes(rt.redeemed)

	rt.usage.LocalGrants = append(rt.usage.LocalGrants, grant)

	evPayload, _ := json.Marshal(map[string]any{
		"package_id":          pkg,
		"duration_bucket_min": bucketMin,
		"duration_sec":        durSec,
		"slot":                matchedSlot,
		"grant_id":            grant.ID,
	})
	rt.appendOutboxLocked(protocol.TelemetryEnvelope{
		EventID:       "evt_" + uuid.NewString(),
		DeviceID:      rt.creds.DeviceID,
		ModuleID:      eval.ModuleID,
		EventType:     "offline_unlock_redeemed",
		SchemaVersion: 1,
		OccurredAt:    nowWall,
		MonotonicMs:   rt.monoNowMsLocked(),
		Payload:       evPayload,
	})
	// Arm coalesced flush timer when ACTIVE_ONLINE (still 0 network calls during OfflineUnlock!).
	if rt.gate.State() == GateActiveOnline && rt.creds.Paired {
		rt.armFlushTimerIfNeededLocked()
	}

	var decPtr *eval.EvalResult
	evalPkg := rt.activeApp
	if evalPkg == "" && pkg != "*" {
		evalPkg = pkg
	}
	if evalPkg != "" {
		cat := rt.resolveActiveAppCategoryLocked(evalPkg)
		res := rt.evaluateCurrentLocked(evalPkg, cat)
		rt.lastDecision = &res
		decPtr = &res
		if rt.usage.ActiveSession != nil {
			rt.armQuotaTimerLocked(res.NextDeadlineSec)
		}
	}

	_ = rt.store.SaveUsageState(rt.usage)
	return OfflineUnlockResult{
		Unlocked:          true,
		DurationBucketMin: bucketMin,
		DurationSec:       durSec,
		Grant:             grant,
		Decision:          decPtr,
	}, nil
}

// VerifyPIN verifies Guardian PIN online when ACTIVE_ONLINE & reachable, or offline via Argon2id PHC
// (with ZERO network attempts during STANDBY_SILENT!) enforcing identical 3-strike exponential lockout.
func (rt *AgentRuntime) VerifyPIN(ctx context.Context, pin string) (VerifyPINResponse, error) {
	if pin == "" {
		return VerifyPINResponse{
			StatusCode: http.StatusBadRequest,
			Body: map[string]any{
				"error": protocol.ErrorBody{Code: "INVALID_REQUEST", Message: "pin is required"},
			},
		}, nil
	}

	rt.mu.Lock()
	creds := rt.creds
	rt.mu.Unlock()
	if !creds.Paired {
		return VerifyPINResponse{
			StatusCode: http.StatusConflict,
			Body: map[string]any{
				"error": protocol.ErrorBody{Code: "NOT_PAIRED", Message: "device is not paired"},
			},
		}, nil
	}

	// Online path ONLY when ACTIVE_ONLINE (NEVER touch NetworkGate in STANDBY_SILENT!).
	if rt.gate.State() == GateActiveOnline {
		reqBody, _ := json.Marshal(map[string]string{"pin": pin})
		url := fmt.Sprintf("%s/api/v1/devices/%s/verify-pin", rt.cfg.ServerURL, creds.DeviceID)
		onlineCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(onlineCtx, http.MethodPost, url, bytes.NewReader(reqBody))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+creds.DeviceToken)
			resp, doErr := rt.gate.DoHTTP(onlineCtx, req)
			cancel()
			if doErr == nil {
				defer func() { _ = resp.Body.Close() }()
				raw, _ := io.ReadAll(resp.Body)
				var parsed map[string]any
				_ = json.Unmarshal(raw, &parsed)
				if parsed == nil {
					parsed = map[string]any{}
				}
				switch resp.StatusCode {
				case http.StatusOK:
					parsed["verified_offline"] = false
					// Reset local lockout counters after verified online success.
					rt.mu.Lock()
					rt.usage.PinFailedAttempts = 0
					rt.usage.PinLockoutLevel = 0
					rt.usage.PinLockedUntil = nil
					_ = rt.store.SaveUsageState(rt.usage)
					rt.mu.Unlock()
				case http.StatusUnauthorized:
					if remRaw, ok := parsed["attempts_remaining"].(float64); ok {
						rem := int(remRaw)
						failed := maxPINFailuresBeforeLockout - rem
						if failed < 1 {
							failed = 1
						}
						if failed >= maxPINFailuresBeforeLockout {
							failed = maxPINFailuresBeforeLockout - 1
						}
						rt.mu.Lock()
						rt.usage.PinFailedAttempts = failed
						rt.usage.PinLockedUntil = nil
						_ = rt.store.SaveUsageState(rt.usage)
						rt.mu.Unlock()
					}
				case http.StatusTooManyRequests:
					retrySec := pinLockoutDurationsSec[0]
					if retryRaw, ok := parsed["retry_after_sec"].(float64); ok && retryRaw > 0 {
						retrySec = int(math.Ceil(retryRaw))
					}
					inferredLevel := 1
					if retrySec > pinLockoutDurationsSec[1] {
						inferredLevel = 3
					} else if retrySec > pinLockoutDurationsSec[0] {
						inferredLevel = 2
					}
					rt.mu.Lock()
					until := rt.evalNowLocked().Add(time.Duration(retrySec) * time.Second)
					rt.usage.PinLockedUntil = &until
					rt.usage.PinFailedAttempts = 0
					if inferredLevel > rt.usage.PinLockoutLevel {
						rt.usage.PinLockoutLevel = inferredLevel
					}
					if rt.usage.PinLockoutLevel < 1 {
						rt.usage.PinLockoutLevel = 1
					}
					_ = rt.store.SaveUsageState(rt.usage)
					rt.mu.Unlock()
				}
				return VerifyPINResponse{StatusCode: resp.StatusCode, Body: parsed}, nil
			}
			// Transport error -> fall through cleanly to offline Argon2id verification!
		} else {
			cancel()
		}
	}

	// Offline Argon2id PHC verification (0 network calls!).
	var urgentFlush bool
	rt.mu.Lock()
	pinHash := rt.bundle.GuardianPinHash
	if pinHash == "" {
		rt.mu.Unlock()
		return VerifyPINResponse{
			StatusCode: http.StatusBadRequest,
			Body: map[string]any{
				"error": protocol.ErrorBody{Code: "PIN_NOT_CONFIGURED", Message: "guardian protection PIN is not configured"},
			},
		}, nil
	}
	evalNow := rt.evalNowLocked()
	outcome := evaluateOfflinePINAttempt(&rt.usage, pin, pinHash, evalNow)
	if outcome.TriggeredTamper {
		nowWall := rt.reportedWallTimeLocked()
		tamperPayload, _ := json.Marshal(map[string]any{
			"device_id":        rt.creds.DeviceID,
			"device_name":      rt.creds.DeviceName,
			"lockout_level":    outcome.LockoutLevel,
			"retry_after_sec":  outcome.RetryAfterSec,
			"failed_attempts":  maxPINFailuresBeforeLockout,
			"verified_offline": true,
		})
		rt.appendOutboxLocked(protocol.TelemetryEnvelope{
			EventID:       "evt_" + uuid.NewString(),
			DeviceID:      rt.creds.DeviceID,
			ModuleID:      eval.ModuleID, // Routed via app_usage.HandleTelemetry -> Core tamper.auth_failed critical alert!
			EventType:     "tamper.auth_failed",
			SchemaVersion: 1,
			OccurredAt:    nowWall,
			MonotonicMs:   rt.monoNowMsLocked(),
			Payload:       tamperPayload,
		})
		urgentFlush = rt.gate.State() == GateActiveOnline && rt.creds.Paired
	}
	_ = rt.store.SaveUsageState(rt.usage)
	rt.mu.Unlock()

	if urgentFlush {
		go rt.flushOutboxAsync(4 * time.Second)
	}

	if outcome.Valid {
		return VerifyPINResponse{
			StatusCode: http.StatusOK,
			Body: map[string]any{
				"valid":            true,
				"verified_offline": true,
			},
		}, nil
	}
	if outcome.Locked {
		return VerifyPINResponse{
			StatusCode: http.StatusTooManyRequests,
			Body: map[string]any{
				"error":              protocol.ErrorBody{Code: "PIN_LOCKED", Message: "too many invalid PIN attempts; device temporarily locked"},
				"retry_after_sec":    outcome.RetryAfterSec,
				"attempts_remaining": 0,
				"verified_offline":   true,
			},
		}, nil
	}
	return VerifyPINResponse{
		StatusCode: http.StatusUnauthorized,
		Body: map[string]any{
			"error":              protocol.ErrorBody{Code: "INVALID_PIN", Message: "invalid guardian protection PIN"},
			"attempts_remaining": outcome.AttemptsRemaining,
			"verified_offline":   true,
		},
	}, nil
}

// SoftBlockBypass enqueues urgent app_usage.soft_block_bypassed and immediately flushes if ACTIVE_ONLINE.
func (rt *AgentRuntime) SoftBlockBypass(ctx context.Context, packageID, ruleID, reason string) (flushed bool, outboxLen int, err error) {
	packageID = strings.TrimSpace(packageID)
	if packageID == "" {
		return false, 0, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "package_id is required")
	}

	rt.mu.Lock()
	nowWall := rt.reportedWallTimeLocked()
	cat := "other"
	if meta, ok := rt.usage.InstalledApps[packageID]; ok && meta.Category != "" {
		cat = meta.Category
	}
	payloadBytes, _ := json.Marshal(map[string]any{
		"package_id": packageID,
		"category":   cat,
		"rule_id":    strings.TrimSpace(ruleID),
		"reason":     strings.TrimSpace(reason),
	})
	rt.appendOutboxLocked(protocol.TelemetryEnvelope{
		EventID:       "evt_" + uuid.NewString(),
		DeviceID:      rt.creds.DeviceID,
		ModuleID:      eval.ModuleID,
		EventType:     "soft_block_bypassed",
		SchemaVersion: 1,
		OccurredAt:    nowWall,
		MonotonicMs:   rt.monoNowMsLocked(),
		Payload:       payloadBytes,
	})
	outboxLen = len(rt.outbox.Events)
	active := rt.gate.State() == GateActiveOnline && rt.creds.Paired
	rt.mu.Unlock()

	if active {
		fCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		res, fErr := rt.FlushOutbox(fCtx, false)
		cancel()
		if fErr == nil {
			flushed = true
			outboxLen = res.OutboxLen
		}
	}
	return flushed, outboxLen, nil
}

// SendExtensionEvent sends a generic extension event via POST /api/v1/devices/{id}/extensions/{module_id}/events
// through NetworkGate (409 STANDBY_NETWORK_BLOCKED in standby; queues to outbox on active offline transport error).
func (rt *AgentRuntime) SendExtensionEvent(ctx context.Context, moduleID, eventType, severity, title string, payload json.RawMessage) (eventID string, alertCreated bool, queued bool, err error) {
	if err := rt.gate.RequireActive(); err != nil {
		return "", false, false, protocol.NewAPIError(http.StatusConflict, "STANDBY_NETWORK_BLOCKED", err.Error())
	}
	moduleID = strings.TrimSpace(moduleID)
	eventType = strings.TrimSpace(eventType)
	if moduleID == "" || eventType == "" {
		return "", false, false, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "module_id and event_type are required")
	}

	rt.mu.Lock()
	creds := rt.creds
	nowWall := rt.reportedWallTimeLocked()
	monoMs := rt.monoNowMsLocked()
	rt.mu.Unlock()
	if !creds.Paired {
		return "", false, false, protocol.NewAPIError(http.StatusConflict, "NOT_PAIRED", "device is not paired")
	}

	eventID = "evt_" + uuid.NewString()
	if len(bytes.TrimSpace(payload)) == 0 {
		payload = json.RawMessage("{}")
	}
	body, _ := json.Marshal(map[string]any{
		"event_id":   eventID,
		"event_type": eventType,
		"severity":   strings.TrimSpace(severity),
		"title":      strings.TrimSpace(title),
		"payload":    payload,
	})
	url := fmt.Sprintf("%s/api/v1/devices/%s/extensions/%s/events", rt.cfg.ServerURL, creds.DeviceID, moduleID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", false, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+creds.DeviceToken)

	resp, doErr := rt.gate.DoHTTP(ctx, req)
	if doErr != nil {
		if errors.Is(doErr, ErrStandbyNetworkBlocked) || rt.gate.State() == GateStandbySilent {
			return "", false, false, protocol.NewAPIError(http.StatusConflict, "STANDBY_NETWORK_BLOCKED", ErrStandbyNetworkBlocked.Error())
		}
		// Active offline fallback: persist in durable outbox for reconciliation on reconnect,
		// preserving optional severity/title metadata and arming the batch flush timer.
		sev := protocol.AlertSeverity(strings.ToLower(strings.TrimSpace(severity)))
		if !sev.IsValid() {
			sev = ""
		}
		rt.mu.Lock()
		rt.appendOutboxLocked(protocol.TelemetryEnvelope{
			EventID:       eventID,
			DeviceID:      creds.DeviceID,
			ModuleID:      moduleID,
			EventType:     eventType,
			SchemaVersion: 1,
			OccurredAt:    nowWall,
			MonotonicMs:   monoMs,
			Severity:      sev,
			Title:         strings.TrimSpace(title),
			Payload:       payload,
		})
		rt.armFlushTimerIfNeededLocked()
		rt.mu.Unlock()
		return eventID, false, true, nil
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", false, false, parseServerAPIError(resp.StatusCode, raw)
	}
	var out struct {
		EventID      string `json:"event_id"`
		AlertCreated bool   `json:"alert_created"`
	}
	_ = json.Unmarshal(raw, &out)
	if out.EventID != "" {
		eventID = out.EventID
	}
	return eventID, out.AlertCreated, false, nil
}

// FlushOutbox checkpoints any open active session segment (when checkpointActive==true) and flushes
// buffered events in <=500-event chunks over WS (HTTP fallback). Synchronously rejects in STANDBY_SILENT!
// Serialized via flushMu (lock hierarchy: standbyMu -> flushMu -> mu -> gate.mu) so concurrent callers
// never transmit duplicate telemetry_batch frames.
func (rt *AgentRuntime) FlushOutbox(ctx context.Context, checkpointActive bool) (FlushResult, error) {
	if err := rt.gate.RequireActive(); err != nil {
		return FlushResult{}, protocol.NewAPIError(http.StatusConflict, "STANDBY_NETWORK_BLOCKED", err.Error())
	}

	rt.flushMu.Lock()
	defer rt.flushMu.Unlock()

	if err := rt.gate.RequireActive(); err != nil {
		return FlushResult{}, protocol.NewAPIError(http.StatusConflict, "STANDBY_NETWORK_BLOCKED", err.Error())
	}

	rt.mu.Lock()
	if !rt.creds.Paired {
		outLen := len(rt.outbox.Events)
		rt.mu.Unlock()
		return FlushResult{Flushed: false, OutboxLen: outLen}, protocol.NewAPIError(http.StatusConflict, "NOT_PAIRED", "device is not paired")
	}
	if checkpointActive {
		rt.checkpointActiveSessionLocked()
		_ = rt.store.SaveUsageState(rt.usage)
	}
	rt.stopFlushTimerLocked()
	rt.mu.Unlock()

	var totalAcc, totalDedup int
	for {
		if err := rt.gate.RequireActive(); err != nil {
			return FlushResult{}, protocol.NewAPIError(http.StatusConflict, "STANDBY_NETWORK_BLOCKED", err.Error())
		}

		rt.mu.Lock()
		if len(rt.outbox.Events) == 0 {
			rt.mu.Unlock()
			return FlushResult{Flushed: true, Accepted: totalAcc, Deduplicated: totalDedup, OutboxLen: 0}, nil
		}
		n := len(rt.outbox.Events)
		if n > maxTelemetryBatchEvents {
			n = maxTelemetryBatchEvents
		}
		chunk := make([]protocol.TelemetryEnvelope, n)
		copy(chunk, rt.outbox.Events[:n])
		sess := rt.activeConn
		wsUp := rt.wsConnected && sess != nil
		wallNow := rt.reportedWallTimeLocked()
		rt.mu.Unlock()

		batchID := "b_" + uuid.NewString()
		var (
			acc   int
			dedup int
			err   error
		)
		if wsUp {
			acc, dedup, err = rt.sendTelemetryWS(ctx, sess, batchID, wallNow, chunk)
			if err != nil && !errors.Is(err, ErrStandbyNetworkBlocked) && rt.gate.State() == GateActiveOnline {
				// Fallback to HTTP telemetry if WS send/ack failed while ACTIVE_ONLINE.
				acc, dedup, err = rt.sendTelemetryHTTP(ctx, batchID, wallNow, chunk)
			}
		} else {
			acc, dedup, err = rt.sendTelemetryHTTP(ctx, batchID, wallNow, chunk)
		}
		if err != nil {
			rt.mu.Lock()
			outLen := len(rt.outbox.Events)
			gateState := rt.gate.State()
			if gateState == GateActiveOnline && outLen > 0 {
				rt.armFlushTimerIfNeededLocked()
			}
			rt.mu.Unlock()
			if errors.Is(err, ErrStandbyNetworkBlocked) || gateState == GateStandbySilent {
				return FlushResult{}, protocol.NewAPIError(http.StatusConflict, "STANDBY_NETWORK_BLOCKED", ErrStandbyNetworkBlocked.Error())
			}
			var apiErr *protocol.APIError
			if errors.As(err, &apiErr) {
				return FlushResult{Flushed: false, Accepted: totalAcc, Deduplicated: totalDedup, OutboxLen: outLen}, apiErr
			}
			return FlushResult{Flushed: false, Accepted: totalAcc, Deduplicated: totalDedup, OutboxLen: outLen},
				protocol.NewAPIError(http.StatusServiceUnavailable, "UPSTREAM_UNAVAILABLE", fmt.Sprintf("telemetry flush failed: %v", err))
		}

		rt.pruneOutbox(chunk)
		totalAcc += acc
		totalDedup += dedup
	}
}

// FetchPolicyConditional fetches GET /api/v1/devices/{id}/policy with If-None-Match ETag through NetworkGate.
func (rt *AgentRuntime) FetchPolicyConditional(ctx context.Context) (notModified bool, bundle protocol.PolicyBundle, err error) {
	if err := rt.gate.RequireActive(); err != nil {
		return false, protocol.PolicyBundle{}, err
	}
	rt.mu.Lock()
	creds := rt.creds
	curBundle := rt.bundle
	rt.mu.Unlock()
	if !creds.Paired {
		return false, protocol.PolicyBundle{}, errors.New("not paired")
	}

	url := fmt.Sprintf("%s/api/v1/devices/%s/policy", rt.cfg.ServerURL, creds.DeviceID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, protocol.PolicyBundle{}, err
	}
	req.Header.Set("Authorization", "Bearer "+creds.DeviceToken)
	if curBundle.PolicyHash != "" {
		req.Header.Set("If-None-Match", `"`+curBundle.PolicyHash+`"`)
	}

	resp, err := rt.gate.DoHTTP(ctx, req)
	if err != nil {
		return false, protocol.PolicyBundle{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified {
		return true, curBundle, nil
	}
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return false, protocol.PolicyBundle{}, parseServerAPIError(resp.StatusCode, raw)
	}

	var fetched protocol.PolicyBundle
	if err := json.Unmarshal(raw, &fetched); err != nil {
		return false, protocol.PolicyBundle{}, err
	}
	fetched = normalizeBundle(fetched)

	rt.mu.Lock()
	rt.bundle = fetched
	rt.syncServerGrantOffsetsLocked(rt.bundle)
	_ = rt.store.SavePolicyBundle(rt.bundle)
	rt.mu.Unlock()
	return false, fetched, nil
}

// PrepareTerminate sends client_terminating (0s skip-grace INTERRUPTED_KILLED) if ACTIVE_ONLINE & WS connected,
// waits up to 500ms for server close EOF, and persists clean_exit=true without yet closing ShutdownCh.
func (rt *AgentRuntime) PrepareTerminate(ctx context.Context, reason string) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "task_removed"
	}

	rt.mu.Lock()
	sess := rt.activeConn
	wsUp := rt.gate.State() == GateActiveOnline && rt.wsConnected && sess != nil
	clientTS := rt.reportedWallTimeLocked()
	rt.cancelAllTimersLocked()
	rt.mu.Unlock()

	if wsUp {
		_ = sess.writeJSON(protocol.ClientTerminatingMessage{
			Type:     protocol.MsgTypeClientTerminating,
			Reason:   reason,
			ClientTS: &clientTS,
		}, false)
		// Wait briefly for server's immediate CloseNow() EOF confirming 0s skip-grace INTERRUPTED_KILLED persisted.
		select {
		case <-sess.readDone:
		case <-time.After(500 * time.Millisecond):
		case <-ctx.Done():
		}
	}

	rt.mu.Lock()
	rt.closed = true
	wasStandby := rt.gate.State() == GateStandbySilent
	prev := rt.activeConn
	rt.activeConn = nil
	rt.wsConnected = false
	rt.cancelAllTimersLocked()
	rt.finalizeActiveSessionLocked("process_restarted_reconciled")
	_ = rt.store.SaveUsageState(rt.usage)
	_ = rt.store.SaveOutbox(rt.outbox)
	_ = rt.store.SaveRuntimeMarker(RuntimeMarker{
		CleanExit:  true,
		PID:        os.Getpid(),
		StartedAt:  rt.bootMono.UTC(),
		LastSeenAt: time.Now().UTC(),
		WasStandby: wasStandby,
		ExitReason: reason,
	})
	rt.mu.Unlock()

	rt.cancelPendingDebounce()
	if prev != nil {
		prev.closeSocket()
	}
	rt.gate.Close()
}

// TriggerShutdown closes ShutdownCh so the main process exits cleanly with code 0.
func (rt *AgentRuntime) TriggerShutdown() {
	rt.shutdownOnce.Do(func() { close(rt.shutdownCh) })
}

// --- Internal Transport & Outbox Helpers ---

func (rt *AgentRuntime) appendOutboxLocked(env protocol.TelemetryEnvelope) {
	rt.outbox.Events = append(rt.outbox.Events, env)
	_ = rt.store.SaveOutbox(rt.outbox)
}

func (rt *AgentRuntime) pruneOutbox(acked []protocol.TelemetryEnvelope) {
	if len(acked) == 0 {
		return
	}
	ackedSet := make(map[string]struct{}, len(acked))
	for _, ev := range acked {
		ackedSet[ev.EventID] = struct{}{}
	}
	rt.mu.Lock()
	remaining := make([]protocol.TelemetryEnvelope, 0, len(rt.outbox.Events))
	for _, ev := range rt.outbox.Events {
		if _, done := ackedSet[ev.EventID]; !done {
			remaining = append(remaining, ev)
		}
	}
	rt.outbox.Events = remaining
	_ = rt.store.SaveOutbox(rt.outbox)
	rt.mu.Unlock()
}

func (rt *AgentRuntime) sendTelemetryWS(ctx context.Context, sess *wsSession, batchID string, wallNow time.Time, events []protocol.TelemetryEnvelope) (int, int, error) {
	ackCh := sess.registerTelemetryAck(batchID)
	defer sess.unregisterTelemetryAck(batchID)

	if err := sess.writeJSON(protocol.TelemetryBatchMessage{
		Type:           protocol.MsgTypeTelemetryBatch,
		BatchID:        batchID,
		DeviceWallTime: &wallNow,
		Events:         events,
	}, false); err != nil {
		return 0, 0, err
	}
	rt.resetHeartbeatTimer()

	waitCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	select {
	case ack := <-ackCh:
		return ack.Accepted, ack.Deduplicated, nil
	case <-sess.closedCh:
		return 0, 0, errors.New("ws closed waiting for telemetry_ack")
	case <-waitCtx.Done():
		return 0, 0, waitCtx.Err()
	}
}

func (rt *AgentRuntime) sendTelemetryHTTP(ctx context.Context, batchID string, wallNow time.Time, events []protocol.TelemetryEnvelope) (int, int, error) {
	rt.mu.Lock()
	creds := rt.creds
	rt.mu.Unlock()

	body, _ := json.Marshal(map[string]any{
		"batch_id":         batchID,
		"device_wall_time": wallNow,
		"events":           events,
	})
	url := fmt.Sprintf("%s/api/v1/devices/%s/telemetry", rt.cfg.ServerURL, creds.DeviceID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+creds.DeviceToken)

	resp, err := rt.gate.DoHTTP(ctx, req)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return 0, 0, parseServerAPIError(resp.StatusCode, raw)
	}
	var out struct {
		Accepted     int `json:"accepted"`
		Deduplicated int `json:"deduplicated"`
	}
	_ = json.Unmarshal(raw, &out)
	return out.Accepted, out.Deduplicated, nil
}

func (rt *AgentRuntime) syncInventoryToServer(ctx context.Context) error {
	if rt.gate.State() != GateActiveOnline {
		return ErrStandbyNetworkBlocked
	}
	rt.mu.Lock()
	creds := rt.creds
	apps := make([]InstalledAppMeta, 0, len(rt.usage.InstalledApps))
	for _, a := range rt.usage.InstalledApps {
		apps = append(apps, a)
	}
	rt.mu.Unlock()
	if !creds.Paired || len(apps) == 0 {
		return nil
	}

	body, _ := json.Marshal(map[string]any{"apps": apps})
	url := fmt.Sprintf("%s/api/v1/modules/app_usage/devices/%s/apps", rt.cfg.ServerURL, creds.DeviceID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+creds.DeviceToken)

	resp, err := rt.gate.DoHTTP(ctx, req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// fetchAppGroupsOnly fetches the latest Guard Group AppGroups from the server and persists them
// into rt.usage.AppGroups (without re-evaluating the active app yet, used when a caller is about
// to install a new PolicyBundle and re-evaluate atomically).
func (rt *AgentRuntime) fetchAppGroupsOnly(ctx context.Context) error {
	if rt.gate.State() != GateActiveOnline {
		return ErrStandbyNetworkBlocked
	}
	rt.mu.Lock()
	creds := rt.creds
	rt.mu.Unlock()
	if !creds.Paired {
		return nil
	}

	url := fmt.Sprintf("%s/api/v1/modules/app_usage/devices/%s/apps", rt.cfg.ServerURL, creds.DeviceID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+creds.DeviceToken)

	resp, err := rt.gate.DoHTTP(ctx, req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var out struct {
		AppGroups []struct {
			ID       string   `json:"id"`
			Name     string   `json:"name"`
			Packages []string `json:"packages"`
		} `json:"app_groups"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}

	groups := make(map[string][]string, len(out.AppGroups)*2)
	for _, g := range out.AppGroups {
		groups[g.ID] = g.Packages
		groups[g.Name] = g.Packages
	}
	rt.mu.Lock()
	rt.usage.AppGroups = groups
	_ = rt.store.SaveUsageState(rt.usage)
	rt.mu.Unlock()
	return nil
}

// syncAppGroupsFromServer fetches updated AppGroups, persists usage_state.json, and immediately
// re-evaluates the active foreground app (applying side effects & flushing if urgent).
func (rt *AgentRuntime) syncAppGroupsFromServer(ctx context.Context) error {
	if err := rt.fetchAppGroupsOnly(ctx); err != nil {
		return err
	}
	var shouldFlush bool
	rt.mu.Lock()
	if !rt.closed {
		urgentFlush, batchFlush := rt.reevaluateActiveAppOnPolicyChangeLocked()
		_ = rt.store.SaveUsageState(rt.usage)
		shouldFlush = (urgentFlush || batchFlush) && rt.gate.State() == GateActiveOnline && rt.creds.Paired
	}
	rt.mu.Unlock()
	if shouldFlush {
		go rt.flushOutboxAsync(5 * time.Second)
	}
	return nil
}

func normalizeBundle(b protocol.PolicyBundle) protocol.PolicyBundle {
	if b.Rules == nil {
		b.Rules = make([]protocol.PolicyRule, 0)
	}
	if b.ActiveGrants == nil {
		b.ActiveGrants = make([]protocol.TemporaryGrant, 0)
	}
	if b.ExtensionConfigs == nil {
		b.ExtensionConfigs = make(map[string]json.RawMessage)
	}
	return b
}

func bundleNeedsAppGroups(b protocol.PolicyBundle) bool {
	for _, r := range b.Rules {
		if r.ModuleID == eval.ModuleID && r.Enabled {
			if t, err := eval.ParseRuleTarget(r.Payload); err == nil && t.Type == eval.TargetAppGroup {
				return true
			}
		}
	}
	for _, g := range b.ActiveGrants {
		if g.ModuleID != eval.ModuleID {
			continue
		}
		if t, err := eval.ParseRuleTarget(g.Payload); err == nil && t.Type == eval.TargetAppGroup {
			return true
		}
		var p struct {
			AppGroupID string `json:"app_group_id"`
		}
		if err := json.Unmarshal(g.Payload, &p); err == nil && strings.TrimSpace(p.AppGroupID) != "" {
			return true
		}
	}
	return false
}

func parseServerAPIError(status int, raw []byte) error {
	var env protocol.ErrorResponse
	if err := json.Unmarshal(raw, &env); err == nil && env.Error.Code != "" {
		return protocol.NewAPIError(status, env.Error.Code, env.Error.Message)
	}
	return protocol.NewAPIError(status, "UPSTREAM_ERROR", fmt.Sprintf("server returned status %d", status))
}

func deadlineOrDefault(ctx context.Context, fallback time.Duration) time.Time {
	if dl, ok := ctx.Deadline(); ok {
		return dl
	}
	return time.Now().Add(fallback)
}
