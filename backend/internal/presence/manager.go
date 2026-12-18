package presence

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
	"github.com/fallencrystal/yueguard/internal/telemetry"
)

// Metrics records presence WS counts, standby transitions, and kill detection latencies.
type Metrics interface {
	IncActiveWSDevices()
	DecActiveWSDevices()
	IncStandbyTransitions()
	RecordKillDetection(latencyMs int64)
}

// PolicyProvider supplies device PolicyBundles during WS hello and tracks synced versions.
type PolicyProvider interface {
	GetPolicyBundle(ctx context.Context, deviceID string) (protocol.PolicyBundle, error)
	MarkPolicySynced(ctx context.Context, deviceID string, version int64) error
}

// TelemetryIngestor handles WS telemetry_batch frames via the shared idempotent pipeline.
type TelemetryIngestor interface {
	IngestBatch(ctx context.Context, deviceID, groupID string, req telemetry.BatchRequest) (telemetry.BatchResult, error)
}

type deviceRuntime struct {
	mu                 sync.Mutex
	deviceID           string
	groupID            string
	deviceName         string
	state              protocol.PresenceState
	activeConn         *deviceConn
	activeConnID       string
	lastStateSeq       int64
	disconnectAt       time.Time
	standbySince       *time.Time
	graceStartedAt     *time.Time
	pausedUntil        *time.Time
	pauseReason        string
	lastSeenAt         *time.Time
	lastExitInfo       *protocol.LastExitInfo
	permissions        protocol.DevicePermissions
	openInterruptionID string
	openInterruptStart time.Time
	loaded             bool

	graceTimer     *time.Timer
	graceGen       uint64
	heartbeatTimer *time.Timer
	heartbeatGen   uint64
	pauseTimer     *time.Timer
	pauseGen       uint64
}

func (dr *deviceRuntime) disarmGraceLocked() {
	dr.graceGen++
	if dr.graceTimer != nil {
		dr.graceTimer.Stop()
		dr.graceTimer = nil
	}
}

func (dr *deviceRuntime) disarmHeartbeatLocked() {
	dr.heartbeatGen++
	if dr.heartbeatTimer != nil {
		dr.heartbeatTimer.Stop()
		dr.heartbeatTimer = nil
	}
}

func (dr *deviceRuntime) disarmPauseLocked() {
	dr.pauseGen++
	if dr.pauseTimer != nil {
		dr.pauseTimer.Stop()
		dr.pauseTimer = nil
	}
}

func (dr *deviceRuntime) disarmAllTimersLocked() {
	dr.disarmGraceLocked()
	dr.disarmHeartbeatLocked()
	dr.disarmPauseLocked()
}

func (dr *deviceRuntime) armGraceLocked(d time.Duration, fn func(gen uint64)) {
	dr.disarmGraceLocked()
	gen := dr.graceGen
	dr.graceTimer = time.AfterFunc(d, func() { fn(gen) })
}

func (dr *deviceRuntime) armHeartbeatLocked(d time.Duration, fn func(gen uint64)) {
	dr.disarmHeartbeatLocked()
	gen := dr.heartbeatGen
	dr.heartbeatTimer = time.AfterFunc(d, func() { fn(gen) })
}

func (dr *deviceRuntime) armPauseLocked(d time.Duration, fn func(gen uint64)) {
	dr.disarmPauseLocked()
	gen := dr.pauseGen
	dr.pauseTimer = time.AfterFunc(d, func() { fn(gen) })
}

func (dr *deviceRuntime) toStoreStateLocked(now time.Time) store.DevicePresenceState {
	return store.DevicePresenceState{
		DeviceID:           dr.deviceID,
		PresenceState:      dr.state,
		ActiveConnID:       dr.activeConnID,
		LastStateSeq:       dr.lastStateSeq,
		StandbySince:       cloneTimePtr(dr.standbySince),
		GraceStartedAt:     cloneTimePtr(dr.graceStartedAt),
		PausedUntil:        cloneTimePtr(dr.pausedUntil),
		PauseReason:        dr.pauseReason,
		LastSeenAt:         cloneTimePtr(dr.lastSeenAt),
		LastStateChangeAt:  now.UTC(),
		LastExitInfo:       dr.lastExitInfo,
		OpenInterruptionID: dr.openInterruptionID,
	}
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}

// Manager coordinates the 8-state Presence FSM, connection_id fencing, active WS registry, and timers.
type Manager struct {
	cfg       config.Config
	store     store.Store
	registry  *modules.Registry
	policy    PolicyProvider
	telemetry TelemetryIngestor
	alerts    modules.AlertDispatcher
	realtime  modules.RealtimeBroadcaster
	metrics   Metrics
	logger    *slog.Logger
	clock     func() time.Time

	graceDuration     time.Duration
	heartbeatTimeout  time.Duration
	helloTimeout      time.Duration

	mu       sync.RWMutex
	devices  map[string]*deviceRuntime
	shutting bool
}

// ManagerOption allows tests to specify sub-second grace/heartbeat durations cleanly.
type ManagerOption func(*Manager)

func WithGraceDuration(d time.Duration) ManagerOption {
	return func(m *Manager) {
		if d > 0 {
			m.graceDuration = d
		}
	}
}

func WithHeartbeatTimeout(d time.Duration) ManagerOption {
	return func(m *Manager) {
		if d > 0 {
			m.heartbeatTimeout = d
		}
	}
}

func WithHelloTimeout(d time.Duration) ManagerOption {
	return func(m *Manager) {
		if d > 0 {
			m.helloTimeout = d
		}
	}
}

// NewManager constructs a presence.Manager.
func NewManager(
	cfg config.Config,
	st store.Store,
	reg *modules.Registry,
	pol PolicyProvider,
	tel TelemetryIngestor,
	alerts modules.AlertDispatcher,
	rt modules.RealtimeBroadcaster,
	metrics Metrics,
	logger *slog.Logger,
	clock func() time.Time,
	opts ...ManagerOption,
) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	hbTimeout := time.Duration(cfg.HeartbeatTimeoutSec) * time.Second
	helloTimeout := 10 * time.Second
	if hbTimeout < helloTimeout {
		helloTimeout = hbTimeout
	}
	if helloTimeout < 2*time.Second {
		helloTimeout = 2 * time.Second
	}
	m := &Manager{
		cfg:              cfg,
		store:            st,
		registry:         reg,
		policy:           pol,
		telemetry:        tel,
		alerts:           alerts,
		realtime:         rt,
		metrics:          metrics,
		logger:           logger,
		clock:            clock,
		graceDuration:    time.Duration(cfg.GraceWindowSec) * time.Second,
		heartbeatTimeout: hbTimeout,
		helloTimeout:     helloTimeout,
		devices:          make(map[string]*deviceRuntime),
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

func (m *Manager) protocolConfig() protocol.ProtocolConfig {
	return protocol.ProtocolConfig{
		HeartbeatIntervalSec:  m.cfg.HeartbeatIntervalSec,
		HeartbeatTimeoutSec:   m.cfg.HeartbeatTimeoutSec,
		GraceWindowSec:        m.cfg.GraceWindowSec,
		BatchFlushIntervalSec: m.cfg.BatchFlushIntervalSec,
		BatchMaxEvents:        m.cfg.BatchMaxEvents,
		StandbyDebounceMs:     m.cfg.StandbyDebounceMs,
		StandbyFlushTimeoutMs: m.cfg.StandbyFlushTimeoutMs,
	}
}

func (m *Manager) getOrCreateRuntime(deviceID string) *deviceRuntime {
	m.mu.RLock()
	dr, ok := m.devices[deviceID]
	m.mu.RUnlock()
	if ok {
		return dr
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if dr, ok = m.devices[deviceID]; ok {
		return dr
	}
	dr = &deviceRuntime{
		deviceID:    deviceID,
		state:       protocol.StateUnpaired,
		permissions: protocol.DefaultDevicePermissions(),
	}
	m.devices[deviceID] = dr
	return dr
}

func (m *Manager) getRuntimeIfExists(deviceID string) *deviceRuntime {
	m.mu.RLock()
	dr := m.devices[deviceID]
	m.mu.RUnlock()
	return dr
}

// ensureLoadedLocked hydrates dr from SQLite on first access (must hold dr.mu).
func (m *Manager) ensureLoadedLocked(ctx context.Context, dr *deviceRuntime) error {
	if dr.loaded {
		return nil
	}
	dwp, err := m.store.GetDeviceDetail(ctx, dr.deviceID)
	if err != nil {
		return err
	}
	dr.groupID = dwp.GroupID
	dr.deviceName = dwp.Name
	dr.state = dwp.Presence.PresenceState
	dr.activeConnID = dwp.Presence.ActiveConnID
	dr.lastStateSeq = dwp.Presence.LastStateSeq
	dr.standbySince = cloneTimePtr(dwp.Presence.StandbySince)
	dr.graceStartedAt = cloneTimePtr(dwp.Presence.GraceStartedAt)
	if dr.graceStartedAt != nil {
		dr.disconnectAt = *dr.graceStartedAt
	}
	dr.pausedUntil = cloneTimePtr(dwp.Presence.PausedUntil)
	dr.pauseReason = dwp.Presence.PauseReason
	dr.lastSeenAt = cloneTimePtr(dwp.Presence.LastSeenAt)
	dr.lastExitInfo = dwp.Presence.LastExitInfo
	dr.permissions = dwp.Permissions
	dr.openInterruptionID = dwp.Presence.OpenInterruptionID
	if dr.openInterruptionID != "" {
		dr.openInterruptStart = m.resolveOpenInterruptStart(ctx, dr.deviceID, dr.openInterruptionID, dwp.Presence.LastStateChangeAt)
	}
	dr.loaded = true
	return nil
}

func (m *Manager) resolveOpenInterruptStart(ctx context.Context, deviceID, openID string, fallback time.Time) time.Time {
	if openID == "" {
		return time.Time{}
	}
	if ints, err := m.store.ListDeviceInterruptions(ctx, deviceID, 10); err == nil {
		for _, item := range ints {
			if item.ID == openID {
				return item.StartedAt
			}
		}
	}
	return fallback
}

// Start recovers persisted PAUSED and ACTIVE/DISCONNECT_GRACE devices after server restart.
func (m *Manager) Start(ctx context.Context) error {
	rows, err := m.store.ListDevicesByStates(ctx, []protocol.PresenceState{
		protocol.StateActive,
		protocol.StatePermissionRevoked,
		protocol.StateDisconnectGrace,
		protocol.StatePaused,
	})
	if err != nil {
		return err
	}

	now := m.clock().UTC()
	for _, dwp := range rows {
		dr := m.getOrCreateRuntime(dwp.ID)
		dr.mu.Lock()
		dr.groupID = dwp.GroupID
		dr.deviceName = dwp.Name
		dr.state = dwp.Presence.PresenceState
		dr.activeConnID = ""
		dr.lastStateSeq = dwp.Presence.LastStateSeq
		dr.standbySince = cloneTimePtr(dwp.Presence.StandbySince)
		dr.graceStartedAt = cloneTimePtr(dwp.Presence.GraceStartedAt)
		dr.pausedUntil = cloneTimePtr(dwp.Presence.PausedUntil)
		dr.pauseReason = dwp.Presence.PauseReason
		dr.lastSeenAt = cloneTimePtr(dwp.Presence.LastSeenAt)
		dr.lastExitInfo = dwp.Presence.LastExitInfo
		dr.permissions = dwp.Permissions
		dr.openInterruptionID = dwp.Presence.OpenInterruptionID
		if dr.openInterruptionID != "" {
			dr.openInterruptStart = m.resolveOpenInterruptStart(ctx, dwp.ID, dr.openInterruptionID, dwp.Presence.LastStateChangeAt)
		}
		dr.loaded = true

		switch dr.state {
		case protocol.StatePaused:
			if dr.pausedUntil != nil {
				rem := dr.pausedUntil.Sub(now)
				if rem <= 0 {
					rem = 10 * time.Millisecond
				}
				dr.armPauseLocked(rem, func(gen uint64) {
					m.onPauseExpired(dr, gen)
				})
			}
		case protocol.StateActive, protocol.StatePermissionRevoked, protocol.StateDisconnectGrace:
			dr.state = protocol.StateDisconnectGrace
			dr.disconnectAt = now
			dr.graceStartedAt = &now
			_ = m.store.UpdatePresenceState(ctx, dr.toStoreStateLocked(now))
			dr.armGraceLocked(m.graceDuration, func(gen uint64) {
				m.onGraceExpired(dr, gen)
			})
		}
		dr.mu.Unlock()
	}
	return nil
}

// Shutdown disarms all active timers and closes every live device WebSocket cleanly.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	m.shutting = true
	list := make([]*deviceRuntime, 0, len(m.devices))
	for _, dr := range m.devices {
		list = append(list, dr)
	}
	m.mu.Unlock()

	for _, dr := range list {
		dr.mu.Lock()
		dr.disarmAllTimersLocked()
		conn := dr.activeConn
		dr.activeConn = nil
		dr.mu.Unlock()
		if conn != nil {
			conn.CloseNow()
		}
	}
}

// PushToDevice sends msg ONLY when the device is ACTIVE with a live WS connection.
// Strictly NEVER sends anything to STANDBY, PAUSED, UNPAIRED, or disconnected devices.
func (m *Manager) PushToDevice(deviceID string, msg any) bool {
	dr := m.getRuntimeIfExists(deviceID)
	if dr == nil {
		return false
	}
	dr.mu.Lock()
	if dr.state != protocol.StateActive || dr.activeConn == nil {
		dr.mu.Unlock()
		return false
	}
	conn := dr.activeConn
	dr.mu.Unlock()
	return conn.SendJSON(msg)
}

// PushPolicyIfActive implements policy.DevicePolicyPusher.
// Guarantees 0 bytes sent to STANDBY devices!
func (m *Manager) PushPolicyIfActive(deviceID string, bundle protocol.PolicyBundle) bool {
	bCopy := bundle
	return m.PushToDevice(deviceID, protocol.PolicyUpdateMessage{
		Type:         protocol.MsgTypePolicyUpdate,
		PolicyBundle: &bCopy,
	})
}

// ActiveConnID returns the currently active connection_id for FleetLiveInspector.
func (m *Manager) ActiveConnID(deviceID string) string {
	dr := m.getRuntimeIfExists(deviceID)
	if dr == nil {
		return ""
	}
	dr.mu.Lock()
	defer dr.mu.Unlock()
	if dr.activeConn == nil {
		return ""
	}
	return dr.activeConnID
}

// IsWSConnected returns whether deviceID currently holds a live WS connection.
func (m *Manager) IsWSConnected(deviceID string) bool {
	dr := m.getRuntimeIfExists(deviceID)
	if dr == nil {
		return false
	}
	dr.mu.Lock()
	defer dr.mu.Unlock()
	return dr.activeConn != nil
}
