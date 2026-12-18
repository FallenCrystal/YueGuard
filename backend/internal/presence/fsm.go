package presence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
	"github.com/fallencrystal/yueguard/internal/telemetry"
)

const (
	maxExitDescBytes = 8192
	// maxPauseDurationSec caps monitoring pauses to 30 days (2,592,000s),
	// preventing signed int64 time.Duration nanosecond overflow (> 9,223,372,036s).
	maxPauseDurationSec = 30 * 24 * 3600
)

func sanitizeLastExitInfo(in *protocol.LastExitInfo) *protocol.LastExitInfo {
	if in == nil {
		return nil
	}
	out := *in
	if len(out.Description) > maxExitDescBytes {
		b := []byte(out.Description[:maxExitDescBytes])
		for len(b) > 0 && !utf8.Valid(b) {
			b = b[:len(b)-1]
		}
		out.Description = string(b)
	}
	return &out
}

func runActions(actions []func()) {
	for _, fn := range actions {
		if fn != nil {
			fn()
		}
	}
}

// closeOpenInterruptionLocked closes any currently open interruption log on dr
// (must hold dr.mu), clears openInterruptionID/openInterruptStart, and returns downtime_ms.
func (m *Manager) closeOpenInterruptionLocked(ctx context.Context, dr *deviceRuntime, at time.Time, exitInfo *protocol.LastExitInfo) *int64 {
	if dr.openInterruptionID == "" {
		return nil
	}
	var downMs int64
	if !dr.openInterruptStart.IsZero() {
		downMs = at.Sub(dr.openInterruptStart).Milliseconds()
		if downMs < 0 {
			downMs = 0
		}
	}
	_ = m.store.CloseInterruptionLog(ctx, dr.openInterruptionID, at, downMs, exitInfo)
	dr.openInterruptionID = ""
	dr.openInterruptStart = time.Time{}
	return &downMs
}

func diffStringSlices(curr, prev []string) []string {
	prevSet := make(map[string]struct{}, len(prev))
	for _, p := range prev {
		prevSet[p] = struct{}{}
	}
	var added []string
	for _, c := range curr {
		if _, ok := prevSet[c]; !ok {
			added = append(added, c)
		}
	}
	return added
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// handleHello transitions a device onto a new fenced WS connection and returns whether the socket stays open.
func (m *Manager) handleHello(ctx context.Context, conn *deviceConn, msg protocol.HelloMessage, hasTimezone bool) bool {
	connID := strings.TrimSpace(msg.ConnectionID)
	if connID == "" {
		connID = "conn_" + uuid.NewString()
	}
	conn.connID = connID

	now := m.clock().UTC()
	exitInfo := sanitizeLastExitInfo(msg.LastExitInfo)

	dr := m.getOrCreateRuntime(conn.deviceID)
	var actions []func()
	var keepOpen bool

	dr.mu.Lock()
	// Re-check device status in SQLite strictly inside dr.mu to linearize handleHello vs RevokeDevice.
	dev, err := m.store.GetDeviceByID(ctx, conn.deviceID)
	if err != nil {
		dr.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			conn.CloseWithCode(protocol.CloseDeviceUnpaired, protocol.CloseReasonDeviceUnpaired)
		} else {
			conn.CloseWithCode(protocol.CloseAuthInvalid, protocol.CloseReasonAuthInvalid)
		}
		return false
	}
	if dev.RevokedAt != nil {
		dr.state = protocol.StateUnpaired
		dr.mu.Unlock()
		conn.CloseWithCode(protocol.CloseDeviceUnpaired, protocol.CloseReasonDeviceUnpaired)
		return false
	}
	if err := m.ensureLoadedLocked(ctx, dr); err != nil {
		dr.mu.Unlock()
		conn.CloseWithCode(protocol.CloseAuthInvalid, protocol.CloseReasonAuthInvalid)
		return false
	}
	dr.groupID = dev.GroupID
	dr.deviceName = dev.Name

	// If device is currently PAUSED (and pause window hasn't expired), keep PAUSED and close with 4005.
	if dr.state == protocol.StatePaused && (dr.pausedUntil == nil || now.Before(*dr.pausedUntil)) {
		dr.mu.Unlock()
		conn.CloseWithCode(protocol.CloseMonitoringPaused, protocol.CloseReasonMonitoringPaused)
		return false
	}

	fromState := dr.state
	prevLastSeenAt := dr.lastSeenAt
	hadOpenInterruption := dr.openInterruptionID != ""
	prevConn := dr.activeConn
	if prevConn != nil && prevConn != conn {
		actions = append(actions, func() {
			prevConn.CloseWithCode(protocol.CloseSupersededConn, protocol.CloseReasonSupersededConn)
		})
	}

	dr.disarmGraceLocked()
	dr.disarmPauseLocked()
	dr.activeConn = conn
	dr.activeConnID = conn.connID
	dr.lastStateSeq = 0
	dr.standbySince = nil
	dr.graceStartedAt = nil
	dr.pausedUntil = nil
	dr.pauseReason = ""
	dr.lastSeenAt = &now
	if exitInfo != nil {
		dr.lastExitInfo = exitInfo
	}

	prevMissingPerms := dr.permissions.Missing()
	missingPerms := []string{}
	if msg.Permissions != nil {
		dr.permissions = *msg.Permissions
		missingPerms = msg.Permissions.Missing()
	}

	targetState := protocol.StateActive
	if len(missingPerms) > 0 {
		targetState = protocol.StatePermissionRevoked
	} else if msg.Permissions == nil {
		dr.permissions = protocol.DefaultDevicePermissions()
	}
	dr.state = targetState
	permsChanged := msg.Permissions != nil && !equalStringSlices(prevMissingPerms, missingPerms)

	// Arm active heartbeat timer fenced by (heartbeatGen, activeConn, activeConnID).
	armedConn := conn
	armedConnID := conn.connID
	dr.armHeartbeatLocked(m.heartbeatTimeout, func(gen uint64) {
		m.onHeartbeatTimeout(dr, gen, armedConn, armedConnID)
	})

	// Update device metadata in DB (capabilities, permissions, app_version, platform, tz).
	upd := store.DeviceMetadataUpdate{
		Now: now,
	}
	if strings.TrimSpace(msg.AppVersion) != "" {
		v := strings.TrimSpace(msg.AppVersion)
		upd.AppVersion = &v
	}
	if strings.TrimSpace(msg.Platform) != "" {
		v := strings.TrimSpace(msg.Platform)
		upd.Platform = &v
	}
	if msg.Capabilities != nil {
		upd.Capabilities = msg.Capabilities
	}
	if (hasTimezone || msg.TimezoneOffsetMin != 0) && msg.TimezoneOffsetMin >= -720 && msg.TimezoneOffsetMin <= 840 {
		tz := msg.TimezoneOffsetMin
		upd.TimezoneOffsetMin = &tz
	}
	if msg.Permissions != nil {
		p := *msg.Permissions
		upd.Permissions = &p
	}
	_ = m.store.UpdateDeviceMetadata(ctx, dev.ID, upd)

	var recoveredDowntime *int64

	// Recovery path from INTERRUPTED_KILLED / OFFLINE_TIMEOUT / PERMISSION_REVOKED (or open interruption).
	// A freshly paired device starts in OFFLINE_TIMEOUT with last_seen_at == nil and no open interruption;
	// its first-ever WS hello transitions OFFLINE_TIMEOUT -> ACTIVE with zero spurious device.recovered alerts.
	if targetState == protocol.StateActive &&
		(fromState == protocol.StateInterruptedKilled || fromState == protocol.StateOfflineTimeout || fromState == protocol.StatePermissionRevoked || hadOpenInterruption) {
		if hadOpenInterruption {
			recoveredDowntime = m.closeOpenInterruptionLocked(ctx, dr, now, exitInfo)
		}
		if (hadOpenInterruption || prevLastSeenAt != nil) &&
			(fromState == protocol.StateInterruptedKilled || fromState == protocol.StateOfflineTimeout || fromState == protocol.StatePermissionRevoked) {
			groupID := dr.groupID
			devID := dr.deviceID
			devName := dr.deviceName
			dt := recoveredDowntime
			ex := exitInfo
			actions = append(actions, func() {
				if m.alerts != nil {
					payloadObj := map[string]any{
						"from_state": fromState,
						"to_state":   protocol.StateActive,
					}
					if dt != nil {
						payloadObj["downtime_ms"] = *dt
					}
					if ex != nil {
						payloadObj["last_exit_info"] = ex
					}
					pb, _ := json.Marshal(payloadObj)
					_, _ = m.alerts.Dispatch(context.Background(), protocol.AlertEnvelope{
						GroupID:    groupID,
						DeviceID:   devID,
						ModuleID:   "core",
						AlertType:  "device.recovered",
						Severity:   protocol.SeverityInfo,
						Title:      "Device Recovered",
						Message:    fmt.Sprintf("Device %q recovered to ACTIVE from %s", devName, fromState),
						OccurredAt: now,
						Payload:    pb,
					})
				}
			})
		}
	}

	// Permission revocation on hello (initial transition OR incremental revocation of additional permissions).
	if targetState == protocol.StatePermissionRevoked {
		newlyRevoked := diffStringSlices(missingPerms, prevMissingPerms)
		if fromState != protocol.StatePermissionRevoked {
			m.closeOpenInterruptionLocked(ctx, dr, now, exitInfo)
			intID := "int_" + uuid.NewString()
			detailsBytes, _ := json.Marshal(map[string]any{"missing_permissions": missingPerms})
			_ = m.store.CreateInterruptionLog(ctx, store.InterruptionLog{
				ID:           intID,
				DeviceID:     dr.deviceID,
				GroupID:      dr.groupID,
				Reason:       "permission_revoked",
				StateEntered: protocol.StatePermissionRevoked,
				StartedAt:    now,
				Details:      detailsBytes,
			})
			dr.openInterruptionID = intID
			dr.openInterruptStart = now
		}

		if fromState != protocol.StatePermissionRevoked || len(newlyRevoked) > 0 {
			groupID := dr.groupID
			devID := dr.deviceID
			devName := dr.deviceName
			miss := append([]string(nil), missingPerms...)
			newly := append([]string(nil), newlyRevoked...)
			if newly == nil {
				newly = []string{}
			}
			actions = append(actions, func() {
				if m.alerts != nil {
					pb, _ := json.Marshal(map[string]any{
						"missing_permissions":       miss,
						"newly_revoked_permissions": newly,
					})
					_, _ = m.alerts.Dispatch(context.Background(), protocol.AlertEnvelope{
						GroupID:    groupID,
						DeviceID:   devID,
						ModuleID:   "core",
						AlertType:  "device.permission_revoked",
						Severity:   protocol.SeverityCritical,
						Title:      "Required Permissions Revoked",
						Message:    fmt.Sprintf("Device %q is missing required permissions: %s", devName, strings.Join(miss, ", ")),
						OccurredAt: now,
						Payload:    pb,
					})
				}
			})
		}
	}

	_ = m.store.UpdatePresenceState(ctx, dr.toStoreStateLocked(now))
	groupID := dr.groupID
	devID := dr.deviceID
	keepOpen = true
	dr.mu.Unlock()

	// Execute side effects strictly outside dr.mu!
	runActions(actions)

	// Negotiate capabilities
	enabledCaps := []string{}
	if m.registry != nil {
		if negotiated, err := m.registry.NegotiateCapabilities(ctx, msg.Capabilities); err == nil {
			enabledCaps = negotiated
		}
	}

	// Clock skew calculation & tamper alert
	var clockSkewMs int64
	if msg.DeviceWallTime != nil && !msg.DeviceWallTime.IsZero() {
		skew := msg.DeviceWallTime.UTC().Sub(now)
		clockSkewMs = skew.Milliseconds()
		if exceeded, skewSec := telemetry.CheckClockSkew(skew, m.cfg.ClockSkewThresholdSec); exceeded && m.alerts != nil {
			pb, _ := json.Marshal(map[string]any{
				"skew_sec":      skewSec,
				"threshold_sec": m.cfg.ClockSkewThresholdSec,
				"source":        "hello",
			})
			_, _ = m.alerts.Dispatch(context.Background(), protocol.AlertEnvelope{
				GroupID:    groupID,
				DeviceID:   devID,
				ModuleID:   "core",
				AlertType:  "tamper.clock_skew",
				Severity:   protocol.SeverityWarning,
				Title:      "Device clock skew detected",
				Message:    fmt.Sprintf("Device wall clock differs from server UTC by %ds (threshold %ds)", skewSec, m.cfg.ClockSkewThresholdSec),
				OccurredAt: now,
				Payload:    pb,
			})
		}
	}

	// Load versioned policy bundle; deliver inline iff device is behind server version.
	policyUpToDate := true
	var policyBundlePtr *protocol.PolicyBundle
	if m.policy != nil {
		if bundle, err := m.policy.GetPolicyBundle(ctx, devID); err == nil {
			if msg.PolicyVersion > 0 && msg.PolicyVersion >= bundle.PolicyVersion {
				policyUpToDate = true
				policyBundlePtr = nil
				_ = m.policy.MarkPolicySynced(ctx, devID, msg.PolicyVersion)
			} else {
				policyUpToDate = false
				bCopy := bundle
				policyBundlePtr = &bCopy
			}
		}
	}

	conn.SendJSON(protocol.HelloAckMessage{
		Type:                protocol.MsgTypeHelloAck,
		ServerTime:          now,
		ClockSkewMs:         clockSkewMs,
		EnabledCapabilities: enabledCaps,
		Config:              m.protocolConfig(),
		PolicyUpToDate:      policyUpToDate,
		PolicyBundle:        policyBundlePtr,
	})

	if m.realtime != nil && (fromState != targetState || recoveredDowntime != nil || (targetState == protocol.StatePermissionRevoked && permsChanged)) {
		m.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventDevicePresenceChanged, protocol.PresenceChangedPayload{
			DeviceID:     devID,
			GroupID:      groupID,
			FromState:    fromState,
			ToState:      targetState,
			Reason:       "hello",
			ChangedAt:    now,
			DowntimeMs:   recoveredDowntime,
			LastExitInfo: exitInfo,
		})
	}

	return keepOpen
}

func (m *Manager) resetHeartbeatIfActive(ctx context.Context, conn *deviceConn, now time.Time) bool {
	dr := m.getRuntimeIfExists(conn.deviceID)
	if dr == nil {
		return false
	}
	dr.mu.Lock()
	defer dr.mu.Unlock()
	if dr.activeConn != conn || dr.activeConnID != conn.connID {
		return false
	}
	if dr.state != protocol.StateActive && dr.state != protocol.StatePermissionRevoked {
		return false
	}
	dr.lastSeenAt = &now
	armedConn := conn
	armedConnID := conn.connID
	dr.armHeartbeatLocked(m.heartbeatTimeout, func(gen uint64) {
		m.onHeartbeatTimeout(dr, gen, armedConn, armedConnID)
	})
	_ = m.store.UpdatePresenceState(ctx, dr.toStoreStateLocked(now))
	return true
}

func (m *Manager) handlePing(ctx context.Context, conn *deviceConn, msg protocol.PingMessage) {
	now := m.clock().UTC()
	if !m.resetHeartbeatIfActive(ctx, conn, now) {
		return
	}
	conn.SendJSON(protocol.PongMessage{
		Type:       protocol.MsgTypePong,
		Seq:        msg.Seq,
		ServerTime: now,
	})
}

func (m *Manager) handleTelemetryBatch(ctx context.Context, conn *deviceConn, msg protocol.TelemetryBatchMessage) {
	now := m.clock().UTC()
	m.resetHeartbeatIfActive(ctx, conn, now)
	if m.telemetry == nil {
		conn.SendJSON(protocol.TelemetryAckMessage{
			Type:    protocol.MsgTypeTelemetryAck,
			BatchID: msg.BatchID,
		})
		return
	}
	res, err := m.telemetry.IngestBatch(ctx, conn.deviceID, conn.groupID, telemetry.BatchRequest{
		BatchID:        msg.BatchID,
		DeviceWallTime: msg.DeviceWallTime,
		Events:         msg.Events,
	})
	if err != nil {
		code := "INVALID_REQUEST"
		errMsg := err.Error()
		var apiErr *protocol.APIError
		if errors.As(err, &apiErr) {
			code = apiErr.Code
			errMsg = apiErr.Message
		}
		conn.SendJSON(protocol.WSErrorMessage{
			Type:    protocol.MsgTypeWSError,
			Code:    code,
			Message: errMsg,
		})
		return
	}
	conn.SendJSON(protocol.TelemetryAckMessage{
		Type:         protocol.MsgTypeTelemetryAck,
		BatchID:      res.BatchID,
		Accepted:     res.Accepted,
		Deduplicated: res.Deduplicated,
	})
}

func (m *Manager) handlePolicyAck(ctx context.Context, conn *deviceConn, msg protocol.PolicyAckMessage) {
	now := m.clock().UTC()
	if !m.resetHeartbeatIfActive(ctx, conn, now) {
		return
	}
	if m.policy != nil {
		_ = m.policy.MarkPolicySynced(ctx, conn.deviceID, msg.PolicyVersion)
	}
	if m.realtime != nil {
		m.realtime.BroadcastGroupAndAdmin(conn.groupID, protocol.EventPolicySynced, protocol.PolicySyncedPayload{
			DeviceID:      conn.deviceID,
			PolicyVersion: msg.PolicyVersion,
			SyncedAt:      now,
		})
	}
}

func (m *Manager) handleStateTransition(ctx context.Context, conn *deviceConn, msg protocol.StateTransitionMessage) {
	dr := m.getRuntimeIfExists(conn.deviceID)
	if dr == nil {
		return
	}
	now := m.clock().UTC()
	var actions []func()

	dr.mu.Lock()
	if dr.activeConn != conn || dr.activeConnID != conn.connID {
		dr.mu.Unlock()
		return
	}
	if msg.StateSeq < 0 {
		dr.mu.Unlock()
		conn.SendJSON(protocol.WSErrorMessage{
			Type:    protocol.MsgTypeWSError,
			Code:    "INVALID_FRAME",
			Message: "state_seq must be >= 0",
		})
		return
	}
	// Stale state_seq guard (allows initial 0 when lastStateSeq == 0 for minimal raw-WS clients,
	// rejects any msg.StateSeq <= dr.lastStateSeq once state_seq > 0 has been observed).
	if msg.StateSeq > 0 {
		if msg.StateSeq <= dr.lastStateSeq {
			dr.mu.Unlock()
			return
		}
		dr.lastStateSeq = msg.StateSeq
	} else if dr.lastStateSeq > 0 {
		dr.mu.Unlock()
		return
	}

	fromState := dr.state
	groupID := dr.groupID
	devID := dr.deviceID
	devName := dr.deviceName

	switch msg.ToState {
	case protocol.StateStandby:
		if fromState != protocol.StateActive && fromState != protocol.StatePermissionRevoked && fromState != protocol.StateStandby {
			dr.mu.Unlock()
			return
		}
		// Disarm ALL liveness timers: zero kill/timeout alerts while STANDBY!
		dr.disarmHeartbeatLocked()
		dr.disarmGraceLocked()
		dr.state = protocol.StateStandby
		dr.standbySince = &now
		dr.lastSeenAt = &now
		_ = m.store.UpdatePresenceState(ctx, dr.toStoreStateLocked(now))

		stateSeq := msg.StateSeq
		standbySince := now
		actions = append(actions, func() {
			if m.metrics != nil && fromState != protocol.StateStandby {
				m.metrics.IncStandbyTransitions()
			}
			conn.SendJSON(protocol.StandbyAckMessage{
				Type:         protocol.MsgTypeStandbyAck,
				StateSeq:     stateSeq,
				StandbySince: standbySince,
			})
			if m.realtime != nil && fromState != protocol.StateStandby {
				m.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventDevicePresenceChanged, protocol.PresenceChangedPayload{
					DeviceID:     devID,
					GroupID:      groupID,
					FromState:    fromState,
					ToState:      protocol.StateStandby,
					Reason:       msg.Reason,
					ChangedAt:    now,
					StandbySince: &standbySince,
				})
			}
		})

	case protocol.StatePermissionRevoked:
		prevMissing := dr.permissions.Missing()
		dr.state = protocol.StatePermissionRevoked
		dr.lastSeenAt = &now
		armedConn := conn
		armedConnID := conn.connID
		dr.armHeartbeatLocked(m.heartbeatTimeout, func(gen uint64) {
			m.onHeartbeatTimeout(dr, gen, armedConn, armedConnID)
		})

		perms := protocol.DefaultDevicePermissions()
		for _, mp := range msg.MissingPermissions {
			switch mp {
			case "usage_stats":
				perms.UsageStats = false
			case "overlay":
				perms.Overlay = false
			case "accessibility":
				perms.Accessibility = false
			}
		}
		dr.permissions = perms
		_ = m.store.UpdateDeviceMetadata(ctx, devID, store.DeviceMetadataUpdate{
			Permissions: &perms,
			Now:         now,
		})

		newMissing := perms.Missing()
		if len(newMissing) == 0 && len(msg.MissingPermissions) > 0 {
			newMissing = append([]string(nil), msg.MissingPermissions...)
		}
		newlyRevoked := diffStringSlices(newMissing, prevMissing)
		permsChanged := !equalStringSlices(prevMissing, newMissing)

		if fromState != protocol.StatePermissionRevoked {
			m.closeOpenInterruptionLocked(ctx, dr, now, nil)
			intID := "int_" + uuid.NewString()
			detailsBytes, _ := json.Marshal(map[string]any{
				"missing_permissions": newMissing,
				"reason":              msg.Reason,
			})
			_ = m.store.CreateInterruptionLog(ctx, store.InterruptionLog{
				ID:           intID,
				DeviceID:     devID,
				GroupID:      groupID,
				Reason:       "permission_revoked",
				StateEntered: protocol.StatePermissionRevoked,
				StartedAt:    now,
				Details:      detailsBytes,
			})
			dr.openInterruptionID = intID
			dr.openInterruptStart = now
		}

		emitAlert := fromState != protocol.StatePermissionRevoked || len(newlyRevoked) > 0
		emitBroadcast := fromState != protocol.StatePermissionRevoked || permsChanged
		if emitAlert || emitBroadcast {
			miss := append([]string(nil), newMissing...)
			newly := append([]string(nil), newlyRevoked...)
			if newly == nil {
				newly = []string{}
			}
			actions = append(actions, func() {
				if emitAlert && m.alerts != nil {
					pb, _ := json.Marshal(map[string]any{
						"missing_permissions":       miss,
						"newly_revoked_permissions": newly,
					})
					_, _ = m.alerts.Dispatch(context.Background(), protocol.AlertEnvelope{
						GroupID:    groupID,
						DeviceID:   devID,
						ModuleID:   "core",
						AlertType:  "device.permission_revoked",
						Severity:   protocol.SeverityCritical,
						Title:      "Required Permissions Revoked",
						Message:    fmt.Sprintf("Device %q lost required permissions: %s", devName, strings.Join(miss, ", ")),
						OccurredAt: now,
						Payload:    pb,
					})
				}
				if emitBroadcast && m.realtime != nil {
					m.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventDevicePresenceChanged, protocol.PresenceChangedPayload{
						DeviceID:  devID,
						GroupID:   groupID,
						FromState: fromState,
						ToState:   protocol.StatePermissionRevoked,
						Reason:    msg.Reason,
						ChangedAt: now,
					})
				}
			})
		}
		_ = m.store.UpdatePresenceState(ctx, dr.toStoreStateLocked(now))

	case protocol.StateActive:
		if len(msg.MissingPermissions) > 0 {
			// Cannot transition to ACTIVE while permissions are still missing.
			dr.mu.Unlock()
			return
		}
		dr.state = protocol.StateActive
		dr.standbySince = nil
		dr.lastSeenAt = &now
		armedConn := conn
		armedConnID := conn.connID
		dr.armHeartbeatLocked(m.heartbeatTimeout, func(gen uint64) {
			m.onHeartbeatTimeout(dr, gen, armedConn, armedConnID)
		})

		allPerms := protocol.DefaultDevicePermissions()
		dr.permissions = allPerms
		_ = m.store.UpdateDeviceMetadata(ctx, devID, store.DeviceMetadataUpdate{
			Permissions: &allPerms,
			Now:         now,
		})

		downtimePtr := m.closeOpenInterruptionLocked(ctx, dr, now, nil)
		_ = m.store.UpdatePresenceState(ctx, dr.toStoreStateLocked(now))

		if fromState != protocol.StateActive {
			dt := downtimePtr
			actions = append(actions, func() {
				if fromState == protocol.StatePermissionRevoked && m.alerts != nil {
					pb, _ := json.Marshal(map[string]any{"from_state": fromState, "downtime_ms": dt})
					_, _ = m.alerts.Dispatch(context.Background(), protocol.AlertEnvelope{
						GroupID:    groupID,
						DeviceID:   devID,
						ModuleID:   "core",
						AlertType:  "device.recovered",
						Severity:   protocol.SeverityInfo,
						Title:      "Device Permissions Restored",
						Message:    fmt.Sprintf("Device %q recovered to ACTIVE", devName),
						OccurredAt: now,
						Payload:    pb,
					})
				}
				if m.realtime != nil {
					m.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventDevicePresenceChanged, protocol.PresenceChangedPayload{
						DeviceID:   devID,
						GroupID:    groupID,
						FromState:  fromState,
						ToState:    protocol.StateActive,
						Reason:     msg.Reason,
						ChangedAt:  now,
						DowntimeMs: dt,
					})
				}
			})
		}

	default:
		dr.mu.Unlock()
		conn.SendJSON(protocol.WSErrorMessage{
			Type:    protocol.MsgTypeWSError,
			Code:    "INVALID_TRANSITION",
			Message: fmt.Sprintf("unsupported client to_state %q", msg.ToState),
		})
		return
	}

	dr.mu.Unlock()
	runActions(actions)
}

// handleClientTerminating executes the 0-second skip-grace immediate INTERRUPTED_KILLED path.
func (m *Manager) handleClientTerminating(ctx context.Context, conn *deviceConn, msg protocol.ClientTerminatingMessage) {
	dr := m.getRuntimeIfExists(conn.deviceID)
	if dr == nil {
		return
	}
	now := m.clock().UTC()
	reason := strings.TrimSpace(msg.Reason)
	if reason == "" {
		reason = "client_terminating"
	}

	var actions []func()
	dr.mu.Lock()
	if dr.activeConn != conn || dr.activeConnID != conn.connID {
		dr.mu.Unlock()
		return
	}
	if dr.state != protocol.StateActive && dr.state != protocol.StatePermissionRevoked {
		dr.mu.Unlock()
		return
	}

	fromState := dr.state
	dr.disarmAllTimersLocked()
	dr.activeConn = nil
	dr.activeConnID = ""
	dr.state = protocol.StateInterruptedKilled
	dr.lastSeenAt = &now

	m.closeOpenInterruptionLocked(ctx, dr, now, nil)
	intID := "int_" + uuid.NewString()
	detailsBytes, _ := json.Marshal(map[string]any{"skip_grace": true, "reason": reason})
	_ = m.store.CreateInterruptionLog(ctx, store.InterruptionLog{
		ID:           intID,
		DeviceID:     dr.deviceID,
		GroupID:      dr.groupID,
		Reason:       reason,
		StateEntered: protocol.StateInterruptedKilled,
		StartedAt:    now,
		Details:      detailsBytes,
	})
	dr.openInterruptionID = intID
	dr.openInterruptStart = now
	_ = m.store.UpdatePresenceState(ctx, dr.toStoreStateLocked(now))

	var detMs int64
	if msg.ClientTS != nil && !msg.ClientTS.IsZero() {
		d := now.Sub(msg.ClientTS.UTC()).Milliseconds()
		if d > 0 && d < 60000 {
			detMs = d
		}
	}

	groupID := dr.groupID
	devID := dr.deviceID
	devName := dr.deviceName

	actions = append(actions, func() {
		if m.metrics != nil {
			m.metrics.RecordKillDetection(detMs)
		}
		if m.alerts != nil {
			pb, _ := json.Marshal(map[string]any{
				"reason":        reason,
				"skip_grace":    true,
				"detection_ms":  detMs,
				"state_entered": protocol.StateInterruptedKilled,
			})
			_, _ = m.alerts.Dispatch(context.Background(), protocol.AlertEnvelope{
				GroupID:    groupID,
				DeviceID:   devID,
				ModuleID:   "core",
				AlertType:  "device.interrupted_killed",
				Severity:   protocol.SeverityCritical,
				Title:      "Guarded App Terminated",
				Message:    fmt.Sprintf("Device %q reported immediate termination (%s)", devName, reason),
				OccurredAt: now,
				Payload:    pb,
			})
		}
		if m.realtime != nil {
			m.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventDevicePresenceChanged, protocol.PresenceChangedPayload{
				DeviceID:  devID,
				GroupID:   groupID,
				FromState: fromState,
				ToState:   protocol.StateInterruptedKilled,
				Reason:    reason,
				ChangedAt: now,
			})
		}
		conn.CloseNow()
	})
	dr.mu.Unlock()
	runActions(actions)
}

// handleDisconnect runs when a device WS readPump exits.
// Strictly enforces connection_id fencing and STANDBY zero-alert guarantees.
func (m *Manager) handleDisconnect(conn *deviceConn) {
	m.mu.RLock()
	shutting := m.shutting
	m.mu.RUnlock()
	if shutting || conn.connID == "" {
		return
	}

	dr := m.getRuntimeIfExists(conn.deviceID)
	if dr == nil {
		return
	}
	now := m.clock().UTC()
	var actions []func()

	dr.mu.Lock()
	// Pointer + connection_id fencing: ignore stale/superseded socket disconnects even if connection_id was reused!
	if dr.activeConn != conn || dr.activeConnID != conn.connID {
		dr.mu.Unlock()
		return
	}
	dr.activeConn = nil

	// STANDBY, PAUSED, UNPAIRED, or already interrupted: detach cleanly with 0 timers & 0 alerts!
	if dr.state != protocol.StateActive && dr.state != protocol.StatePermissionRevoked {
		if dr.activeConnID != "" {
			dr.activeConnID = ""
			_ = m.store.UpdatePresenceState(context.Background(), dr.toStoreStateLocked(now))
		}
		dr.mu.Unlock()
		return
	}

	fromState := dr.state
	dr.disarmHeartbeatLocked()
	dr.state = protocol.StateDisconnectGrace
	dr.disconnectAt = now
	dr.graceStartedAt = &now
	_ = m.store.UpdatePresenceState(context.Background(), dr.toStoreStateLocked(now))

	dr.armGraceLocked(m.graceDuration, func(gen uint64) {
		m.onGraceExpired(dr, gen)
	})

	groupID := dr.groupID
	devID := dr.deviceID
	actions = append(actions, func() {
		if m.realtime != nil {
			m.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventDevicePresenceChanged, protocol.PresenceChangedPayload{
				DeviceID:  devID,
				GroupID:   groupID,
				FromState: fromState,
				ToState:   protocol.StateDisconnectGrace,
				Reason:    "abrupt_disconnect",
				ChangedAt: now,
			})
		}
	})
	dr.mu.Unlock()
	runActions(actions)
}

func (m *Manager) onGraceExpired(dr *deviceRuntime, gen uint64) {
	m.mu.RLock()
	shutting := m.shutting
	m.mu.RUnlock()
	if shutting {
		return
	}

	now := m.clock().UTC()
	var actions []func()

	dr.mu.Lock()
	if gen != dr.graceGen || dr.state != protocol.StateDisconnectGrace {
		dr.mu.Unlock()
		return
	}

	dr.disarmAllTimersLocked()
	fromState := dr.state
	dr.state = protocol.StateInterruptedKilled
	dr.activeConnID = ""
	startedAt := dr.disconnectAt
	if startedAt.IsZero() {
		startedAt = now
	}
	detMs := now.Sub(startedAt).Milliseconds()
	if detMs < 0 {
		detMs = 0
	}

	m.closeOpenInterruptionLocked(context.Background(), dr, startedAt, nil)
	intID := "int_" + uuid.NewString()
	detailsBytes, _ := json.Marshal(map[string]any{
		"grace_window_sec": m.cfg.GraceWindowSec,
		"detection_ms":     detMs,
	})
	_ = m.store.CreateInterruptionLog(context.Background(), store.InterruptionLog{
		ID:           intID,
		DeviceID:     dr.deviceID,
		GroupID:      dr.groupID,
		Reason:       "ungraceful_disconnect_while_active",
		StateEntered: protocol.StateInterruptedKilled,
		StartedAt:    startedAt,
		Details:      detailsBytes,
	})
	dr.openInterruptionID = intID
	dr.openInterruptStart = startedAt
	dr.graceStartedAt = nil
	_ = m.store.UpdatePresenceState(context.Background(), dr.toStoreStateLocked(now))

	groupID := dr.groupID
	devID := dr.deviceID
	devName := dr.deviceName
	actions = append(actions, func() {
		if m.metrics != nil {
			m.metrics.RecordKillDetection(detMs)
		}
		if m.alerts != nil {
			pb, _ := json.Marshal(map[string]any{
				"reason":        "ungraceful_disconnect_while_active",
				"detection_ms":  detMs,
				"state_entered": protocol.StateInterruptedKilled,
			})
			_, _ = m.alerts.Dispatch(context.Background(), protocol.AlertEnvelope{
				GroupID:    groupID,
				DeviceID:   devID,
				ModuleID:   "core",
				AlertType:  "device.interrupted_killed",
				Severity:   protocol.SeverityCritical,
				Title:      "Guarded App Interrupted / Killed",
				Message:    fmt.Sprintf("Device %q disconnected unexpectedly while ACTIVE and did not reconnect within grace window", devName),
				OccurredAt: now,
				Payload:    pb,
			})
		}
		if m.realtime != nil {
			m.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventDevicePresenceChanged, protocol.PresenceChangedPayload{
				DeviceID:  devID,
				GroupID:   groupID,
				FromState: fromState,
				ToState:   protocol.StateInterruptedKilled,
				Reason:    "ungraceful_disconnect_while_active",
				ChangedAt: now,
			})
		}
	})
	dr.mu.Unlock()
	runActions(actions)
}

func (m *Manager) onHeartbeatTimeout(dr *deviceRuntime, gen uint64, armedConn *deviceConn, armedConnID string) {
	m.mu.RLock()
	shutting := m.shutting
	m.mu.RUnlock()
	if shutting {
		return
	}

	now := m.clock().UTC()
	var actions []func()

	dr.mu.Lock()
	if gen != dr.heartbeatGen || dr.activeConn != armedConn || dr.activeConnID != armedConnID ||
		(dr.state != protocol.StateActive && dr.state != protocol.StatePermissionRevoked) {
		dr.mu.Unlock()
		return
	}

	fromState := dr.state
	staleConn := dr.activeConn
	dr.disarmAllTimersLocked()
	dr.activeConn = nil
	dr.activeConnID = ""
	dr.state = protocol.StateOfflineTimeout

	m.closeOpenInterruptionLocked(context.Background(), dr, now, nil)
	intID := "int_" + uuid.NewString()
	detailsBytes, _ := json.Marshal(map[string]any{
		"heartbeat_timeout_sec": m.cfg.HeartbeatTimeoutSec,
	})
	_ = m.store.CreateInterruptionLog(context.Background(), store.InterruptionLog{
		ID:           intID,
		DeviceID:     dr.deviceID,
		GroupID:      dr.groupID,
		Reason:       "active_heartbeat_timeout",
		StateEntered: protocol.StateOfflineTimeout,
		StartedAt:    now,
		Details:      detailsBytes,
	})
	dr.openInterruptionID = intID
	dr.openInterruptStart = now
	_ = m.store.UpdatePresenceState(context.Background(), dr.toStoreStateLocked(now))

	groupID := dr.groupID
	devID := dr.deviceID
	devName := dr.deviceName
	actions = append(actions, func() {
		if staleConn != nil {
			staleConn.CloseNow()
		}
		if m.alerts != nil {
			pb, _ := json.Marshal(map[string]any{
				"reason":        "active_heartbeat_timeout",
				"state_entered": protocol.StateOfflineTimeout,
			})
			_, _ = m.alerts.Dispatch(context.Background(), protocol.AlertEnvelope{
				GroupID:    groupID,
				DeviceID:   devID,
				ModuleID:   "core",
				AlertType:  "device.offline_timeout",
				Severity:   protocol.SeverityCritical,
				Title:      "Device Heartbeat Timeout",
				Message:    fmt.Sprintf("Device %q stopped responding while ACTIVE (heartbeat timeout)", devName),
				OccurredAt: now,
				Payload:    pb,
			})
		}
		if m.realtime != nil {
			m.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventDevicePresenceChanged, protocol.PresenceChangedPayload{
				DeviceID:  devID,
				GroupID:   groupID,
				FromState: fromState,
				ToState:   protocol.StateOfflineTimeout,
				Reason:    "active_heartbeat_timeout",
				ChangedAt: now,
			})
		}
	})
	dr.mu.Unlock()
	runActions(actions)
}

func (m *Manager) onPauseExpired(dr *deviceRuntime, gen uint64) {
	m.mu.RLock()
	shutting := m.shutting
	m.mu.RUnlock()
	if shutting {
		return
	}

	now := m.clock().UTC()
	var actions []func()

	dr.mu.Lock()
	if gen != dr.pauseGen || dr.state != protocol.StatePaused {
		dr.mu.Unlock()
		return
	}
	dr.disarmPauseLocked()
	dr.pausedUntil = nil
	dr.pauseReason = ""

	targetState := protocol.StateOfflineTimeout
	if dr.activeConn != nil {
		targetState = protocol.StateActive
		armedConn := dr.activeConn
		armedConnID := dr.activeConnID
		dr.armHeartbeatLocked(m.heartbeatTimeout, func(hbGen uint64) {
			m.onHeartbeatTimeout(dr, hbGen, armedConn, armedConnID)
		})
	}
	dr.state = targetState

	m.closeOpenInterruptionLocked(context.Background(), dr, now, nil)
	if targetState == protocol.StateOfflineTimeout {
		intID := "int_" + uuid.NewString()
		_ = m.store.CreateInterruptionLog(context.Background(), store.InterruptionLog{
			ID:           intID,
			DeviceID:     dr.deviceID,
			GroupID:      dr.groupID,
			Reason:       "pause_expired_no_checkin",
			StateEntered: protocol.StateOfflineTimeout,
			StartedAt:    now,
			Details:      json.RawMessage(`{}`),
		})
		dr.openInterruptionID = intID
		dr.openInterruptStart = now
	}
	_ = m.store.UpdatePresenceState(context.Background(), dr.toStoreStateLocked(now))

	groupID := dr.groupID
	devID := dr.deviceID
	devName := dr.deviceName
	actions = append(actions, func() {
		if targetState == protocol.StateOfflineTimeout && m.alerts != nil {
			_, _ = m.alerts.Dispatch(context.Background(), protocol.AlertEnvelope{
				GroupID:    groupID,
				DeviceID:   devID,
				ModuleID:   "core",
				AlertType:  "device.offline_timeout",
				Severity:   protocol.SeverityWarning,
				Title:      "Monitoring Pause Expired",
				Message:    fmt.Sprintf("Pause window expired for device %q without active check-in", devName),
				OccurredAt: now,
				Payload:    json.RawMessage(`{"reason":"pause_expired_no_checkin"}`),
			})
		}
		if m.realtime != nil {
			m.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventDevicePresenceChanged, protocol.PresenceChangedPayload{
				DeviceID:  devID,
				GroupID:   groupID,
				FromState: protocol.StatePaused,
				ToState:   targetState,
				Reason:    "pause_expired",
				ChangedAt: now,
			})
		}
	})
	dr.mu.Unlock()
	runActions(actions)
}

// PauseDevice transitions a paired device into PAUSED, disarms liveness timers,
// sends control_command(pause) and closes any active WS with close code 4005.
func (m *Manager) PauseDevice(ctx context.Context, deviceID string, durationSec int, reason string) (protocol.PresenceState, *time.Time, error) {
	if durationSec <= 0 || durationSec > maxPauseDurationSec {
		return "", nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("duration_sec must be between 1 and %d seconds", maxPauseDurationSec))
	}
	dev, err := m.store.GetDeviceByID(ctx, deviceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", nil, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "device not found")
		}
		return "", nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load device")
	}
	if dev.RevokedAt != nil {
		return "", nil, protocol.NewAPIError(http.StatusConflict, "CONFLICT", "cannot pause an unpaired device")
	}

	now := m.clock().UTC()
	t := now.Add(time.Duration(durationSec) * time.Second)
	resumeAt := &t

	dr := m.getOrCreateRuntime(deviceID)
	var actions []func()

	dr.mu.Lock()
	dev, err = m.store.GetDeviceByID(ctx, deviceID)
	if err != nil {
		dr.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			return "", nil, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "device not found")
		}
		return "", nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load device")
	}
	if dev.RevokedAt != nil {
		dr.state = protocol.StateUnpaired
		dr.mu.Unlock()
		return "", nil, protocol.NewAPIError(http.StatusConflict, "CONFLICT", "cannot pause an unpaired device")
	}
	if err := m.ensureLoadedLocked(ctx, dr); err != nil {
		dr.mu.Unlock()
		return "", nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load device state")
	}
	fromState := dr.state
	dr.disarmAllTimersLocked()

	prevConn := dr.activeConn
	dr.activeConn = nil
	dr.activeConnID = ""
	dr.standbySince = nil
	dr.graceStartedAt = nil
	dr.disconnectAt = time.Time{}
	dr.state = protocol.StatePaused
	dr.pausedUntil = cloneTimePtr(resumeAt)
	dr.pauseReason = strings.TrimSpace(reason)

	dr.armPauseLocked(time.Duration(durationSec)*time.Second, func(gen uint64) {
		m.onPauseExpired(dr, gen)
	})
	_ = m.store.UpdatePresenceState(ctx, dr.toStoreStateLocked(now))

	groupID := dr.groupID
	actions = append(actions, func() {
		if prevConn != nil {
			cmdPayload, _ := json.Marshal(map[string]any{
				"duration_sec": durationSec,
				"reason":       reason,
				"resume_at":    resumeAt,
			})
			prevConn.SendJSON(protocol.ControlCommandMessage{
				Type:        protocol.MsgTypeControlCommand,
				CommandID:   "cmd_" + uuid.NewString(),
				ModuleID:    "core",
				CommandType: "pause",
				Payload:     cmdPayload,
			})
			prevConn.CloseWithCode(protocol.CloseMonitoringPaused, protocol.CloseReasonMonitoringPaused)
		}
		if m.realtime != nil && fromState != protocol.StatePaused {
			m.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventDevicePresenceChanged, protocol.PresenceChangedPayload{
				DeviceID:  deviceID,
				GroupID:   groupID,
				FromState: fromState,
				ToState:   protocol.StatePaused,
				Reason:    reason,
				ChangedAt: now,
			})
		}
	})
	dr.mu.Unlock()
	runActions(actions)
	return protocol.StatePaused, resumeAt, nil
}

// ResumeDevice resumes a PAUSED device (idempotent if already ACTIVE or OFFLINE_TIMEOUT).
func (m *Manager) ResumeDevice(ctx context.Context, deviceID string) (protocol.PresenceState, error) {
	dev, err := m.store.GetDeviceByID(ctx, deviceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "device not found")
		}
		return "", protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load device")
	}
	if dev.RevokedAt != nil {
		return "", protocol.NewAPIError(http.StatusConflict, "CONFLICT", "cannot resume an unpaired device")
	}

	now := m.clock().UTC()
	dr := m.getOrCreateRuntime(deviceID)
	var actions []func()

	dr.mu.Lock()
	dev, err = m.store.GetDeviceByID(ctx, deviceID)
	if err != nil {
		dr.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			return "", protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "device not found")
		}
		return "", protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load device")
	}
	if dev.RevokedAt != nil {
		dr.state = protocol.StateUnpaired
		dr.mu.Unlock()
		return "", protocol.NewAPIError(http.StatusConflict, "CONFLICT", "cannot resume an unpaired device")
	}
	if err := m.ensureLoadedLocked(ctx, dr); err != nil {
		dr.mu.Unlock()
		return "", protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load device state")
	}
	if dr.state == protocol.StateActive || dr.state == protocol.StateOfflineTimeout {
		st := dr.state
		dr.mu.Unlock()
		return st, nil
	}
	if dr.state != protocol.StatePaused {
		dr.mu.Unlock()
		return "", protocol.NewAPIError(http.StatusConflict, "CONFLICT", "device is not paused")
	}

	fromState := dr.state
	dr.disarmPauseLocked()
	dr.pausedUntil = nil
	dr.pauseReason = ""

	targetState := protocol.StateOfflineTimeout
	liveConn := dr.activeConn
	if liveConn != nil {
		targetState = protocol.StateActive
		armedConn := liveConn
		armedConnID := dr.activeConnID
		dr.armHeartbeatLocked(m.heartbeatTimeout, func(gen uint64) {
			m.onHeartbeatTimeout(dr, gen, armedConn, armedConnID)
		})
	}
	dr.state = targetState
	_ = m.store.UpdatePresenceState(ctx, dr.toStoreStateLocked(now))

	groupID := dr.groupID
	actions = append(actions, func() {
		if liveConn != nil {
			liveConn.SendJSON(protocol.ControlCommandMessage{
				Type:        protocol.MsgTypeControlCommand,
				CommandID:   "cmd_" + uuid.NewString(),
				ModuleID:    "core",
				CommandType: "resume",
			})
		}
		if m.realtime != nil && fromState != targetState {
			m.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventDevicePresenceChanged, protocol.PresenceChangedPayload{
				DeviceID:  deviceID,
				GroupID:   groupID,
				FromState: fromState,
				ToState:   targetState,
				Reason:    "resumed_by_guardian",
				ChangedAt: now,
			})
		}
	})
	dr.mu.Unlock()
	runActions(actions)
	return targetState, nil
}

// RevokeDevice revokes device_token, sets UNPAIRED, disarms all timers, closes WS with 4003,
// emits device.unpaired alert, and broadcasts device.presence_changed.
// Used by both POST /api/v1/devices/{id}/unpair and POST /api/v1/admin/devices/{id}/revoke!
func (m *Manager) RevokeDevice(ctx context.Context, deviceID, reason string) error {
	dev, err := m.store.GetDeviceByID(ctx, deviceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "device not found")
		}
		return protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load device")
	}

	now := m.clock().UTC()
	if reason == "" {
		reason = "unpaired"
	}

	dr := m.getOrCreateRuntime(deviceID)
	var actions []func()

	dr.mu.Lock()
	_ = m.ensureLoadedLocked(ctx, dr)
	fromState := dr.state
	alreadyUnpaired := fromState == protocol.StateUnpaired || dev.RevokedAt != nil
	dr.disarmAllTimersLocked()
	prevConn := dr.activeConn
	dr.activeConn = nil
	dr.activeConnID = ""
	dr.standbySince = nil
	dr.graceStartedAt = nil
	dr.pausedUntil = nil
	dr.pauseReason = ""
	dr.state = protocol.StateUnpaired
	m.closeOpenInterruptionLocked(ctx, dr, now, nil)

	if _, err := m.store.RevokeDevice(ctx, deviceID, now); err != nil {
		dr.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			return protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "device not found")
		}
		return protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to revoke device")
	}

	groupID := dev.GroupID
	devName := dev.Name
	actions = append(actions, func() {
		if prevConn != nil {
			prevConn.CloseWithCode(protocol.CloseDeviceUnpaired, protocol.CloseReasonDeviceUnpaired)
		}
		if !alreadyUnpaired {
			if m.alerts != nil {
				title := "Device Unpaired"
				if reason == "admin_revoked" {
					title = "Device Revoked by Admin"
				}
				pb, _ := json.Marshal(map[string]any{"reason": reason})
				_, _ = m.alerts.Dispatch(context.Background(), protocol.AlertEnvelope{
					GroupID:    groupID,
					DeviceID:   deviceID,
					ModuleID:   "core",
					AlertType:  "device.unpaired",
					Severity:   protocol.SeverityWarning,
					Title:      title,
					Message:    fmt.Sprintf("Device %q was unpaired (%s)", devName, reason),
					OccurredAt: now,
					Payload:    pb,
				})
			}
			if m.realtime != nil {
				m.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventDevicePresenceChanged, protocol.PresenceChangedPayload{
					DeviceID:  deviceID,
					GroupID:   groupID,
					FromState: fromState,
					ToState:   protocol.StateUnpaired,
					Reason:    reason,
					ChangedAt: now,
				})
			}
		}
	})
	dr.mu.Unlock()
	runActions(actions)
	return nil
}
