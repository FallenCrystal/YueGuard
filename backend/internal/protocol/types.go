package protocol

import (
	"encoding/json"
	"time"
)

// PresenceState enumerates the frozen 8-state device presence FSM.
type PresenceState string

const (
	StateUnpaired          PresenceState = "UNPAIRED"
	StateActive            PresenceState = "ACTIVE"
	StateStandby           PresenceState = "STANDBY"
	StateDisconnectGrace   PresenceState = "DISCONNECT_GRACE"
	StateInterruptedKilled PresenceState = "INTERRUPTED_KILLED"
	StateOfflineTimeout    PresenceState = "OFFLINE_TIMEOUT"
	StatePermissionRevoked PresenceState = "PERMISSION_REVOKED"
	StatePaused            PresenceState = "PAUSED"
)

// AllPresenceStates lists all 8 FSM states in deterministic order.
var AllPresenceStates = []PresenceState{
	StateActive,
	StateStandby,
	StateDisconnectGrace,
	StateInterruptedKilled,
	StateOfflineTimeout,
	StatePermissionRevoked,
	StatePaused,
	StateUnpaired,
}

// IsValid reports whether s is one of the 8 valid presence states.
func (s PresenceState) IsValid() bool {
	for _, v := range AllPresenceStates {
		if s == v {
			return true
		}
	}
	return false
}

// AlertSeverity enumerates supported alert severity levels.
type AlertSeverity string

const (
	SeverityInfo     AlertSeverity = "info"
	SeverityWarning  AlertSeverity = "warning"
	SeverityCritical AlertSeverity = "critical"
)

// IsValid reports whether s is a valid severity level.
func (s AlertSeverity) IsValid() bool {
	return s == SeverityInfo || s == SeverityWarning || s == SeverityCritical
}

// ErrorBody is the inner payload of all standard API error responses.
type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ErrorResponse is the standard frozen error envelope: { "error": { "code", "message" } }.
type ErrorResponse struct {
	Error ErrorBody `json:"error"`
}

// ProtocolConfig carries all server-configured protocol timers pushed in hello_ack.
type ProtocolConfig struct {
	HeartbeatIntervalSec  int `json:"heartbeat_interval_sec"`
	HeartbeatTimeoutSec   int `json:"heartbeat_timeout_sec"`
	GraceWindowSec        int `json:"grace_window_sec"`
	BatchFlushIntervalSec int `json:"batch_flush_interval_sec"`
	BatchMaxEvents        int `json:"batch_max_events"`
	StandbyDebounceMs     int `json:"standby_debounce_ms"`
	StandbyFlushTimeoutMs int `json:"standby_flush_timeout_ms"`
}

// DevicePermissions tracks OS permissions required by Guarded enforcement.
type DevicePermissions struct {
	UsageStats    bool `json:"usage_stats"`
	Overlay       bool `json:"overlay"`
	Accessibility bool `json:"accessibility"`
}

// DefaultDevicePermissions returns all required permissions granted.
func DefaultDevicePermissions() DevicePermissions {
	return DevicePermissions{
		UsageStats:    true,
		Overlay:       true,
		Accessibility: true,
	}
}

// Missing returns missing required permission keys in deterministic order.
func (p DevicePermissions) Missing() []string {
	missing := make([]string, 0, 3)
	if !p.UsageStats {
		missing = append(missing, "usage_stats")
	}
	if !p.Overlay {
		missing = append(missing, "overlay")
	}
	if !p.Accessibility {
		missing = append(missing, "accessibility")
	}
	return missing
}

// LastExitInfo carries Android API 30+ ApplicationExitInfo or agent termination cause metadata.
type LastExitInfo struct {
	Reason      string `json:"reason"`
	ExitTS      string `json:"exit_ts,omitempty"`
	Description string `json:"description,omitempty"`
}

// PolicyRule is a module-agnostic rule inside a device's PolicyBundle.
type PolicyRule struct {
	ID            string          `json:"id"`
	RuleID        string          `json:"rule_id"`
	ModuleID      string          `json:"module_id"`
	RuleType      string          `json:"rule_type"`
	SchemaVersion int             `json:"schema_version"`
	Enabled       bool            `json:"enabled"`
	Priority      int             `json:"priority"`
	Payload       json.RawMessage `json:"payload"`
	CreatedAt     time.Time       `json:"created_at,omitempty"`
	UpdatedAt     time.Time       `json:"updated_at,omitempty"`
}

// CanonicalID returns the rule identifier whether populated in ID or RuleID.
func (r PolicyRule) CanonicalID() string {
	if r.ID != "" {
		return r.ID
	}
	return r.RuleID
}

// TemporaryGrant represents a time-bounded unlock/bonus grant pushed in PolicyBundle.
type TemporaryGrant struct {
	ID                string          `json:"id"`
	GrantID           string          `json:"grant_id"`
	DeviceID          string          `json:"device_id,omitempty"`
	ModuleID          string          `json:"module_id"`
	GrantType         string          `json:"grant_type"`
	DurationSec       int             `json:"duration_sec,omitempty"`
	OverrideHardBlock bool            `json:"override_hard_block"`
	ExpiresAt         time.Time       `json:"expires_at"`
	CreatedAt         time.Time       `json:"created_at,omitempty"`
	Payload           json.RawMessage `json:"payload"`
}

// CanonicalID returns the grant identifier whether populated in ID or GrantID.
func (g TemporaryGrant) CanonicalID() string {
	if g.ID != "" {
		return g.ID
	}
	return g.GrantID
}

// PolicyBundle is the canonical versioned policy document synced to devices.
// Rules, ActiveGrants, and ExtensionConfigs MUST be non-nil empty collections so JSON never emits null.
type PolicyBundle struct {
	DeviceID         string                     `json:"device_id,omitempty"`
	PolicyVersion    int64                      `json:"policy_version"`
	PolicyHash       string                     `json:"policy_hash"`
	UpdatedAt        time.Time                  `json:"updated_at"`
	Rules            []PolicyRule               `json:"rules"`
	ActiveGrants     []TemporaryGrant           `json:"active_grants"`
	ExtensionConfigs map[string]json.RawMessage `json:"extension_configs"`
	GuardianPinHash  string                     `json:"guardian_pin_hash,omitempty"`
}

// TelemetryEnvelope is the domain-agnostic telemetry event submitted over WS or HTTP.
type TelemetryEnvelope struct {
	EventID       string          `json:"event_id"`
	DeviceID      string          `json:"device_id,omitempty"`
	ModuleID      string          `json:"module_id"`
	EventType     string          `json:"event_type"`
	SchemaVersion int             `json:"schema_version"`
	OccurredAt    time.Time       `json:"occurred_at"`
	MonotonicMs   int64           `json:"monotonic_ms,omitempty"`
	Severity      AlertSeverity   `json:"severity,omitempty"`
	Title         string          `json:"title,omitempty"`
	Message       string          `json:"message,omitempty"`
	Payload       json.RawMessage `json:"payload"`
}

// CommandEnvelope represents a server-to-module or server-to-device control command.
type CommandEnvelope struct {
	CommandID   string          `json:"command_id"`
	ModuleID    string          `json:"module_id"`
	CommandType string          `json:"command_type"`
	Payload     json.RawMessage `json:"payload,omitempty"`
}

// AlertEnvelope is the persisted and real-time broadcast alert object.
type AlertEnvelope struct {
	ID             string          `json:"id"`
	AlertID        string          `json:"alert_id"`
	GroupID        string          `json:"group_id"`
	DeviceID       string          `json:"device_id,omitempty"`
	ModuleID       string          `json:"module_id"`
	AlertType      string          `json:"alert_type"`
	Severity       AlertSeverity   `json:"severity"`
	Title          string          `json:"title"`
	Message        string          `json:"message"`
	OccurredAt     time.Time       `json:"occurred_at"`
	AcknowledgedAt *time.Time      `json:"acknowledged_at"`
	AcknowledgedBy string          `json:"acknowledged_by,omitempty"`
	Payload        json.RawMessage `json:"payload,omitempty"`
}

// ModuleDescriptor describes a compile-time or dynamic runtime GuardModule.
type ModuleDescriptor struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Version      string          `json:"version"`
	Description  string          `json:"description,omitempty"`
	Enabled      bool            `json:"enabled"`
	Builtin      bool            `json:"builtin"`
	Capabilities []string        `json:"capabilities"`
	ConfigSchema json.RawMessage `json:"config_schema,omitempty"`
	EventTypes   []string        `json:"event_types"`
	RuleTypes    []string        `json:"rule_types,omitempty"`
	CreatedAt    time.Time       `json:"created_at,omitempty"`
	UpdatedAt    time.Time       `json:"updated_at,omitempty"`
}

// InterruptionLog captures an interruption/kill/timeout/permission-revocation audit entry.
type InterruptionLog struct {
	ID           string          `json:"id"`
	DeviceID     string          `json:"device_id"`
	Reason       string          `json:"reason"`
	StateEntered PresenceState   `json:"state_entered"`
	StartedAt    time.Time       `json:"started_at"`
	RecoveredAt  *time.Time      `json:"recovered_at"`
	DowntimeMs   *int64          `json:"downtime_ms"`
	LastExitInfo *LastExitInfo   `json:"last_exit_info"`
	Details      json.RawMessage `json:"details,omitempty"`
}

// DeviceSummary represents a device in fleet listings, pairing responses, and snapshots.
type DeviceSummary struct {
	ID            string             `json:"id"`
	GroupID       string             `json:"group_id"`
	Name          string             `json:"name"`
	DeviceName    string             `json:"device_name"`
	Platform      string             `json:"platform"`
	AppVersion    string             `json:"app_version"`
	PresenceState PresenceState      `json:"presence_state"`
	PolicyVersion int64              `json:"policy_version"`
	Capabilities  []string           `json:"capabilities"`
	Permissions   *DevicePermissions `json:"permissions,omitempty"`
	LastSeenAt    *time.Time         `json:"last_seen_at"`
	StandbySince  *time.Time         `json:"standby_since"`
	ResumeAt      *time.Time         `json:"resume_at,omitempty"`
	CreatedAt     time.Time          `json:"created_at"`
}

// DeviceDetail expands DeviceSummary for GET /api/v1/devices/{id}.
type DeviceDetail struct {
	DeviceSummary
	TimezoneOffsetMin int           `json:"timezone_offset_min"`
	ActiveConnID      string        `json:"active_conn_id"`
	LastStateChangeAt time.Time     `json:"last_state_change_at"`
	LastExitInfo      *LastExitInfo `json:"last_exit_info"`
	PolicyHash        string        `json:"policy_hash"`
	LastSyncedVersion int64         `json:"last_synced_version"`
	LastSyncedAt      *time.Time    `json:"last_synced_at"`
	InterruptionCount int           `json:"interruption_count"`
	RevokedAt         *time.Time    `json:"revoked_at"`
}

// FleetDeviceInspectorItem is returned by GET /api/v1/admin/fleet.
type FleetDeviceInspectorItem struct {
	DeviceSummary
	GroupName         string `json:"group_name,omitempty"`
	ActiveConnID      string `json:"active_conn_id"`
	WSConnected       bool   `json:"ws_connected"`
	InterruptionCount int    `json:"interruption_count"`
}
