package protocol

import (
	"encoding/json"
	"time"
)

// Frozen WebSocket custom close codes (PROJECT.md §3).
const (
	CloseStandbyQuiesce   = 4001
	CloseSupersededConn   = 4002
	CloseDeviceUnpaired   = 4003
	CloseAuthInvalid      = 4004
	CloseMonitoringPaused = 4005
)

// Canonical close reason text for custom close codes.
const (
	CloseReasonStandbyQuiesce   = "STANDBY_QUIESCE"
	CloseReasonSupersededConn   = "SUPERSEDED_CONNECTION"
	CloseReasonDeviceUnpaired   = "DEVICE_UNPAIRED"
	CloseReasonAuthInvalid      = "AUTH_INVALID"
	CloseReasonMonitoringPaused = "MONITORING_PAUSED"
)

// CloseReasonText returns the canonical close reason for a YueGuard custom close code.
func CloseReasonText(code int) string {
	switch code {
	case CloseStandbyQuiesce:
		return CloseReasonStandbyQuiesce
	case CloseSupersededConn:
		return CloseReasonSupersededConn
	case CloseDeviceUnpaired:
		return CloseReasonDeviceUnpaired
	case CloseAuthInvalid:
		return CloseReasonAuthInvalid
	case CloseMonitoringPaused:
		return CloseReasonMonitoringPaused
	default:
		return "CLOSED"
	}
}

// Device WebSocket message type discriminators.
const (
	// Device -> Server
	MsgTypeHello             = "hello"
	MsgTypePing              = "ping"
	MsgTypeTelemetryBatch    = "telemetry_batch"
	MsgTypeStateTransition   = "state_transition"
	MsgTypeClientTerminating = "client_terminating"
	MsgTypePolicyAck         = "policy_ack"

	// Server -> Device
	MsgTypeHelloAck       = "hello_ack"
	MsgTypePong           = "pong"
	MsgTypeTelemetryAck   = "telemetry_ack"
	MsgTypeStandbyAck     = "standby_ack"
	MsgTypePolicyUpdate   = "policy_update"
	MsgTypeControlCommand = "control_command"
	MsgTypeWSError        = "error"
)

// WSFrame decodes only the message type discriminator before unmarshaling the full frame.
type WSFrame struct {
	Type string `json:"type"`
}

// --- Device -> Server ---

type HelloMessage struct {
	Type              string             `json:"type"` // "hello"
	ProtocolVersion   int                `json:"protocol_version,omitempty"`
	ConnectionID      string             `json:"connection_id"`
	AppVersion        string             `json:"app_version,omitempty"`
	Platform          string             `json:"platform,omitempty"`
	Capabilities      []string           `json:"capabilities,omitempty"`
	PolicyVersion     int64              `json:"policy_version"`
	TimezoneOffsetMin int                `json:"timezone_offset_min"`
	DeviceWallTime    *time.Time         `json:"device_wall_time,omitempty"`
	MonotonicUptimeMs int64              `json:"monotonic_uptime_ms,omitempty"`
	Permissions       *DevicePermissions `json:"permissions,omitempty"` // pointer so nil means omitted (not missing!)
	LastExitInfo      *LastExitInfo      `json:"last_exit_info,omitempty"`
}

type PingMessage struct {
	Type string `json:"type"` // "ping"
	Seq  int64  `json:"seq"`
}

type TelemetryBatchMessage struct {
	Type           string              `json:"type"` // "telemetry_batch"
	BatchID        string              `json:"batch_id"`
	DeviceWallTime *time.Time          `json:"device_wall_time,omitempty"`
	Events         []TelemetryEnvelope `json:"events"`
}

type StateTransitionMessage struct {
	Type               string        `json:"type"` // "state_transition"
	StateSeq           int64         `json:"state_seq"`
	ToState            PresenceState `json:"to_state"` // STANDBY | ACTIVE | PERMISSION_REVOKED
	Reason             string        `json:"reason,omitempty"`
	MissingPermissions []string      `json:"missing_permissions,omitempty"`
	ClientTS           *time.Time    `json:"client_ts,omitempty"`
}

type ClientTerminatingMessage struct {
	Type     string     `json:"type"` // "client_terminating"
	Reason   string     `json:"reason,omitempty"`
	ClientTS *time.Time `json:"client_ts,omitempty"`
}

type PolicyAckMessage struct {
	Type          string `json:"type"` // "policy_ack"
	PolicyVersion int64  `json:"policy_version"`
}

// --- Server -> Device ---

type HelloAckMessage struct {
	Type                string         `json:"type"` // "hello_ack"
	ServerTime          time.Time      `json:"server_time"`
	ClockSkewMs         int64          `json:"clock_skew_ms"`
	EnabledCapabilities []string       `json:"enabled_capabilities"`
	Config              ProtocolConfig `json:"config"`
	PolicyUpToDate      bool           `json:"policy_up_to_date"`
	PolicyBundle        *PolicyBundle  `json:"policy_bundle"` // explicitly null when up to date
}

type PongMessage struct {
	Type       string    `json:"type"` // "pong"
	Seq        int64     `json:"seq"`
	ServerTime time.Time `json:"server_time"`
}

type TelemetryAckMessage struct {
	Type         string `json:"type"` // "telemetry_ack"
	BatchID      string `json:"batch_id"`
	Accepted     int    `json:"accepted"`
	Deduplicated int    `json:"deduplicated"`
}

type StandbyAckMessage struct {
	Type         string    `json:"type"` // "standby_ack"
	StateSeq     int64     `json:"state_seq"`
	StandbySince time.Time `json:"standby_since"`
}

type PolicyUpdateMessage struct {
	Type         string        `json:"type"` // "policy_update"
	PolicyBundle *PolicyBundle `json:"policy_bundle"`
}

type ControlCommandMessage struct {
	Type        string          `json:"type"` // "control_command"
	CommandID   string          `json:"command_id"`
	ModuleID    string          `json:"module_id"`
	CommandType string          `json:"command_type"` // pause | resume | unpair | sync_inventory
	Payload     json.RawMessage `json:"payload,omitempty"`
}

type WSErrorMessage struct {
	Type    string `json:"type"` // "error"
	Code    string `json:"code"`
	Message string `json:"message"`
}
