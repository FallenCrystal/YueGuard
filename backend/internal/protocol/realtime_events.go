package protocol

import (
	"encoding/json"
	"time"
)

// Guardian and Admin real-time event types (PROJECT.md §3).
const (
	EventSnapshot              = "snapshot"
	EventDevicePresenceChanged = "device.presence_changed"
	EventAlertCreated          = "alert.created"
	EventAlertAcknowledged     = "alert.acknowledged"
	EventAlertCleared          = "alert.cleared"
	EventUnlockRequestCreated  = "unlock_request.created"
	EventUnlockRequestResolved = "unlock_request.resolved"
	EventPolicySynced          = "policy.synced"
	EventUsageUpdated          = "usage.updated"
	EventExtensionEvent        = "extension.event"
)

// RealtimeEvent is the envelope emitted on WS /ws/guardian, SSE /stream/guardian, and WS /ws/admin.
type RealtimeEvent struct {
	Type      string    `json:"type"`
	GroupID   string    `json:"group_id,omitempty"`
	Timestamp time.Time `json:"timestamp"`
	Payload   any       `json:"payload"`
}

// SnapshotPayload is delivered as the immediate first event on Guardian and Admin streams.
type SnapshotPayload struct {
	Devices               []DeviceSummary `json:"devices"`
	UnacknowledgedAlerts  int             `json:"unacknowledged_alerts"`
	PendingUnlockRequests int             `json:"pending_unlock_requests"`
}

type PresenceChangedPayload struct {
	DeviceID     string        `json:"device_id"`
	GroupID      string        `json:"group_id,omitempty"`
	FromState    PresenceState `json:"from_state"`
	ToState      PresenceState `json:"to_state"`
	Reason       string        `json:"reason,omitempty"`
	ChangedAt    time.Time     `json:"changed_at"`
	StandbySince *time.Time    `json:"standby_since,omitempty"`
	DowntimeMs   *int64        `json:"downtime_ms,omitempty"`
	LastExitInfo *LastExitInfo `json:"last_exit_info,omitempty"`
}

type AlertAcknowledgedPayload struct {
	AlertID         string    `json:"alert_id,omitempty"`
	GroupID         string    `json:"group_id"`
	AcknowledgedAt  time.Time `json:"acknowledged_at"`
	AcknowledgedBy  string    `json:"acknowledged_by,omitempty"`
	AcknowledgedAll bool      `json:"acknowledged_all,omitempty"`
	AckAll          bool      `json:"ack_all,omitempty"`
	Count           int       `json:"count,omitempty"`
}

type AlertClearedPayload struct {
	GroupID   string    `json:"group_id"`
	ClearedAt time.Time `json:"cleared_at"`
	ClearedBy string    `json:"cleared_by,omitempty"`
	Deleted   int       `json:"deleted"`
}

type UnlockRequestPayload struct {
	UnlockRequest any             `json:"unlock_request"`
	Grant         *TemporaryGrant `json:"grant,omitempty"`
	PolicyVersion int64           `json:"policy_version,omitempty"`
}

type PolicySyncedPayload struct {
	DeviceID      string    `json:"device_id"`
	PolicyVersion int64     `json:"policy_version"`
	SyncedAt      time.Time `json:"synced_at"`
}

type UsageUpdatedPayload struct {
	DeviceID      string `json:"device_id"`
	Date          string `json:"date"`
	TotalUsageSec int64  `json:"total_usage_sec"`
}

type ExtensionEventPayload struct {
	EventID    string          `json:"event_id"`
	DeviceID   string          `json:"device_id"`
	ModuleID   string          `json:"module_id"`
	EventType  string          `json:"event_type"`
	Severity   AlertSeverity   `json:"severity"`
	Title      string          `json:"title"`
	OccurredAt time.Time       `json:"occurred_at"`
	Payload    json.RawMessage `json:"payload,omitempty"`
}
