package store

import (
	"encoding/json"
	"time"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

type User struct {
	ID           string
	Email        string
	PasswordHash string `json:"-"`
	DisplayName  string
	IsAdmin      bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

type RefreshToken struct {
	ID           string
	UserID       string
	TokenHash    string `json:"-"`
	FamilyID     string
	ExpiresAt    time.Time
	RevokedAt    *time.Time
	ReplacedByID string
	CreatedAt    time.Time
}

type GuardGroup struct {
	ID                string
	Name              string
	OwnerUserID       string
	ProtectionPinHash string `json:"-"`
	PinUpdatedAt      *time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

type GroupMember struct {
	GroupID  string
	UserID   string
	Role     string // "OWNER" | "GUARDIAN"
	JoinedAt time.Time
}

type GroupMemberDetail struct {
	GroupID     string    `json:"group_id,omitempty"`
	UserID      string    `json:"user_id"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	Role        string    `json:"role"`
	JoinedAt    time.Time `json:"joined_at"`
}

type RegisterParams struct {
	UserID       string
	Email        string
	PasswordHash string
	DisplayName  string
	GroupID      string
	GroupName    string
	ForceAdmin   bool
	Now          time.Time
}

type Device struct {
	ID                  string
	GroupID             string
	Name                string
	Platform            string
	AppVersion          string
	DeviceTokenHash     string `json:"-"`
	OfflineUnlockSecret string `json:"-"`
	Capabilities        []string
	TimezoneOffsetMin   int
	Permissions         protocol.DevicePermissions
	PinFailedAttempts   int
	PinLockoutLevel     int
	PinLockedUntil      *time.Time
	RevokedAt           *time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

type PairingToken struct {
	ID           string
	GroupID      string
	Code         string
	Label        string
	CreatedBy    string
	ExpiresAt    time.Time
	UsedAt       *time.Time
	UsedDeviceID string
	CreatedAt    time.Time
}

type RedeemPairingParams struct {
	Code                string
	DeviceID            string
	DeviceName          string
	Platform            string
	AppVersion          string
	Capabilities        []string
	DeviceTokenHash     string
	OfflineUnlockSecret string
	Now                 time.Time
}

type DevicePresenceState struct {
	DeviceID           string
	PresenceState      protocol.PresenceState
	ActiveConnID       string
	LastStateSeq       int64
	StandbySince       *time.Time
	GraceStartedAt     *time.Time
	PausedUntil        *time.Time
	PauseReason        string
	LastSeenAt         *time.Time
	LastStateChangeAt  time.Time
	LastExitInfo       *protocol.LastExitInfo
	OpenInterruptionID string
}

type DeviceMetadataUpdate struct {
	AppVersion        *string
	Platform          *string
	Capabilities      []string // if non-nil, updates capabilities_json
	TimezoneOffsetMin *int
	Permissions       *protocol.DevicePermissions
	Now               time.Time
}

type DeviceWithPresence struct {
	Device
	Presence          DevicePresenceState
	PolicyVersion     int64
	PolicyHash        string
	LastSyncedVersion int64
	LastSyncedAt      *time.Time
	InterruptionCount int
}

type InterruptionLog struct {
	ID           string
	DeviceID     string
	GroupID      string
	Reason       string
	StateEntered protocol.PresenceState
	StartedAt    time.Time
	RecoveredAt  *time.Time
	DowntimeMs   *int64
	LastExitInfo *protocol.LastExitInfo
	Details      json.RawMessage
}

type PolicyDocument struct {
	DeviceID          string
	PolicyVersion     int64
	PolicyHash        string
	LastSyncedVersion int64
	LastSyncedAt      *time.Time
	UpdatedAt         time.Time
}

type PolicyRuleRecord struct {
	ID            string
	DeviceID      string
	ModuleID      string
	RuleType      string
	SchemaVersion int
	Enabled       bool
	Priority      int
	Payload       json.RawMessage
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

func (r PolicyRuleRecord) ToProtocol() protocol.PolicyRule {
	payload := r.Payload
	if len(payload) == 0 {
		payload = json.RawMessage("{}")
	}
	return protocol.PolicyRule{
		ID:            r.ID,
		RuleID:        r.ID,
		ModuleID:      r.ModuleID,
		RuleType:      r.RuleType,
		SchemaVersion: r.SchemaVersion,
		Enabled:       r.Enabled,
		Priority:      r.Priority,
		Payload:       payload,
		CreatedAt:     r.CreatedAt,
		UpdatedAt:     r.UpdatedAt,
	}
}

type TemporaryGrantRecord struct {
	ID                string
	DeviceID          string
	ModuleID          string
	GrantType         string
	DurationSec       int
	OverrideHardBlock bool
	Payload           json.RawMessage
	CreatedBy         string
	CreatedAt         time.Time
	ExpiresAt         time.Time
	RevokedAt         *time.Time
}

func (g TemporaryGrantRecord) ToProtocol() protocol.TemporaryGrant {
	payload := g.Payload
	if len(payload) == 0 {
		payload = json.RawMessage("{}")
	}
	return protocol.TemporaryGrant{
		ID:                g.ID,
		GrantID:           g.ID,
		DeviceID:          g.DeviceID,
		ModuleID:          g.ModuleID,
		GrantType:         g.GrantType,
		DurationSec:       g.DurationSec,
		OverrideHardBlock: g.OverrideHardBlock,
		ExpiresAt:         g.ExpiresAt,
		CreatedAt:         g.CreatedAt,
		Payload:           payload,
	}
}

type ConcurrencyCheck struct {
	ExpectedVersion *int64
	ExpectedHash    *string
}

// RuleConflictCheckFunc is invoked inside a policy mutation transaction before persisting.
// Returning a non-nil error (such as *protocol.APIError{Status: 409}) aborts the transaction.
type RuleConflictCheckFunc func(existing []protocol.PolicyRule) error

type AlertFilter struct {
	GroupID      string
	DeviceID     string
	ModuleID     string
	Severity     string
	Acknowledged *bool
	Limit        int
}

type DynamicModuleRecord struct {
	ID              string
	Name            string
	Version         string
	Description     string
	BuiltInOverride bool
	Enabled         bool
	Capabilities    []string
	ConfigSchema    json.RawMessage
	EventTypes      []string
	CreatedBy       string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

type PINLockState struct {
	Locked        bool
	RetryAfterSec int
	LockoutLevel  int
}

type PINAttemptOutcome struct {
	Valid             bool
	Locked            bool
	JustLocked        bool
	RetryAfterSec     int
	AttemptsRemaining int
	LockoutLevel      int
}

type AdminOverviewData struct {
	TotalDevices         int
	ByState              map[protocol.PresenceState]int
	UnacknowledgedAlerts int
}

type FleetDeviceRow struct {
	DeviceWithPresence
	GroupName string
}
