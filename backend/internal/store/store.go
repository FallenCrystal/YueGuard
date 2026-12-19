package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

// Store defines the persistence contract for YueGuard Core Kernel.
// DB() is intentionally exposed so M2+ GuardModules can execute GuardModule.Migrate(ctx, db)
// and manage mod_<id>_* tables without modifying internal/store.
type Store interface {
	// Lifecycle & M2 GuardModule hook
	DB() *sql.DB
	Migrate(ctx context.Context) error
	Ping(ctx context.Context) error
	Close() error

	// Auth, Users & Refresh Tokens
	RegisterUserWithGroup(ctx context.Context, p RegisterParams) (*User, *GuardGroup, *GroupMember, error)
	GetUserByID(ctx context.Context, userID string) (*User, error)
	GetUserByEmail(ctx context.Context, email string) (*User, error)
	CreateRefreshToken(ctx context.Context, tok RefreshToken) error
	RotateRefreshToken(ctx context.Context, oldTokenHash string, next RefreshToken, now time.Time) (*User, error)
	RevokeRefreshToken(ctx context.Context, tokenHash, userID string, now time.Time) error
	RevokeAllUserRefreshTokens(ctx context.Context, userID string, now time.Time) error

	// Guard Groups & Members & Protection PIN
	GetGroup(ctx context.Context, groupID string) (*GuardGroup, error)
	GetPrimaryGroupForUser(ctx context.Context, userID string) (*GuardGroup, *GroupMember, error)
	GetGroupMember(ctx context.Context, groupID, userID string) (*GroupMember, error)
	ListUserGroupIDs(ctx context.Context, userID string) ([]string, error)
	IsUserAnyGroupOwner(ctx context.Context, userID string) (bool, error)
	ListGroupMembers(ctx context.Context, groupID string) ([]GroupMemberDetail, error)
	AddGroupMember(ctx context.Context, groupID, userID, role string, now time.Time) (*GroupMember, error)
	UpdateGroupProtectionPIN(ctx context.Context, groupID, pinHash string, now time.Time) error
	GetPINLockState(ctx context.Context, deviceID string, now time.Time) (PINLockState, error)
	RecordPINAttempt(ctx context.Context, deviceID string, valid bool, now time.Time) (PINAttemptOutcome, error)

	// Pairing & Devices
	CreatePairingToken(ctx context.Context, tok PairingToken) error
	RedeemPairingToken(ctx context.Context, p RedeemPairingParams) (*DeviceWithPresence, protocol.PolicyBundle, error)
	GetDeviceByID(ctx context.Context, deviceID string) (*Device, error)
	GetDeviceByTokenHash(ctx context.Context, tokenHash string) (*Device, error)
	ListGroupDevices(ctx context.Context, groupID string) ([]DeviceWithPresence, error)
	GetDeviceDetail(ctx context.Context, deviceID string) (*DeviceWithPresence, error)
	UpdateDeviceMetadata(ctx context.Context, deviceID string, upd DeviceMetadataUpdate) error
	RevokeDevice(ctx context.Context, deviceID string, now time.Time) (prevConnID string, err error)

	// Presence FSM & Interruptions
	GetPresenceState(ctx context.Context, deviceID string) (*DevicePresenceState, error)
	ListDevicesByStates(ctx context.Context, states []protocol.PresenceState) ([]DeviceWithPresence, error)
	UpdatePresenceState(ctx context.Context, st DevicePresenceState) error
	CreateInterruptionLog(ctx context.Context, log InterruptionLog) error
	CloseInterruptionLog(ctx context.Context, interruptionID string, recoveredAt time.Time, downtimeMs int64, exitInfo *protocol.LastExitInfo) error
	ListDeviceInterruptions(ctx context.Context, deviceID string, limit int) ([]InterruptionLog, error)

	// Policies, Grants & Extension Configs
	GetPolicyBundle(ctx context.Context, deviceID string, now time.Time) (protocol.PolicyBundle, error)
	GetPolicyRule(ctx context.Context, deviceID, ruleID string) (*PolicyRuleRecord, error)
	CreatePolicyRule(ctx context.Context, rule PolicyRuleRecord, check ConcurrencyCheck, conflictFn RuleConflictCheckFunc, now time.Time) (PolicyRuleRecord, protocol.PolicyBundle, error)
	UpdatePolicyRule(ctx context.Context, rule PolicyRuleRecord, check ConcurrencyCheck, conflictFn RuleConflictCheckFunc, now time.Time) (PolicyRuleRecord, protocol.PolicyBundle, error)
	DeletePolicyRule(ctx context.Context, deviceID, ruleID string, check ConcurrencyCheck, now time.Time) (protocol.PolicyBundle, error)
	UpsertDeviceExtensionConfig(ctx context.Context, deviceID, moduleID string, cfg json.RawMessage, check ConcurrencyCheck, now time.Time) (protocol.PolicyBundle, error)
	CreateTemporaryGrant(ctx context.Context, grant TemporaryGrantRecord, now time.Time) (TemporaryGrantRecord, protocol.PolicyBundle, error)
	DeleteTemporaryGrant(ctx context.Context, deviceID, grantID string, now time.Time) (protocol.PolicyBundle, error)
	MarkPolicySynced(ctx context.Context, deviceID string, version int64, syncedAt time.Time) error
	BumpGroupDevicePolicies(ctx context.Context, groupID string, now time.Time) ([]protocol.PolicyBundle, error)

	// Telemetry Dedup
	TryRecordTelemetryEvent(ctx context.Context, deviceID, eventID, batchID, moduleID, eventType string, now time.Time) (inserted bool, err error)
	DeleteTelemetryDedup(ctx context.Context, deviceID, eventID string) error

	// Alerts
	CreateAlert(ctx context.Context, alert protocol.AlertEnvelope) error
	GetAlertByID(ctx context.Context, alertID string) (*protocol.AlertEnvelope, error)
	ListGroupAlerts(ctx context.Context, filter AlertFilter) ([]protocol.AlertEnvelope, int, error)
	CountUnacknowledgedGroupAlerts(ctx context.Context, groupID string) (int, error)
	AckAlert(ctx context.Context, alertID, userID string, now time.Time) (*protocol.AlertEnvelope, error)
	AckAllGroupAlerts(ctx context.Context, groupID, userID string, now time.Time) (int, error)
	ClearGroupAlerts(ctx context.Context, groupID string) (int, error)

	// Dynamic Modules
	ListDynamicModules(ctx context.Context) ([]DynamicModuleRecord, error)
	GetDynamicModule(ctx context.Context, moduleID string) (*DynamicModuleRecord, error)
	CreateDynamicModule(ctx context.Context, rec DynamicModuleRecord) error
	UpsertDynamicModule(ctx context.Context, rec DynamicModuleRecord) error

	// Admin Fleet & Audit
	GetOverviewCounts(ctx context.Context) (*AdminOverviewData, error)
	ListAllFleetDevices(ctx context.Context) ([]FleetDeviceRow, error)
	ListGlobalAuditAlerts(ctx context.Context, filter AlertFilter) ([]protocol.AlertEnvelope, error)
}
