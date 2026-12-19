package appusage

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/protocol"
)

const (
	EventTypeUsageSessionRecorded = "usage_session_recorded"
	EventTypeQuotaWarning         = "quota_warning"
	EventTypeSoftBlockBypassed    = "soft_block_bypassed"
	EventTypeHardBlockTriggered   = "hard_block_triggered"
	EventTypeOfflineUnlockRedeemed = "offline_unlock_redeemed"
	EventTypeTamperAuthFailed     = "tamper.auth_failed"

	AlertTypeSoftBlockBypassed    = "app_usage.soft_block_bypassed"
	AlertTypeOfflineUnlockRedeemed = "app_usage.offline_unlock_redeemed"
	AlertTypeTamperAuthFailed     = "tamper.auth_failed"

	maxSessionDurationMs int64 = 7 * 24 * 3600 * 1000 // 7 days cap
)

var validTerminationReasons = map[string]struct{}{
	"app_switched":                 {},
	"screen_off_standby":           {},
	"policy_blocked":               {},
	"monitoring_paused":            {},
	"process_restarted_reconciled": {},
	"checkpoint_flush":             {},
}

var (
	_ modules.GuardModule             = (*Module)(nil)
	_ modules.PolicyConflictValidator = (*Module)(nil)
	_ modules.TelemetryValidator      = (*Module)(nil)
)

// Module implements the built-in app_usage GuardModule.
type Module struct {
	mu    sync.RWMutex
	db    *sql.DB
	deps  modules.ModuleDeps
	clock func() time.Time
	log   *slog.Logger
}

// New constructs a new app_usage GuardModule instance.
func New() *Module {
	return &Module{}
}

func (m *Module) now() time.Time {
	m.mu.RLock()
	clk := m.clock
	m.mu.RUnlock()
	if clk != nil {
		return clk().UTC()
	}
	return time.Now().UTC()
}

func (m *Module) getDB() *sql.DB {
	m.mu.RLock()
	db := m.db
	m.mu.RUnlock()
	return db
}

func (m *Module) getDeps() modules.ModuleDeps {
	m.mu.RLock()
	d := m.deps
	m.mu.RUnlock()
	return d
}

// Descriptor returns the frozen ModuleDescriptor for app_usage.
func (m *Module) Descriptor() protocol.ModuleDescriptor {
	return protocol.ModuleDescriptor{
		ID:          ModuleID,
		Name:        "App Usage Control",
		Version:     ModuleVersion,
		Description: "Installed app inventory, monotonic foreground session recording, local-midnight daily/weekly/monthly analytics, flexible priority allowlist/blocklist, daily quota & session enforcement, and extra-time unlock workflows.",
		Enabled:     true,
		Builtin:     true,
		Capabilities: []string{
			"app_usage.recording.v1",
			"app_usage.quota.v1",
			"app_usage.schedule.v1",
			"app_usage.unlock_request.v1",
		},
		RuleTypes: []string{
			RuleTypeAllowlist,
			RuleTypeBlocklist,
			RuleTypeDailyQuota,
			RuleTypeSessionLimit,
		},
		EventTypes: []string{
			EventTypeUsageSessionRecorded,
			EventTypeQuotaWarning,
			EventTypeSoftBlockBypassed,
			EventTypeHardBlockTriggered,
			EventTypeOfflineUnlockRedeemed,
		},
		ConfigSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"default_unlock_ttl_sec": { "type": "integer", "minimum": 60, "maximum": 86400 },
				"default_warn_thresholds_sec": {
					"type": "array",
					"maxItems": 10,
					"items": { "type": "integer", "minimum": 1, "maximum": 86400 }
				},
				"track_system_apps": { "type": "boolean" }
			},
			"additionalProperties": false
		}`),
	}
}

// Migrate idempotently creates all mod_app_usage_* tables and indexes.
func (m *Module) Migrate(ctx context.Context, db *sql.DB) error {
	if err := runMigrations(ctx, db); err != nil {
		return err
	}
	m.mu.Lock()
	m.db = db
	m.mu.Unlock()
	return nil
}

// ValidatePolicy validates the 4 app_usage rule types (schema_version == 1).
func (m *Module) ValidatePolicy(ruleType string, schemaVersion int, payload json.RawMessage) error {
	return ValidateRulePayload(ruleType, schemaVersion, payload)
}

// ValidatePolicyWithExisting checks pure in-memory cross-rule conflicts.
// Allowlist and blocklist coexist by priority; NEVER queries SQLite (runs inside MaxOpenConns(1) write tx).
func (m *Module) ValidatePolicyWithExisting(
	_ context.Context,
	_ string,
	candidate protocol.PolicyRule,
	existing []protocol.PolicyRule,
) error {
	return CheckRuleConflict(candidate, existing)
}

type usageSessionPayload struct {
	SessionID         string `json:"session_id"`
	PackageID         string `json:"package_id"`
	DisplayName       string `json:"display_name"`
	Category          string `json:"category"`
	StartedAt         string `json:"started_at"`
	EndedAt           string `json:"ended_at"`
	DurationMs        int64  `json:"duration_ms"`
	TimezoneOffsetMin *int   `json:"timezone_offset_min"`
	TerminationReason string `json:"termination_reason"`
	Source            string `json:"source"`
}

type enforcementPayload struct {
	PackageID         string `json:"package_id"`
	Category          string `json:"category"`
	RuleID            string `json:"rule_id"`
	RuleType          string `json:"rule_type"`
	Reason            string `json:"reason"`
	RemainingSec      *int64 `json:"remaining_sec"`
	WarnThresholdSec  *int64 `json:"warn_threshold_sec"`
	DurationBucketMin int    `json:"duration_bucket_min"`
	DurationSec       int    `json:"duration_sec"`
}

func validateSessionPayload(payload json.RawMessage) (usageSessionPayload, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return usageSessionPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "usage_session_recorded payload must be a JSON object")
	}
	var p usageSessionPayload
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return usageSessionPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "invalid usage_session_recorded payload")
	}
	p.PackageID = strings.TrimSpace(p.PackageID)
	if n := utf8.RuneCountInString(p.PackageID); n < 1 || n > 255 {
		return usageSessionPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "package_id is required (1..255 chars)")
	}
	if p.DurationMs < 1 || p.DurationMs > maxSessionDurationMs {
		return usageSessionPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "duration_ms must be in 1..604800000")
	}
	if p.TimezoneOffsetMin != nil && (*p.TimezoneOffsetMin < -720 || *p.TimezoneOffsetMin > 840) {
		return usageSessionPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "timezone_offset_min must be in -720..840")
	}
	p.TerminationReason = strings.TrimSpace(p.TerminationReason)
	if p.TerminationReason == "" {
		p.TerminationReason = "app_switched"
	}
	if _, ok := validTerminationReasons[p.TerminationReason]; !ok {
		return usageSessionPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("invalid termination_reason %q", p.TerminationReason))
	}
	p.Source = strings.TrimSpace(p.Source)
	if p.Source == "" {
		p.Source = "realtime_event"
	}
	return p, nil
}

func validateEnforcementPayload(eventType string, payload json.RawMessage) (enforcementPayload, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return enforcementPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", eventType+" payload must be a JSON object")
	}
	var p enforcementPayload
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return enforcementPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "invalid "+eventType+" payload")
	}
	p.PackageID = strings.TrimSpace(p.PackageID)
	switch eventType {
	case EventTypeQuotaWarning, EventTypeSoftBlockBypassed, EventTypeHardBlockTriggered:
		if n := utf8.RuneCountInString(p.PackageID); n < 1 || n > 255 {
			return enforcementPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", eventType+" requires package_id (1..255 chars)")
		}
	case EventTypeOfflineUnlockRedeemed:
		if p.DurationBucketMin <= 0 && p.DurationSec <= 0 {
			return enforcementPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "offline_unlock_redeemed requires positive duration_bucket_min or duration_sec")
		}
	}
	return p, nil
}

// ValidateTelemetry pre-validates app_usage telemetry payloads before telemetry_dedup_log writes.
func (m *Module) ValidateTelemetry(env protocol.TelemetryEnvelope) error {
	switch env.EventType {
	case EventTypeUsageSessionRecorded:
		_, err := validateSessionPayload(env.Payload)
		return err
	case EventTypeQuotaWarning, EventTypeSoftBlockBypassed, EventTypeHardBlockTriggered, EventTypeOfflineUnlockRedeemed:
		_, err := validateEnforcementPayload(env.EventType, env.Payload)
		return err
	case EventTypeTamperAuthFailed:
		trimmed := bytes.TrimSpace(env.Payload)
		if len(trimmed) > 0 && trimmed[0] != '{' {
			return protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "tamper.auth_failed payload must be a JSON object")
		}
		return nil
	default:
		// Accept unknown future event types gracefully for forward compatibility.
		return nil
	}
}

// HandleTelemetry persists validated app_usage telemetry, splits sessions across local midnight,
// broadcasts usage.updated AFTER commit, and returns alerts for high-priority events.
func (m *Module) HandleTelemetry(ctx context.Context, deviceID string, env protocol.TelemetryEnvelope) ([]protocol.AlertEnvelope, error) {
	db := m.getDB()
	deps := m.getDeps()
	now := m.now()

	occurredAt := env.OccurredAt.UTC()
	if occurredAt.IsZero() {
		occurredAt = now
	}

	switch env.EventType {
	case EventTypeUsageSessionRecorded:
		p, err := validateSessionPayload(env.Payload)
		if err != nil {
			return nil, err
		}
		if db == nil {
			return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "app_usage database not initialized")
		}

		// Resolve device metadata for fallback timezone_offset_min and group_id (for realtime broadcast).
		var (
			tzOffset int
			groupID  string
		)
		if deps.Store != nil {
			if dev, err := deps.Store.GetDeviceByID(ctx, deviceID); err == nil && dev != nil {
				tzOffset = dev.TimezoneOffsetMin
				groupID = dev.GroupID
			}
		} else {
			_ = db.QueryRowContext(ctx, `SELECT group_id, timezone_offset_min FROM devices WHERE id = ?`, deviceID).Scan(&groupID, &tzOffset)
		}
		if p.TimezoneOffsetMin != nil {
			tzOffset = *p.TimezoneOffsetMin
		}

		var startedAt, endedAt time.Time
		if p.StartedAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, p.StartedAt); err == nil {
				startedAt = t.UTC()
			}
		}
		if p.EndedAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, p.EndedAt); err == nil {
				endedAt = t.UTC()
			}
		}
		dur := time.Duration(p.DurationMs) * time.Millisecond
		switch {
		case startedAt.IsZero() && endedAt.IsZero():
			endedAt = occurredAt
			startedAt = endedAt.Add(-dur)
		case startedAt.IsZero():
			startedAt = endedAt.Add(-dur)
		case endedAt.IsZero():
			endedAt = startedAt.Add(dur)
		}

		sessionID := strings.TrimSpace(p.SessionID)
		if sessionID == "" {
			sessionID = env.EventID
		}

		inserted, latestDate, latestDayTotalMs, err := recordUsageSession(ctx, db, sessionRecordInput{
			SessionID:         sessionID,
			EventID:           env.EventID,
			DeviceID:          deviceID,
			PackageID:         p.PackageID,
			DisplayName:       p.DisplayName,
			Category:          p.Category,
			StartedAt:         startedAt,
			EndedAt:           endedAt,
			DurationMs:        p.DurationMs,
			TimezoneOffsetMin: tzOffset,
			TerminationReason: p.TerminationReason,
			Source:            p.Source,
			Now:               now,
		})
		if err != nil {
			return nil, fmt.Errorf("record usage session: %w", err)
		}

		// Broadcast usage.updated strictly AFTER commit.
		if inserted && latestDate != "" && groupID != "" && deps.Realtime != nil {
			deps.Realtime.BroadcastGroupAndAdmin(groupID, protocol.EventUsageUpdated, protocol.UsageUpdatedPayload{
				DeviceID:      deviceID,
				Date:          latestDate,
				TotalUsageSec: latestDayTotalMs / 1000,
			})
		}
		return nil, nil

	case EventTypeQuotaWarning:
		p, err := validateEnforcementPayload(env.EventType, env.Payload)
		if err != nil {
			return nil, err
		}
		if db != nil {
			if err := recordEnforcementEvent(ctx, db, enforcementRecordInput{
				EventID:    env.EventID,
				DeviceID:   deviceID,
				PackageID:  p.PackageID,
				Category:   p.Category,
				EventType:  EventTypeQuotaWarning,
				RuleID:     p.RuleID,
				Decision:   string(DecisionWarn),
				Reason:     firstNonEmpty(p.Reason, "quota_warning"),
				Payload:    env.Payload,
				OccurredAt: occurredAt,
				Now:        now,
			}); err != nil {
				return nil, err
			}
		}
		return nil, nil

	case EventTypeSoftBlockBypassed:
		p, err := validateEnforcementPayload(env.EventType, env.Payload)
		if err != nil {
			return nil, err
		}
		if db != nil {
			if err := recordEnforcementEvent(ctx, db, enforcementRecordInput{
				EventID:    env.EventID,
				DeviceID:   deviceID,
				PackageID:  p.PackageID,
				Category:   p.Category,
				EventType:  EventTypeSoftBlockBypassed,
				RuleID:     p.RuleID,
				Decision:   string(DecisionSoftBlock),
				Reason:     firstNonEmpty(p.Reason, "soft_block_bypassed"),
				Payload:    env.Payload,
				OccurredAt: occurredAt,
				Now:        now,
			}); err != nil {
				return nil, err
			}
		}
		return []protocol.AlertEnvelope{{
			DeviceID:   deviceID,
			ModuleID:   ModuleID,
			AlertType:  AlertTypeSoftBlockBypassed,
			Severity:   protocol.SeverityWarning,
			Title:      "Soft Block Bypassed",
			Message:    fmt.Sprintf("User bypassed soft block for %s", p.PackageID),
			OccurredAt: occurredAt,
			Payload:    env.Payload,
		}}, nil

	case EventTypeHardBlockTriggered:
		p, err := validateEnforcementPayload(env.EventType, env.Payload)
		if err != nil {
			return nil, err
		}
		if db != nil {
			if err := recordEnforcementEvent(ctx, db, enforcementRecordInput{
				EventID:    env.EventID,
				DeviceID:   deviceID,
				PackageID:  p.PackageID,
				Category:   p.Category,
				EventType:  EventTypeHardBlockTriggered,
				RuleID:     p.RuleID,
				Decision:   string(DecisionHardBlock),
				Reason:     firstNonEmpty(p.Reason, "hard_block_triggered"),
				Payload:    env.Payload,
				OccurredAt: occurredAt,
				Now:        now,
			}); err != nil {
				return nil, err
			}
		}
		return nil, nil

	case EventTypeOfflineUnlockRedeemed:
		p, err := validateEnforcementPayload(env.EventType, env.Payload)
		if err != nil {
			return nil, err
		}
		if db != nil {
			if err := recordEnforcementEvent(ctx, db, enforcementRecordInput{
				EventID:    env.EventID,
				DeviceID:   deviceID,
				PackageID:  p.PackageID,
				Category:   p.Category,
				EventType:  EventTypeOfflineUnlockRedeemed,
				RuleID:     p.RuleID,
				Decision:   "UNLOCK_GRANTED",
				Reason:     firstNonEmpty(p.Reason, "offline_unlock_redeemed"),
				Payload:    env.Payload,
				OccurredAt: occurredAt,
				Now:        now,
			}); err != nil {
				return nil, err
			}
		}
		durMin := p.DurationBucketMin
		if durMin <= 0 && p.DurationSec > 0 {
			durMin = p.DurationSec / 60
		}
		targetDesc := p.PackageID
		if targetDesc == "" || targetDesc == "*" {
			targetDesc = "device"
		}
		return []protocol.AlertEnvelope{{
			DeviceID:   deviceID,
			ModuleID:   ModuleID,
			AlertType:  AlertTypeOfflineUnlockRedeemed,
			Severity:   protocol.SeverityInfo,
			Title:      "Offline Unlock Code Redeemed",
			Message:    fmt.Sprintf("Offline unlock code (%d min) redeemed for %s", durMin, targetDesc),
			OccurredAt: occurredAt,
			Payload:    env.Payload,
		}}, nil

	case EventTypeTamperAuthFailed:
		// Cross-explorer zero-core-edit seam: offline 3-strike PIN lockout alert from yueguard-agent.
		trimmed := bytes.TrimSpace(env.Payload)
		if len(trimmed) > 0 && trimmed[0] != '{' {
			return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "tamper.auth_failed payload must be a JSON object")
		}
		var detail struct {
			DeviceName     string `json:"device_name"`
			FailedAttempts int    `json:"failed_attempts"`
			RetryAfterSec  int    `json:"retry_after_sec"`
		}
		_ = json.Unmarshal(env.Payload, &detail)
		msg := "Repeated invalid Guardian PIN attempts triggered offline lockout on device"
		if detail.DeviceName != "" {
			msg = fmt.Sprintf("Repeated invalid Guardian PIN attempts triggered offline lockout on %q", detail.DeviceName)
		}
		return []protocol.AlertEnvelope{{
			DeviceID:   deviceID,
			ModuleID:   "core", // Core telemetry preserves explicit ModuleID == "core"
			AlertType:  AlertTypeTamperAuthFailed,
			Severity:   protocol.SeverityCritical,
			Title:      "Guardian PIN Tamper Lockout",
			Message:    msg,
			OccurredAt: occurredAt,
			Payload:    env.Payload,
		}}, nil

	default:
		if m.log != nil {
			m.log.Debug("app_usage ignored unknown event_type for forward compatibility", "event_type", env.EventType, "device_id", deviceID)
		}
		return nil, nil
	}
}

// HandleCommand processes module-targeted control commands.
func (m *Module) HandleCommand(_ context.Context, _ modules.Actor, _ string, cmd protocol.CommandEnvelope) (modules.CommandResult, error) {
	switch cmd.CommandType {
	case "sync_inventory":
		return modules.CommandResult{
			CommandID: cmd.CommandID,
			Status:    "accepted",
			Payload:   json.RawMessage(`{"module":"app_usage","action":"sync_inventory"}`),
		}, nil
	default:
		return modules.CommandResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("unsupported app_usage command %q", cmd.CommandType))
	}
}

// RegisterRoutes mounts all 13 /api/v1/modules/app_usage/... routes on the raw API mux
// and registers both global and tenant-scoped "pending_unlock_requests" overview hooks.
func (m *Module) RegisterRoutes(mux *http.ServeMux, deps modules.ModuleDeps) {
	m.mu.Lock()
	m.deps = deps
	if deps.DB != nil {
		m.db = deps.DB
	}
	if deps.Clock != nil {
		m.clock = deps.Clock
	}
	if deps.Logger != nil {
		m.log = deps.Logger
	}
	m.mu.Unlock()

	if deps.RegisterOverviewHook != nil {
		deps.RegisterOverviewHook("pending_unlock_requests", func(ctx context.Context) (int, error) {
			db := m.getDB()
			if db == nil {
				return 0, nil
			}
			return countPendingUnlockRequestsGlobal(ctx, db, m.now())
		})
	}
	if deps.RegisterGroupOverviewHook != nil {
		deps.RegisterGroupOverviewHook("pending_unlock_requests", func(ctx context.Context, groupID string) (int, error) {
			db := m.getDB()
			if db == nil {
				return 0, nil
			}
			return countPendingUnlockRequestsByGroup(ctx, db, groupID, m.now())
		})
	}

	if mux == nil || deps.Auth == nil {
		return
	}

	// All 13 frozen app_usage routes mounted directly with full Go 1.24 method-qualified patterns.
	mux.HandleFunc("PUT /api/v1/modules/app_usage/devices/{id}/apps", deps.Auth.RequireAuthenticated(m.handlePutDeviceApps))
	mux.HandleFunc("GET /api/v1/modules/app_usage/devices/{id}/apps", deps.Auth.RequireAuthenticated(m.handleGetDeviceApps))
	mux.HandleFunc("PUT /api/v1/modules/app_usage/devices/{id}/apps/{pkg}/category", deps.Auth.RequireGuardian(m.handlePutAppCategory))

	mux.HandleFunc("GET /api/v1/modules/app_usage/groups/{gid}/app-groups", deps.Auth.RequireGuardian(m.handleListAppGroups))
	mux.HandleFunc("POST /api/v1/modules/app_usage/groups/{gid}/app-groups", deps.Auth.RequireGuardian(m.handleCreateAppGroup))
	mux.HandleFunc("PUT /api/v1/modules/app_usage/groups/{gid}/app-groups/{agid}", deps.Auth.RequireGuardian(m.handleUpdateAppGroup))
	mux.HandleFunc("DELETE /api/v1/modules/app_usage/groups/{gid}/app-groups/{agid}", deps.Auth.RequireGuardian(m.handleDeleteAppGroup))

	mux.HandleFunc("GET /api/v1/modules/app_usage/devices/{id}/summary", deps.Auth.RequireAuthenticated(m.handleGetSummary))
	mux.HandleFunc("GET /api/v1/modules/app_usage/devices/{id}/timeline", deps.Auth.RequireAuthenticated(m.handleGetTimeline))
	mux.HandleFunc("GET /api/v1/modules/app_usage/devices/{id}/export", deps.Auth.RequireGuardian(m.handleExport))

	mux.HandleFunc("POST /api/v1/modules/app_usage/devices/{id}/unlock-requests", deps.Auth.RequireAuthenticated(m.handleCreateUnlockRequest))
	mux.HandleFunc("GET /api/v1/modules/app_usage/groups/{gid}/unlock-requests", deps.Auth.RequireGuardian(m.handleListUnlockRequests))
	mux.HandleFunc("POST /api/v1/modules/app_usage/unlock-requests/{rid}/decision", deps.Auth.RequireGuardian(m.handleUnlockRequestDecision))
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return b
}
