package extproof

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

const (
	ModuleID      = "extproof"
	ModuleVersion = "1.0.0"

	CapCheckinV1 = "extproof.checkin.v1"
	CapRuleV1    = "extproof.rule.v1"

	RuleTypeFocusCheckin = "focus_checkin"
	RuleTypeFocusTagDeny = "focus_tag_deny"

	EventTypeCheckinLogged   = "checkin_logged"
	EventTypeThresholdBreach = "threshold_breached"
	AlertTypeThresholdBreach = "extproof.threshold_breached"
)

var (
	_ modules.GuardModule             = (*Module)(nil)
	_ modules.PolicyConflictValidator = (*Module)(nil)
	_ modules.TelemetryValidator      = (*Module)(nil)
)

// EventRecord represents a persisted extproof telemetry event.
type EventRecord struct {
	EventID    string          `json:"event_id"`
	DeviceID   string          `json:"device_id"`
	EventType  string          `json:"event_type"`
	Tag        string          `json:"tag"`
	Score      int             `json:"score"`
	Note       string          `json:"note"`
	Payload    json.RawMessage `json:"payload"`
	OccurredAt time.Time       `json:"occurred_at"`
	ReceivedAt time.Time       `json:"received_at"`
}

// NoteRecord represents a Guardian-authored extproof note for a device.
type NoteRecord struct {
	ID        string    `json:"id"`
	DeviceID  string    `json:"device_id"`
	GroupID   string    `json:"group_id"`
	CreatedBy string    `json:"created_by"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

// Module is a standalone proof GuardModule registered strictly in contract tests (never in builtinModules()).
type Module struct {
	mu    sync.RWMutex
	db    *sql.DB
	deps  modules.ModuleDeps
	clock func() time.Time
}

// New creates a new extproof Module instance.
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

// Descriptor returns the extproof module metadata and strict JSON Schema config definition.
func (m *Module) Descriptor() protocol.ModuleDescriptor {
	return protocol.ModuleDescriptor{
		ID:          ModuleID,
		Name:        "Extensibility Proof Module",
		Version:     ModuleVersion,
		Description: "Standalone contract-test GuardModule proving zero-core-change extensibility across migrations, policy, config schema, telemetry, alerts, capability negotiation, and RBAC routes.",
		Enabled:     true,
		Builtin:     true,
		Capabilities: []string{
			CapCheckinV1,
			CapRuleV1,
		},
		RuleTypes: []string{
			RuleTypeFocusCheckin,
			RuleTypeFocusTagDeny,
		},
		EventTypes: []string{
			EventTypeCheckinLogged,
			EventTypeThresholdBreach,
		},
		ConfigSchema: json.RawMessage(`{
			"type": "object",
			"required": ["interval_min", "strict_mode"],
			"additionalProperties": false,
			"properties": {
				"interval_min": { "type": "integer", "minimum": 1, "maximum": 240 },
				"strict_mode":  { "type": "boolean" },
				"prompt_label": { "type": "string", "minLength": 1, "maxLength": 64 },
				"severity":     { "type": "string", "enum": ["info", "warning", "critical"] }
			}
		}`),
	}
}

const extproofDDL = `
CREATE TABLE IF NOT EXISTS mod_extproof_events (
    event_id     TEXT NOT NULL,
    device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    event_type   TEXT NOT NULL,
    tag          TEXT NOT NULL DEFAULT '',
    score        INTEGER NOT NULL DEFAULT 0,
    note         TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',
    occurred_at  TEXT NOT NULL,
    received_at  TEXT NOT NULL,
    PRIMARY KEY (device_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_mod_extproof_events_device_time
    ON mod_extproof_events(device_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS mod_extproof_notes (
    id           TEXT PRIMARY KEY,
    device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    group_id     TEXT NOT NULL REFERENCES guard_groups(id) ON DELETE CASCADE,
    created_by   TEXT NOT NULL,
    body         TEXT NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mod_extproof_notes_device_time
    ON mod_extproof_notes(device_id, created_at DESC);
`

// Migrate idempotently creates mod_extproof_* tables.
func (m *Module) Migrate(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("extproof migrate: db is nil")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("extproof migrate begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, extproofDDL); err != nil {
		return fmt.Errorf("extproof migrate exec ddl: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("extproof migrate commit: %w", err)
	}
	m.mu.Lock()
	m.db = db
	m.mu.Unlock()
	return nil
}

type focusRulePayload struct {
	Tag            string `json:"tag"`
	MaxIntervalMin *int   `json:"max_interval_min"`
	Action         string `json:"action"`
	Reason         string `json:"reason"`
}

func parseRulePayload(ruleType string, payload json.RawMessage) (focusRulePayload, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return focusRulePayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_POLICY_RULE", "extproof rule payload must be a JSON object")
	}
	var p focusRulePayload
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return focusRulePayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_POLICY_RULE", "invalid extproof rule payload")
	}
	p.Tag = strings.TrimSpace(p.Tag)
	if n := utf8.RuneCountInString(p.Tag); n < 1 || n > 32 {
		return focusRulePayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_POLICY_RULE", "tag is required (1..32 chars)")
	}
	switch ruleType {
	case RuleTypeFocusCheckin:
		if p.MaxIntervalMin == nil || *p.MaxIntervalMin < 1 || *p.MaxIntervalMin > 720 {
			return focusRulePayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_POLICY_RULE", "max_interval_min is required (1..720)")
		}
		p.Action = strings.ToLower(strings.TrimSpace(p.Action))
		if p.Action == "" {
			p.Action = "warn"
		}
		if p.Action != "warn" && p.Action != "notify" {
			return focusRulePayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_POLICY_RULE", "action must be warn or notify")
		}
	case RuleTypeFocusTagDeny:
		p.Reason = strings.TrimSpace(p.Reason)
		if utf8.RuneCountInString(p.Reason) > 120 {
			return focusRulePayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_POLICY_RULE", "reason must not exceed 120 chars")
		}
	default:
		return focusRulePayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_POLICY_RULE", fmt.Sprintf("unknown extproof rule_type %q", ruleType))
	}
	return p, nil
}

// ValidatePolicy validates extproof policy rule payloads (schema_version == 1).
func (m *Module) ValidatePolicy(ruleType string, schemaVersion int, payload json.RawMessage) error {
	if schemaVersion != 1 {
		return protocol.NewAPIError(http.StatusBadRequest, "INVALID_POLICY_RULE", "schema_version must be 1")
	}
	_, err := parseRulePayload(ruleType, payload)
	return err
}

// ValidatePolicyWithExisting enforces pure in-memory cross-rule conflicts:
// same tag cannot have both enabled focus_checkin and enabled focus_tag_deny.
func (m *Module) ValidatePolicyWithExisting(
	_ context.Context,
	_ string,
	candidate protocol.PolicyRule,
	existing []protocol.PolicyRule,
) error {
	if candidate.ModuleID != ModuleID || !candidate.Enabled {
		return nil
	}
	candPayload, err := parseRulePayload(candidate.RuleType, candidate.Payload)
	if err != nil {
		return nil
	}
	candID := candidate.CanonicalID()
	for _, ex := range existing {
		if ex.ModuleID != ModuleID || !ex.Enabled {
			continue
		}
		if candID != "" && ex.CanonicalID() == candID {
			continue
		}
		isOpposite := (candidate.RuleType == RuleTypeFocusCheckin && ex.RuleType == RuleTypeFocusTagDeny) ||
			(candidate.RuleType == RuleTypeFocusTagDeny && ex.RuleType == RuleTypeFocusCheckin)
		if !isOpposite {
			continue
		}
		exPayload, err := parseRulePayload(ex.RuleType, ex.Payload)
		if err != nil {
			continue
		}
		if strings.EqualFold(exPayload.Tag, candPayload.Tag) {
			return protocol.NewAPIError(http.StatusConflict, "CONFLICT",
				fmt.Sprintf("conflicting focus_checkin and focus_tag_deny for tag %q", candPayload.Tag))
		}
	}
	return nil
}

type telemetryPayload struct {
	Tag          string `json:"tag"`
	Score        *int   `json:"score"`
	Note         string `json:"note"`
	TriggerAlert bool   `json:"trigger_alert"`
}

func parseTelemetryPayload(eventType string, payload json.RawMessage) (telemetryPayload, error) {
	if eventType != EventTypeCheckinLogged && eventType != EventTypeThresholdBreach {
		return telemetryPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("unsupported extproof event_type %q", eventType))
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return telemetryPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "extproof telemetry payload must be a JSON object")
	}
	var p telemetryPayload
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return telemetryPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "invalid extproof telemetry payload")
	}
	p.Tag = strings.TrimSpace(p.Tag)
	if n := utf8.RuneCountInString(p.Tag); n < 1 || n > 64 {
		return telemetryPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "tag is required (1..64 chars)")
	}
	if p.Score == nil || *p.Score < 0 || *p.Score > 1000 {
		return telemetryPayload{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "score is required (0..1000)")
	}
	p.Note = strings.TrimSpace(p.Note)
	return p, nil
}

// ValidateTelemetry runs pre-deduplication payload checks.
func (m *Module) ValidateTelemetry(env protocol.TelemetryEnvelope) error {
	_, err := parseTelemetryPayload(env.EventType, env.Payload)
	return err
}

// HandleTelemetry persists extproof events into mod_extproof_events and emits threshold breach alerts.
func (m *Module) HandleTelemetry(ctx context.Context, deviceID string, env protocol.TelemetryEnvelope) ([]protocol.AlertEnvelope, error) {
	p, err := parseTelemetryPayload(env.EventType, env.Payload)
	if err != nil {
		return nil, err
	}
	db := m.getDB()
	if db == nil {
		return nil, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "extproof database not initialized")
	}

	now := m.now()
	occurredAt := env.OccurredAt.UTC()
	if occurredAt.IsZero() {
		occurredAt = now
	}
	payloadStr := "{}"
	if len(env.Payload) > 0 {
		payloadStr = string(env.Payload)
	}

	res, err := db.ExecContext(ctx, `
		INSERT OR IGNORE INTO mod_extproof_events (
			event_id, device_id, event_type, tag, score, note, payload_json, occurred_at, received_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, env.EventID, deviceID, env.EventType, p.Tag, *p.Score, p.Note, payloadStr, store.FormatTime(occurredAt), store.FormatTime(now))
	if err != nil {
		return nil, fmt.Errorf("insert extproof event: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return nil, nil
	}

	if env.EventType == EventTypeThresholdBreach || p.TriggerAlert || *p.Score >= 80 {
		sev := protocol.SeverityWarning
		if *p.Score >= 95 {
			sev = protocol.SeverityCritical
		}
		return []protocol.AlertEnvelope{{
			DeviceID:   deviceID,
			ModuleID:   ModuleID,
			AlertType:  AlertTypeThresholdBreach,
			Severity:   sev,
			Title:      "ExtProof Threshold Breached",
			Message:    fmt.Sprintf("ExtProof tag %q reached score %d", p.Tag, *p.Score),
			OccurredAt: occurredAt,
			Payload:    env.Payload,
		}}, nil
	}
	return nil, nil
}

// HandleCommand executes extproof module commands.
func (m *Module) HandleCommand(_ context.Context, _ modules.Actor, _ string, cmd protocol.CommandEnvelope) (modules.CommandResult, error) {
	if cmd.CommandType == "ping" {
		return modules.CommandResult{
			CommandID: cmd.CommandID,
			Status:    "executed",
			Payload:   json.RawMessage(`{"module":"extproof","pong":true}`),
		}, nil
	}
	return modules.CommandResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "unsupported extproof command")
}

// RegisterRoutes mounts RBAC-protected extproof endpoints directly on the raw API mux.
func (m *Module) RegisterRoutes(mux *http.ServeMux, deps modules.ModuleDeps) {
	m.mu.Lock()
	m.deps = deps
	if deps.DB != nil {
		m.db = deps.DB
	}
	if deps.Clock != nil {
		m.clock = deps.Clock
	}
	m.mu.Unlock()

	if mux == nil || deps.Auth == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/modules/extproof/devices/{id}/events", deps.Auth.RequireAuthenticated(m.handleListEvents))
	mux.HandleFunc("POST /api/v1/modules/extproof/devices/{id}/notes", deps.Auth.RequireGuardian(m.handleCreateNote))
	mux.HandleFunc("GET /api/v1/modules/extproof/devices/{id}/notes", deps.Auth.RequireAuthenticated(m.handleListNotes))
}

func (m *Module) handleListEvents(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	dev, err := deps.Auth.AuthorizeDeviceGuardianOrSelf(r.Context(), p, r.PathValue("id"))
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	rows, err := m.getDB().QueryContext(r.Context(), `
		SELECT event_id, device_id, event_type, tag, score, note, payload_json, occurred_at, received_at
		FROM mod_extproof_events
		WHERE device_id = ?
		ORDER BY occurred_at DESC, event_id DESC
	`, dev.ID)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to query extproof events")
		return
	}
	defer func() { _ = rows.Close() }()

	events := make([]EventRecord, 0)
	for rows.Next() {
		var (
			rec                  EventRecord
			pldStr, occStr, rStr string
		)
		if err := rows.Scan(&rec.EventID, &rec.DeviceID, &rec.EventType, &rec.Tag, &rec.Score, &rec.Note, &pldStr, &occStr, &rStr); err != nil {
			protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to scan extproof event")
			return
		}
		rec.Payload = json.RawMessage(pldStr)
		rec.OccurredAt, _ = store.ParseTime(occStr)
		rec.ReceivedAt, _ = store.ParseTime(rStr)
		events = append(events, rec)
	}
	if err := rows.Err(); err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to iterate extproof events")
		return
	}
	_ = rows.Close()

	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"events": events,
		"count":  len(events),
	})
}

func (m *Module) handleCreateNote(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	dev, err := deps.Auth.AuthorizeDeviceGuardian(r.Context(), p, r.PathValue("id"))
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		Body string `json:"body"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	body := strings.TrimSpace(req.Body)
	if n := utf8.RuneCountInString(body); n < 1 || n > 500 {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "body is required (1..500 chars)")
		return
	}

	now := m.now()
	note := NoteRecord{
		ID:        "epn_" + uuid.NewString(),
		DeviceID:  dev.ID,
		GroupID:   dev.GroupID,
		CreatedBy: p.UserID,
		Body:      body,
		CreatedAt: now,
	}
	if _, err := m.getDB().ExecContext(r.Context(), `
		INSERT INTO mod_extproof_notes (id, device_id, group_id, created_by, body, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, note.ID, note.DeviceID, note.GroupID, note.CreatedBy, note.Body, store.FormatTime(now)); err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to save extproof note")
		return
	}

	protocol.WriteJSON(w, http.StatusCreated, map[string]any{
		"note": note,
	})
}

func (m *Module) handleListNotes(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	dev, err := deps.Auth.AuthorizeDeviceGuardianOrSelf(r.Context(), p, r.PathValue("id"))
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	rows, err := m.getDB().QueryContext(r.Context(), `
		SELECT id, device_id, group_id, created_by, body, created_at
		FROM mod_extproof_notes
		WHERE device_id = ?
		ORDER BY created_at DESC, id DESC
	`, dev.ID)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list extproof notes")
		return
	}
	defer func() { _ = rows.Close() }()

	notes := make([]NoteRecord, 0)
	for rows.Next() {
		var (
			rec   NoteRecord
			crStr string
		)
		if err := rows.Scan(&rec.ID, &rec.DeviceID, &rec.GroupID, &rec.CreatedBy, &rec.Body, &crStr); err != nil {
			protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to scan extproof note")
			return
		}
		rec.CreatedAt, _ = store.ParseTime(crStr)
		notes = append(notes, rec)
	}
	if err := rows.Err(); err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to iterate extproof notes")
		return
	}
	_ = rows.Close()

	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"notes": notes,
	})
}
