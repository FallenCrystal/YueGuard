package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

func (s *SQLiteStore) TryRecordTelemetryEvent(ctx context.Context, deviceID, eventID, batchID, moduleID, eventType string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO telemetry_dedup_log (device_id, event_id, batch_id, module_id, event_type, received_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		deviceID, eventID, batchID, moduleID, eventType, FormatTime(now),
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *SQLiteStore) DeleteTelemetryDedup(ctx context.Context, deviceID, eventID string) error {
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM telemetry_dedup_log WHERE device_id = ? AND event_id = ?`, deviceID, eventID)
	return err
}

func (s *SQLiteStore) CreateAlert(ctx context.Context, alert protocol.AlertEnvelope) error {
	id := alert.AlertID
	if id == "" {
		id = alert.ID
	}
	var devNS sql.NullString
	if alert.DeviceID != "" {
		devNS = sql.NullString{String: alert.DeviceID, Valid: true}
	}
	payload := alert.Payload
	if len(payload) == 0 {
		payload = json.RawMessage("{}")
	}
	var ackByNS sql.NullString
	if alert.AcknowledgedBy != "" {
		ackByNS = sql.NullString{String: alert.AcknowledgedBy, Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO alerts (
			id, group_id, device_id, module_id, alert_type, severity,
			title, message, payload_json, occurred_at, acknowledged_at, acknowledged_by
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, alert.GroupID, devNS, alert.ModuleID, alert.AlertType, string(alert.Severity),
		alert.Title, alert.Message, string(payload), FormatTime(alert.OccurredAt),
		FormatNullTime(alert.AcknowledgedAt), ackByNS,
	)
	return err
}

func scanAlert(sc rowScanner) (protocol.AlertEnvelope, error) {
	var (
		a           protocol.AlertEnvelope
		devNS       sql.NullString
		sevStr      string
		payloadStr  string
		occurredStr string
		ackAtNS     sql.NullString
		ackByNS     sql.NullString
	)
	if err := sc.Scan(
		&a.ID, &a.GroupID, &devNS, &a.ModuleID, &a.AlertType, &sevStr,
		&a.Title, &a.Message, &payloadStr, &occurredStr, &ackAtNS, &ackByNS,
	); err != nil {
		return protocol.AlertEnvelope{}, err
	}
	a.AlertID = a.ID
	if devNS.Valid {
		a.DeviceID = devNS.String
	}
	a.Severity = protocol.AlertSeverity(sevStr)
	if strings.TrimSpace(payloadStr) != "" {
		a.Payload = json.RawMessage(payloadStr)
	} else {
		a.Payload = json.RawMessage("{}")
	}
	var err error
	if a.OccurredAt, err = ParseTime(occurredStr); err != nil {
		return protocol.AlertEnvelope{}, err
	}
	if a.AcknowledgedAt, err = ParseNullTime(ackAtNS); err != nil {
		return protocol.AlertEnvelope{}, err
	}
	if ackByNS.Valid {
		a.AcknowledgedBy = ackByNS.String
	}
	return a, nil
}

func (s *SQLiteStore) GetAlertByID(ctx context.Context, alertID string) (*protocol.AlertEnvelope, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, group_id, device_id, module_id, alert_type, severity,
		       title, message, payload_json, occurred_at, acknowledged_at, acknowledged_by
		FROM alerts WHERE id = ?`, alertID)
	a, err := scanAlert(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &a, nil
}

func buildAlertQuery(filter AlertFilter, defaultLimit int) (string, []any) {
	where := make([]string, 0, 5)
	args := make([]any, 0, 6)

	if filter.GroupID != "" {
		where = append(where, "group_id = ?")
		args = append(args, filter.GroupID)
	}
	if filter.DeviceID != "" {
		where = append(where, "device_id = ?")
		args = append(args, filter.DeviceID)
	}
	if filter.ModuleID != "" {
		where = append(where, "module_id = ?")
		args = append(args, filter.ModuleID)
	}
	if filter.Severity != "" {
		where = append(where, "severity = ?")
		args = append(args, filter.Severity)
	}
	if filter.Acknowledged != nil {
		if *filter.Acknowledged {
			where = append(where, "acknowledged_at IS NOT NULL")
		} else {
			where = append(where, "acknowledged_at IS NULL")
		}
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > 500 {
		limit = 500
	}

	q := `
		SELECT id, group_id, device_id, module_id, alert_type, severity,
		       title, message, payload_json, occurred_at, acknowledged_at, acknowledged_by
		FROM alerts`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY occurred_at DESC, rowid DESC LIMIT ?"
	args = append(args, limit)
	return q, args
}

func (s *SQLiteStore) ListGroupAlerts(ctx context.Context, filter AlertFilter) ([]protocol.AlertEnvelope, int, error) {
	q, args := buildAlertQuery(filter, 50)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	alerts := make([]protocol.AlertEnvelope, 0)
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			_ = rows.Close()
			return nil, 0, err
		}
		alerts = append(alerts, a)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, 0, err
	}
	// IMPORTANT on MaxOpenConns(1): close rows BEFORE executing the count query!
	_ = rows.Close()

	unackCount, err := s.CountUnacknowledgedGroupAlerts(ctx, filter.GroupID)
	if err != nil {
		return nil, 0, err
	}
	return alerts, unackCount, nil
}

func (s *SQLiteStore) CountUnacknowledgedGroupAlerts(ctx context.Context, groupID string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM alerts WHERE group_id = ? AND acknowledged_at IS NULL`, groupID,
	).Scan(&count)
	return count, err
}

func (s *SQLiteStore) AckAlert(ctx context.Context, alertID, userID string, now time.Time) (*protocol.AlertEnvelope, error) {
	nowStr := FormatTime(now)
	var ackByNS sql.NullString
	if userID != "" {
		ackByNS = sql.NullString{String: userID, Valid: true}
	}
	var out protocol.AlertEnvelope
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(ctx, `
			SELECT id, group_id, device_id, module_id, alert_type, severity,
			       title, message, payload_json, occurred_at, acknowledged_at, acknowledged_by
			FROM alerts WHERE id = ?`, alertID)
		a, err := scanAlert(row)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if a.AcknowledgedAt == nil {
			if _, err := tx.ExecContext(ctx, `
				UPDATE alerts SET acknowledged_at = ?, acknowledged_by = ?
				WHERE id = ? AND acknowledged_at IS NULL`, nowStr, ackByNS, alertID,
			); err != nil {
				return err
			}
			t := now.UTC()
			a.AcknowledgedAt = &t
			a.AcknowledgedBy = userID
		}
		out = a
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *SQLiteStore) AckAllGroupAlerts(ctx context.Context, groupID, userID string, now time.Time) (int, error) {
	var ackByNS sql.NullString
	if userID != "" {
		ackByNS = sql.NullString{String: userID, Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE alerts SET acknowledged_at = ?, acknowledged_by = ?
		WHERE group_id = ? AND acknowledged_at IS NULL`,
		FormatTime(now), ackByNS, groupID,
	)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

func (s *SQLiteStore) ClearGroupAlerts(ctx context.Context, groupID string) (int, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM alerts WHERE group_id = ?`, groupID)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

func scanDynamicModule(sc rowScanner) (DynamicModuleRecord, error) {
	var (
		m              DynamicModuleRecord
		overrideInt    int
		enabledInt     int
		capsJSON       string
		schemaJSON     string
		eventTypesJSON string
		createdByNS    sql.NullString
		createdStr     string
		updatedStr     string
	)
	if err := sc.Scan(
		&m.ID, &m.Name, &m.Version, &m.Description, &overrideInt, &enabledInt,
		&capsJSON, &schemaJSON, &eventTypesJSON, &createdByNS, &createdStr, &updatedStr,
	); err != nil {
		return DynamicModuleRecord{}, err
	}
	m.BuiltInOverride = overrideInt == 1
	m.Enabled = enabledInt == 1
	m.Capabilities = parseStringSlice(capsJSON)
	if strings.TrimSpace(schemaJSON) != "" {
		m.ConfigSchema = json.RawMessage(schemaJSON)
	} else {
		m.ConfigSchema = json.RawMessage(`{"type":"object","properties":{}}`)
	}
	m.EventTypes = parseStringSlice(eventTypesJSON)
	if createdByNS.Valid {
		m.CreatedBy = createdByNS.String
	}
	var err error
	if m.CreatedAt, err = ParseTime(createdStr); err != nil {
		return DynamicModuleRecord{}, err
	}
	if m.UpdatedAt, err = ParseTime(updatedStr); err != nil {
		return DynamicModuleRecord{}, err
	}
	return m, nil
}

func (s *SQLiteStore) ListDynamicModules(ctx context.Context) ([]DynamicModuleRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, version, description, built_in_override, enabled,
		       capabilities_json, config_schema_json, event_types_json,
		       created_by, created_at, updated_at
		FROM dynamic_modules
		ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]DynamicModuleRecord, 0)
	for rows.Next() {
		m, err := scanDynamicModule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetDynamicModule(ctx context.Context, moduleID string) (*DynamicModuleRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, version, description, built_in_override, enabled,
		       capabilities_json, config_schema_json, event_types_json,
		       created_by, created_at, updated_at
		FROM dynamic_modules WHERE id = ?`, moduleID)
	m, err := scanDynamicModule(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &m, nil
}

func (s *SQLiteStore) CreateDynamicModule(ctx context.Context, rec DynamicModuleRecord) error {
	capsBytes, err := json.Marshal(nonNilSlice(rec.Capabilities))
	if err != nil {
		return err
	}
	evBytes, err := json.Marshal(nonNilSlice(rec.EventTypes))
	if err != nil {
		return err
	}
	schema := rec.ConfigSchema
	if len(schema) == 0 {
		schema = json.RawMessage(`{"type":"object","properties":{}}`)
	}
	overrideInt := 0
	if rec.BuiltInOverride {
		overrideInt = 1
	}
	enabledInt := 0
	if rec.Enabled {
		enabledInt = 1
	}
	var createdByNS sql.NullString
	if rec.CreatedBy != "" {
		createdByNS = sql.NullString{String: rec.CreatedBy, Valid: true}
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO dynamic_modules (
			id, name, version, description, built_in_override, enabled,
			capabilities_json, config_schema_json, event_types_json,
			created_by, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Name, rec.Version, rec.Description, overrideInt, enabledInt,
		string(capsBytes), string(schema), string(evBytes),
		createdByNS, FormatTime(rec.CreatedAt), FormatTime(rec.UpdatedAt),
	)
	if err != nil && isUniqueConstraintErr(err) {
		return ErrConflict
	}
	return err
}

func (s *SQLiteStore) UpsertDynamicModule(ctx context.Context, rec DynamicModuleRecord) error {
	capsBytes, err := json.Marshal(nonNilSlice(rec.Capabilities))
	if err != nil {
		return err
	}
	evBytes, err := json.Marshal(nonNilSlice(rec.EventTypes))
	if err != nil {
		return err
	}
	schema := rec.ConfigSchema
	if len(schema) == 0 {
		schema = json.RawMessage(`{"type":"object","properties":{}}`)
	}
	overrideInt := 0
	if rec.BuiltInOverride {
		overrideInt = 1
	}
	enabledInt := 0
	if rec.Enabled {
		enabledInt = 1
	}
	var createdByNS sql.NullString
	if rec.CreatedBy != "" {
		createdByNS = sql.NullString{String: rec.CreatedBy, Valid: true}
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO dynamic_modules (
			id, name, version, description, built_in_override, enabled,
			capabilities_json, config_schema_json, event_types_json,
			created_by, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			version = excluded.version,
			description = excluded.description,
			built_in_override = excluded.built_in_override,
			enabled = excluded.enabled,
			capabilities_json = excluded.capabilities_json,
			config_schema_json = excluded.config_schema_json,
			event_types_json = excluded.event_types_json,
			updated_at = excluded.updated_at`,
		rec.ID, rec.Name, rec.Version, rec.Description, overrideInt, enabledInt,
		string(capsBytes), string(schema), string(evBytes),
		createdByNS, FormatTime(rec.CreatedAt), FormatTime(rec.UpdatedAt),
	)
	return err
}

func (s *SQLiteStore) GetOverviewCounts(ctx context.Context) (*AdminOverviewData, error) {
	out := &AdminOverviewData{
		ByState: make(map[protocol.PresenceState]int, len(protocol.AllPresenceStates)),
	}
	for _, st := range protocol.AllPresenceStates {
		out.ByState[st] = 0
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT presence_state, COUNT(*) FROM device_presence_state GROUP BY presence_state`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var (
			stateStr string
			cnt      int
		)
		if err := rows.Scan(&stateStr, &cnt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		st := protocol.PresenceState(stateStr)
		out.ByState[st] = cnt
		out.TotalDevices += cnt
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE acknowledged_at IS NULL`).Scan(&out.UnacknowledgedAlerts); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLiteStore) ListAllFleetDevices(ctx context.Context) ([]FleetDeviceRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+deviceWithPresenceSelectCols+`, g.name
		FROM devices d
		JOIN guard_groups g ON g.id = d.group_id
		JOIN device_presence_state p ON p.device_id = d.id
		LEFT JOIN policy_documents pd ON pd.device_id = d.id
		ORDER BY d.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]FleetDeviceRow, 0)
	for rows.Next() {
		var groupName string
		dwp, err := scanDeviceWithPresence(rows, &groupName)
		if err != nil {
			return nil, err
		}
		out = append(out, FleetDeviceRow{
			DeviceWithPresence: dwp,
			GroupName:          groupName,
		})
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListGlobalAuditAlerts(ctx context.Context, filter AlertFilter) ([]protocol.AlertEnvelope, error) {
	filter.GroupID = "" // global across all groups
	q, args := buildAlertQuery(filter, 100)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]protocol.AlertEnvelope, 0)
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
