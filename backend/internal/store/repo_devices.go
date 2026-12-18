package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

func (s *SQLiteStore) CreatePairingToken(ctx context.Context, tok PairingToken) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO pairing_tokens (id, group_id, code, label, created_by, expires_at, used_at, used_device_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
		tok.ID, tok.GroupID, tok.Code, tok.Label, tok.CreatedBy, FormatTime(tok.ExpiresAt), FormatTime(tok.CreatedAt),
	)
	if err != nil && isUniqueConstraintErr(err) {
		return ErrConflict
	}
	return err
}

func (s *SQLiteStore) RedeemPairingToken(ctx context.Context, p RedeemPairingParams) (*DeviceWithPresence, protocol.PolicyBundle, error) {
	nowUTC := p.Now.UTC()
	nowStr := FormatTime(nowUTC)
	caps := p.Capabilities
	if caps == nil {
		caps = []string{}
	}
	capsBytes, err := json.Marshal(caps)
	if err != nil {
		return nil, protocol.PolicyBundle{}, err
	}
	defaultPerms := protocol.DefaultDevicePermissions()
	permsBytes, err := json.Marshal(defaultPerms)
	if err != nil {
		return nil, protocol.PolicyBundle{}, err
	}

	var (
		dev    *DeviceWithPresence
		bundle protocol.PolicyBundle
	)

	err = s.withTx(ctx, func(tx *sql.Tx) error {
		var (
			tokID      string
			groupID    string
			expiresStr string
			usedNS     sql.NullString
		)
		err := tx.QueryRowContext(ctx, `
			SELECT id, group_id, expires_at, used_at
			FROM pairing_tokens WHERE code = ?`, p.Code,
		).Scan(&tokID, &groupID, &expiresStr, &usedNS)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		// Precedence: used (409) checked before expired (410).
		if usedNS.Valid && usedNS.String != "" {
			return ErrPairingCodeUsed
		}
		expiresAt, err := ParseTime(expiresStr)
		if err != nil {
			return err
		}
		if !nowUTC.Before(expiresAt) {
			return ErrPairingCodeExpired
		}

		// Load group to pick up any existing guardian protection PIN hash for initial PolicyBundle.
		grp, err := getGroupExec(ctx, tx, groupID)
		if err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO devices (
				id, group_id, name, platform, app_version, device_token_hash, offline_unlock_secret,
				capabilities_json, timezone_offset_min, permissions_json,
				pin_failed_attempts, pin_lockout_level, pin_locked_until, revoked_at, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, 0, NULL, NULL, ?, ?)`,
			p.DeviceID, groupID, p.DeviceName, p.Platform, p.AppVersion,
			p.DeviceTokenHash, p.OfflineUnlockSecret, string(capsBytes), string(permsBytes),
			nowStr, nowStr,
		); err != nil {
			return err
		}

		res, err := tx.ExecContext(ctx, `
			UPDATE pairing_tokens SET used_at = ?, used_device_id = ?
			WHERE id = ? AND used_at IS NULL`, nowStr, p.DeviceID, tokID,
		)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return ErrPairingCodeUsed
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_presence_state (
				device_id, presence_state, active_conn_id, last_state_seq,
				standby_since, grace_started_at, paused_until, pause_reason,
				last_seen_at, last_state_change_at, last_exit_info_json, open_interruption_id
			) VALUES (?, ?, '', 0, NULL, NULL, NULL, '', NULL, ?, NULL, NULL)`,
			p.DeviceID, string(protocol.StateOfflineTimeout), nowStr,
		); err != nil {
			return err
		}

		bundle = protocol.PolicyBundle{
			DeviceID:         p.DeviceID,
			PolicyVersion:    1,
			UpdatedAt:        nowUTC,
			Rules:            []protocol.PolicyRule{},
			ActiveGrants:     []protocol.TemporaryGrant{},
			ExtensionConfigs: map[string]json.RawMessage{},
			GuardianPinHash:  grp.ProtectionPinHash,
		}
		policyHash, err := protocol.ComputePolicyHash(bundle)
		if err != nil {
			return err
		}
		bundle.PolicyHash = policyHash

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO policy_documents (device_id, policy_version, policy_hash, last_synced_version, last_synced_at, updated_at)
			VALUES (?, 1, ?, 0, NULL, ?)`,
			p.DeviceID, policyHash, nowStr,
		); err != nil {
			return err
		}

		dev = &DeviceWithPresence{
			Device: Device{
				ID:                  p.DeviceID,
				GroupID:             groupID,
				Name:                p.DeviceName,
				Platform:            p.Platform,
				AppVersion:          p.AppVersion,
				DeviceTokenHash:     p.DeviceTokenHash,
				OfflineUnlockSecret: p.OfflineUnlockSecret,
				Capabilities:        caps,
				TimezoneOffsetMin:   0,
				Permissions:         defaultPerms,
				CreatedAt:           nowUTC,
				UpdatedAt:           nowUTC,
			},
			Presence: DevicePresenceState{
				DeviceID:          p.DeviceID,
				PresenceState:     protocol.StateOfflineTimeout,
				LastStateChangeAt: nowUTC,
			},
			PolicyVersion: 1,
			PolicyHash:    policyHash,
		}
		return nil
	})
	if err != nil {
		return nil, protocol.PolicyBundle{}, err
	}
	return dev, bundle, nil
}

func scanDevice(row *sql.Row) (*Device, error) {
	var (
		d          Device
		capsJSON   string
		permsJSON  string
		lockedNS   sql.NullString
		revokedNS  sql.NullString
		createdStr string
		updatedStr string
	)
	err := row.Scan(
		&d.ID, &d.GroupID, &d.Name, &d.Platform, &d.AppVersion,
		&d.DeviceTokenHash, &d.OfflineUnlockSecret, &capsJSON,
		&d.TimezoneOffsetMin, &permsJSON,
		&d.PinFailedAttempts, &d.PinLockoutLevel, &lockedNS, &revokedNS,
		&createdStr, &updatedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	d.Capabilities = parseStringSlice(capsJSON)
	d.Permissions = parseDevicePermissions(permsJSON)
	if d.PinLockedUntil, err = ParseNullTime(lockedNS); err != nil {
		return nil, err
	}
	if d.RevokedAt, err = ParseNullTime(revokedNS); err != nil {
		return nil, err
	}
	if d.CreatedAt, err = ParseTime(createdStr); err != nil {
		return nil, err
	}
	if d.UpdatedAt, err = ParseTime(updatedStr); err != nil {
		return nil, err
	}
	return &d, nil
}

func (s *SQLiteStore) GetDeviceByID(ctx context.Context, deviceID string) (*Device, error) {
	return getDeviceByIDExec(ctx, s.db, deviceID)
}

func getDeviceByIDExec(ctx context.Context, q sqlExecer, deviceID string) (*Device, error) {
	row := q.QueryRowContext(ctx, `
		SELECT id, group_id, name, platform, app_version,
		       device_token_hash, offline_unlock_secret, capabilities_json,
		       timezone_offset_min, permissions_json,
		       pin_failed_attempts, pin_lockout_level, pin_locked_until, revoked_at,
		       created_at, updated_at
		FROM devices WHERE id = ?`, deviceID)
	return scanDevice(row)
}

func (s *SQLiteStore) GetDeviceByTokenHash(ctx context.Context, tokenHash string) (*Device, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, group_id, name, platform, app_version,
		       device_token_hash, offline_unlock_secret, capabilities_json,
		       timezone_offset_min, permissions_json,
		       pin_failed_attempts, pin_lockout_level, pin_locked_until, revoked_at,
		       created_at, updated_at
		FROM devices WHERE device_token_hash = ?`, tokenHash)
	return scanDevice(row)
}

const deviceWithPresenceSelectCols = `
	d.id, d.group_id, d.name, d.platform, d.app_version,
	d.device_token_hash, d.offline_unlock_secret, d.capabilities_json,
	d.timezone_offset_min, d.permissions_json,
	d.pin_failed_attempts, d.pin_lockout_level, d.pin_locked_until, d.revoked_at,
	d.created_at, d.updated_at,
	p.presence_state, p.active_conn_id, p.last_state_seq,
	p.standby_since, p.grace_started_at, p.paused_until, p.pause_reason,
	p.last_seen_at, p.last_state_change_at, p.last_exit_info_json, p.open_interruption_id,
	COALESCE(pd.policy_version, 1), COALESCE(pd.policy_hash, ''),
	COALESCE(pd.last_synced_version, 0), pd.last_synced_at,
	(SELECT COUNT(*) FROM device_interruption_logs il WHERE il.device_id = d.id)`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanDeviceWithPresence(sc rowScanner, extraDest ...any) (DeviceWithPresence, error) {
	var (
		out             DeviceWithPresence
		capsJSON        string
		permsJSON       string
		lockedNS        sql.NullString
		revokedNS       sql.NullString
		createdStr      string
		updatedStr      string
		stateStr        string
		standbyNS       sql.NullString
		graceNS         sql.NullString
		pausedNS        sql.NullString
		lastSeenNS      sql.NullString
		lastChangeStr   string
		exitInfoNS      sql.NullString
		openInterruptNS sql.NullString
		lastSyncedNS    sql.NullString
	)
	dests := []any{
		&out.ID, &out.GroupID, &out.Name, &out.Platform, &out.AppVersion,
		&out.DeviceTokenHash, &out.OfflineUnlockSecret, &capsJSON,
		&out.TimezoneOffsetMin, &permsJSON,
		&out.PinFailedAttempts, &out.PinLockoutLevel, &lockedNS, &revokedNS,
		&createdStr, &updatedStr,
		&stateStr, &out.Presence.ActiveConnID, &out.Presence.LastStateSeq,
		&standbyNS, &graceNS, &pausedNS, &out.Presence.PauseReason,
		&lastSeenNS, &lastChangeStr, &exitInfoNS, &openInterruptNS,
		&out.PolicyVersion, &out.PolicyHash,
		&out.LastSyncedVersion, &lastSyncedNS,
		&out.InterruptionCount,
	}
	dests = append(dests, extraDest...)
	if err := sc.Scan(dests...); err != nil {
		return DeviceWithPresence{}, err
	}
	var err error
	out.Capabilities = parseStringSlice(capsJSON)
	out.Permissions = parseDevicePermissions(permsJSON)
	if out.PinLockedUntil, err = ParseNullTime(lockedNS); err != nil {
		return DeviceWithPresence{}, err
	}
	if out.RevokedAt, err = ParseNullTime(revokedNS); err != nil {
		return DeviceWithPresence{}, err
	}
	if out.CreatedAt, err = ParseTime(createdStr); err != nil {
		return DeviceWithPresence{}, err
	}
	if out.UpdatedAt, err = ParseTime(updatedStr); err != nil {
		return DeviceWithPresence{}, err
	}

	out.Presence.DeviceID = out.ID
	out.Presence.PresenceState = protocol.PresenceState(stateStr)
	if out.Presence.StandbySince, err = ParseNullTime(standbyNS); err != nil {
		return DeviceWithPresence{}, err
	}
	if out.Presence.GraceStartedAt, err = ParseNullTime(graceNS); err != nil {
		return DeviceWithPresence{}, err
	}
	if out.Presence.PausedUntil, err = ParseNullTime(pausedNS); err != nil {
		return DeviceWithPresence{}, err
	}
	if out.Presence.LastSeenAt, err = ParseNullTime(lastSeenNS); err != nil {
		return DeviceWithPresence{}, err
	}
	if out.Presence.LastStateChangeAt, err = ParseTime(lastChangeStr); err != nil {
		return DeviceWithPresence{}, err
	}
	out.Presence.LastExitInfo = parseLastExitInfo(exitInfoNS)
	if openInterruptNS.Valid {
		out.Presence.OpenInterruptionID = openInterruptNS.String
	}
	if out.LastSyncedAt, err = ParseNullTime(lastSyncedNS); err != nil {
		return DeviceWithPresence{}, err
	}
	return out, nil
}

func (s *SQLiteStore) ListGroupDevices(ctx context.Context, groupID string) ([]DeviceWithPresence, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+deviceWithPresenceSelectCols+`
		FROM devices d
		JOIN device_presence_state p ON p.device_id = d.id
		LEFT JOIN policy_documents pd ON pd.device_id = d.id
		WHERE d.group_id = ?
		ORDER BY d.created_at DESC`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]DeviceWithPresence, 0)
	for rows.Next() {
		item, err := scanDeviceWithPresence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetDeviceDetail(ctx context.Context, deviceID string) (*DeviceWithPresence, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT `+deviceWithPresenceSelectCols+`
		FROM devices d
		JOIN device_presence_state p ON p.device_id = d.id
		LEFT JOIN policy_documents pd ON pd.device_id = d.id
		WHERE d.id = ?`, deviceID)
	item, err := scanDeviceWithPresence(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &item, nil
}

func (s *SQLiteStore) ListDevicesByStates(ctx context.Context, states []protocol.PresenceState) ([]DeviceWithPresence, error) {
	if len(states) == 0 {
		return []DeviceWithPresence{}, nil
	}
	placeholders := make([]string, len(states))
	args := make([]any, len(states))
	for i, st := range states {
		placeholders[i] = "?"
		args[i] = string(st)
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+deviceWithPresenceSelectCols+`
		FROM devices d
		JOIN device_presence_state p ON p.device_id = d.id
		LEFT JOIN policy_documents pd ON pd.device_id = d.id
		WHERE p.presence_state IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]DeviceWithPresence, 0)
	for rows.Next() {
		item, err := scanDeviceWithPresence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateDeviceMetadata(ctx context.Context, deviceID string, upd DeviceMetadataUpdate) error {
	sets := []string{"updated_at = ?"}
	args := []any{FormatTime(upd.Now)}

	if upd.AppVersion != nil && strings.TrimSpace(*upd.AppVersion) != "" {
		sets = append(sets, "app_version = ?")
		args = append(args, strings.TrimSpace(*upd.AppVersion))
	}
	if upd.Platform != nil && strings.TrimSpace(*upd.Platform) != "" {
		sets = append(sets, "platform = ?")
		args = append(args, strings.ToLower(strings.TrimSpace(*upd.Platform)))
	}
	if upd.Capabilities != nil {
		b, err := json.Marshal(upd.Capabilities)
		if err != nil {
			return err
		}
		sets = append(sets, "capabilities_json = ?")
		args = append(args, string(b))
	}
	if upd.TimezoneOffsetMin != nil {
		sets = append(sets, "timezone_offset_min = ?")
		args = append(args, *upd.TimezoneOffsetMin)
	}
	if upd.Permissions != nil {
		b, err := json.Marshal(upd.Permissions)
		if err != nil {
			return err
		}
		sets = append(sets, "permissions_json = ?")
		args = append(args, string(b))
	}
	args = append(args, deviceID)
	res, err := s.db.ExecContext(ctx, `UPDATE devices SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) RevokeDevice(ctx context.Context, deviceID string, now time.Time) (string, error) {
	nowStr := FormatTime(now)
	var prevConnID string

	err := s.withTx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `
			SELECT COALESCE(p.active_conn_id, '')
			FROM devices d
			LEFT JOIN device_presence_state p ON p.device_id = d.id
			WHERE d.id = ?`, deviceID,
		).Scan(&prevConnID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		// Replace token hash with a unique revoked tombstone so the old token can never authenticate
		// and UNIQUE constraint on device_token_hash stays satisfied across multiple revoked devices.
		revokedTokenHash := fmt.Sprintf("revoked:%s:%s", deviceID, nowStr)
		if _, err := tx.ExecContext(ctx, `
			UPDATE devices
			SET revoked_at = COALESCE(revoked_at, ?), device_token_hash = ?, updated_at = ?
			WHERE id = ?`, nowStr, revokedTokenHash, nowStr, deviceID,
		); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `
			UPDATE device_presence_state
			SET presence_state = ?, active_conn_id = '', standby_since = NULL,
			    grace_started_at = NULL, paused_until = NULL, pause_reason = '',
			    open_interruption_id = NULL, last_state_change_at = ?
			WHERE device_id = ?`, string(protocol.StateUnpaired), nowStr, deviceID,
		); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return prevConnID, nil
}

func (s *SQLiteStore) GetPresenceState(ctx context.Context, deviceID string) (*DevicePresenceState, error) {
	var (
		st              DevicePresenceState
		stateStr        string
		standbyNS       sql.NullString
		graceNS         sql.NullString
		pausedNS        sql.NullString
		lastSeenNS      sql.NullString
		lastChangeStr   string
		exitInfoNS      sql.NullString
		openInterruptNS sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT device_id, presence_state, active_conn_id, last_state_seq,
		       standby_since, grace_started_at, paused_until, pause_reason,
		       last_seen_at, last_state_change_at, last_exit_info_json, open_interruption_id
		FROM device_presence_state WHERE device_id = ?`, deviceID,
	).Scan(
		&st.DeviceID, &stateStr, &st.ActiveConnID, &st.LastStateSeq,
		&standbyNS, &graceNS, &pausedNS, &st.PauseReason,
		&lastSeenNS, &lastChangeStr, &exitInfoNS, &openInterruptNS,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	st.PresenceState = protocol.PresenceState(stateStr)
	if st.StandbySince, err = ParseNullTime(standbyNS); err != nil {
		return nil, err
	}
	if st.GraceStartedAt, err = ParseNullTime(graceNS); err != nil {
		return nil, err
	}
	if st.PausedUntil, err = ParseNullTime(pausedNS); err != nil {
		return nil, err
	}
	if st.LastSeenAt, err = ParseNullTime(lastSeenNS); err != nil {
		return nil, err
	}
	if st.LastStateChangeAt, err = ParseTime(lastChangeStr); err != nil {
		return nil, err
	}
	st.LastExitInfo = parseLastExitInfo(exitInfoNS)
	if openInterruptNS.Valid {
		st.OpenInterruptionID = openInterruptNS.String
	}
	return &st, nil
}

func (s *SQLiteStore) UpdatePresenceState(ctx context.Context, st DevicePresenceState) error {
	var exitInfoNS sql.NullString
	if st.LastExitInfo != nil {
		b, err := json.Marshal(st.LastExitInfo)
		if err != nil {
			return err
		}
		exitInfoNS = sql.NullString{String: string(b), Valid: true}
	}
	var openInterruptNS sql.NullString
	if st.OpenInterruptionID != "" {
		openInterruptNS = sql.NullString{String: st.OpenInterruptionID, Valid: true}
	}
	lastChange := st.LastStateChangeAt
	if lastChange.IsZero() {
		lastChange = time.Now().UTC()
	}

	res, err := s.db.ExecContext(ctx, `
		UPDATE device_presence_state
		SET presence_state = ?, active_conn_id = ?, last_state_seq = ?,
		    standby_since = ?, grace_started_at = ?, paused_until = ?, pause_reason = ?,
		    last_seen_at = ?, last_state_change_at = ?, last_exit_info_json = ?, open_interruption_id = ?
		WHERE device_id = ?`,
		string(st.PresenceState), st.ActiveConnID, st.LastStateSeq,
		FormatNullTime(st.StandbySince), FormatNullTime(st.GraceStartedAt),
		FormatNullTime(st.PausedUntil), st.PauseReason,
		FormatNullTime(st.LastSeenAt), FormatTime(lastChange),
		exitInfoNS, openInterruptNS, st.DeviceID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) CreateInterruptionLog(ctx context.Context, log InterruptionLog) error {
	details := log.Details
	if len(details) == 0 {
		details = json.RawMessage("{}")
	}
	var exitInfoNS sql.NullString
	if log.LastExitInfo != nil {
		b, err := json.Marshal(log.LastExitInfo)
		if err != nil {
			return err
		}
		exitInfoNS = sql.NullString{String: string(b), Valid: true}
	}
	var downtimeNI sql.NullInt64
	if log.DowntimeMs != nil {
		downtimeNI = sql.NullInt64{Int64: *log.DowntimeMs, Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO device_interruption_logs (
			id, device_id, group_id, reason, state_entered,
			started_at, recovered_at, downtime_ms, last_exit_info_json, details_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		log.ID, log.DeviceID, log.GroupID, log.Reason, string(log.StateEntered),
		FormatTime(log.StartedAt), FormatNullTime(log.RecoveredAt),
		downtimeNI, exitInfoNS, string(details),
	)
	return err
}

func (s *SQLiteStore) CloseInterruptionLog(ctx context.Context, interruptionID string, recoveredAt time.Time, downtimeMs int64, exitInfo *protocol.LastExitInfo) error {
	var exitInfoNS sql.NullString
	if exitInfo != nil {
		b, err := json.Marshal(exitInfo)
		if err != nil {
			return err
		}
		exitInfoNS = sql.NullString{String: string(b), Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE device_interruption_logs
		SET recovered_at = ?, downtime_ms = ?, last_exit_info_json = COALESCE(?, last_exit_info_json)
		WHERE id = ? AND recovered_at IS NULL`,
		FormatTime(recoveredAt), downtimeMs, exitInfoNS, interruptionID,
	)
	return err
}

func (s *SQLiteStore) ListDeviceInterruptions(ctx context.Context, deviceID string, limit int) ([]InterruptionLog, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, device_id, group_id, reason, state_entered,
		       started_at, recovered_at, downtime_ms, last_exit_info_json, details_json
		FROM device_interruption_logs
		WHERE device_id = ?
		ORDER BY started_at DESC, rowid DESC
		LIMIT ?`, deviceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]InterruptionLog, 0)
	for rows.Next() {
		var (
			rec        InterruptionLog
			stateStr   string
			startedStr string
			recNS      sql.NullString
			downNI     sql.NullInt64
			exitNS     sql.NullString
			detailsStr string
		)
		if err := rows.Scan(
			&rec.ID, &rec.DeviceID, &rec.GroupID, &rec.Reason, &stateStr,
			&startedStr, &recNS, &downNI, &exitNS, &detailsStr,
		); err != nil {
			return nil, err
		}
		rec.StateEntered = protocol.PresenceState(stateStr)
		if rec.StartedAt, err = ParseTime(startedStr); err != nil {
			return nil, err
		}
		if rec.RecoveredAt, err = ParseNullTime(recNS); err != nil {
			return nil, err
		}
		if downNI.Valid {
			v := downNI.Int64
			rec.DowntimeMs = &v
		}
		rec.LastExitInfo = parseLastExitInfo(exitNS)
		if strings.TrimSpace(detailsStr) != "" {
			rec.Details = json.RawMessage(detailsStr)
		} else {
			rec.Details = json.RawMessage("{}")
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func parseStringSlice(raw string) []string {
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

func parseDevicePermissions(raw string) protocol.DevicePermissions {
	perms := protocol.DefaultDevicePermissions()
	_ = json.Unmarshal([]byte(raw), &perms)
	return perms
}

func parseLastExitInfo(ns sql.NullString) *protocol.LastExitInfo {
	if !ns.Valid || strings.TrimSpace(ns.String) == "" || strings.TrimSpace(ns.String) == "null" {
		return nil
	}
	var info protocol.LastExitInfo
	if err := json.Unmarshal([]byte(ns.String), &info); err != nil {
		return nil
	}
	return &info
}
