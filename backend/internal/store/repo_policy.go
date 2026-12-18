package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

func (s *SQLiteStore) GetPolicyBundle(ctx context.Context, deviceID string, now time.Time) (protocol.PolicyBundle, error) {
	bundle, _, err := loadPolicyBundleExec(ctx, s.db, deviceID, now.UTC())
	return bundle, err
}

// loadPolicyBundleExec loads a device's PolicyBundle and stored hash using q (safe inside *sql.Tx or *sql.DB).
func loadPolicyBundleExec(ctx context.Context, q sqlExecer, deviceID string, now time.Time) (protocol.PolicyBundle, string, error) {
	var (
		groupID       string
		policyVersion int64
		storedHash    string
		updatedStr    string
		pinHashNS     sql.NullString
	)
	err := q.QueryRowContext(ctx, `
		SELECT d.group_id, pd.policy_version, pd.policy_hash, pd.updated_at, g.protection_pin_hash
		FROM devices d
		JOIN policy_documents pd ON pd.device_id = d.id
		JOIN guard_groups g ON g.id = d.group_id
		WHERE d.id = ?`, deviceID,
	).Scan(&groupID, &policyVersion, &storedHash, &updatedStr, &pinHashNS)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return protocol.PolicyBundle{}, "", ErrNotFound
		}
		return protocol.PolicyBundle{}, "", err
	}
	updatedAt, err := ParseTime(updatedStr)
	if err != nil {
		return protocol.PolicyBundle{}, "", err
	}

	rules, err := listPolicyRulesExec(ctx, q, deviceID)
	if err != nil {
		return protocol.PolicyBundle{}, "", err
	}
	grants, err := listActiveGrantsExec(ctx, q, deviceID, now)
	if err != nil {
		return protocol.PolicyBundle{}, "", err
	}
	extConfigs, err := listExtensionConfigsExec(ctx, q, deviceID)
	if err != nil {
		return protocol.PolicyBundle{}, "", err
	}

	bundle := protocol.PolicyBundle{
		DeviceID:         deviceID,
		PolicyVersion:    policyVersion,
		UpdatedAt:        updatedAt,
		Rules:            rules,
		ActiveGrants:     grants,
		ExtensionConfigs: extConfigs,
	}
	if pinHashNS.Valid {
		bundle.GuardianPinHash = pinHashNS.String
	}
	computedHash, err := protocol.ComputePolicyHash(bundle)
	if err != nil {
		return protocol.PolicyBundle{}, "", err
	}
	bundle.PolicyHash = computedHash
	return bundle, storedHash, nil
}

func listPolicyRulesExec(ctx context.Context, q sqlExecer, deviceID string) ([]protocol.PolicyRule, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, module_id, rule_type, schema_version, enabled, priority, payload_json, created_at, updated_at
		FROM policy_rules
		WHERE device_id = ?
		ORDER BY id ASC`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	rules := make([]protocol.PolicyRule, 0)
	for rows.Next() {
		var (
			r          PolicyRuleRecord
			enabledInt int
			payloadStr string
			createdStr string
			updatedStr string
		)
		if err := rows.Scan(
			&r.ID, &r.ModuleID, &r.RuleType, &r.SchemaVersion,
			&enabledInt, &r.Priority, &payloadStr, &createdStr, &updatedStr,
		); err != nil {
			return nil, err
		}
		r.DeviceID = deviceID
		r.Enabled = enabledInt == 1
		r.Payload = json.RawMessage(payloadStr)
		if r.CreatedAt, err = ParseTime(createdStr); err != nil {
			return nil, err
		}
		if r.UpdatedAt, err = ParseTime(updatedStr); err != nil {
			return nil, err
		}
		rules = append(rules, r.ToProtocol())
	}
	return rules, rows.Err()
}

func listActiveGrantsExec(ctx context.Context, q sqlExecer, deviceID string, now time.Time) ([]protocol.TemporaryGrant, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, device_id, module_id, grant_type, duration_sec, override_hard_block,
		       payload_json, COALESCE(created_by, ''), created_at, expires_at
		FROM temporary_grants
		WHERE device_id = ? AND revoked_at IS NULL AND expires_at > ?
		ORDER BY id ASC`, deviceID, FormatTime(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	grants := make([]protocol.TemporaryGrant, 0)
	for rows.Next() {
		var (
			g          TemporaryGrantRecord
			overrideI  int
			payloadStr string
			createdStr string
			expiresStr string
		)
		if err := rows.Scan(
			&g.ID, &g.DeviceID, &g.ModuleID, &g.GrantType, &g.DurationSec,
			&overrideI, &payloadStr, &g.CreatedBy, &createdStr, &expiresStr,
		); err != nil {
			return nil, err
		}
		g.OverrideHardBlock = overrideI == 1
		g.Payload = json.RawMessage(payloadStr)
		if g.CreatedAt, err = ParseTime(createdStr); err != nil {
			return nil, err
		}
		if g.ExpiresAt, err = ParseTime(expiresStr); err != nil {
			return nil, err
		}
		grants = append(grants, g.ToProtocol())
	}
	return grants, rows.Err()
}

func listExtensionConfigsExec(ctx context.Context, q sqlExecer, deviceID string) (map[string]json.RawMessage, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT module_id, config_json
		FROM device_extension_configs
		WHERE device_id = ?
		ORDER BY module_id ASC`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]json.RawMessage)
	for rows.Next() {
		var (
			modID  string
			cfgStr string
		)
		if err := rows.Scan(&modID, &cfgStr); err != nil {
			return nil, err
		}
		out[modID] = json.RawMessage(cfgStr)
	}
	return out, rows.Err()
}

func verifyConcurrency(curBundle protocol.PolicyBundle, storedHash string, check ConcurrencyCheck) error {
	if check.ExpectedVersion != nil && *check.ExpectedVersion != curBundle.PolicyVersion {
		return ErrPolicyVersionConflict
	}
	if check.ExpectedHash != nil {
		want := *check.ExpectedHash
		if want != curBundle.PolicyHash && want != storedHash {
			return ErrPolicyVersionConflict
		}
	}
	return nil
}

func bumpAndPersistPolicyExec(ctx context.Context, tx *sql.Tx, deviceID string, now time.Time) (protocol.PolicyBundle, error) {
	nowUTC := now.UTC()
	nowStr := FormatTime(nowUTC)

	bundle, _, err := loadPolicyBundleExec(ctx, tx, deviceID, nowUTC)
	if err != nil {
		return protocol.PolicyBundle{}, err
	}
	bundle.PolicyVersion++
	bundle.UpdatedAt = nowUTC
	nextHash, err := protocol.ComputePolicyHash(bundle)
	if err != nil {
		return protocol.PolicyBundle{}, err
	}
	bundle.PolicyHash = nextHash

	if _, err := tx.ExecContext(ctx, `
		UPDATE policy_documents
		SET policy_version = ?, policy_hash = ?, updated_at = ?
		WHERE device_id = ?`,
		bundle.PolicyVersion, bundle.PolicyHash, nowStr, deviceID,
	); err != nil {
		return protocol.PolicyBundle{}, err
	}
	return bundle, nil
}

func (s *SQLiteStore) GetPolicyRule(ctx context.Context, deviceID, ruleID string) (*PolicyRuleRecord, error) {
	var (
		r          PolicyRuleRecord
		enabledInt int
		payloadStr string
		createdStr string
		updatedStr string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id, device_id, module_id, rule_type, schema_version, enabled, priority, payload_json, created_at, updated_at
		FROM policy_rules WHERE device_id = ? AND id = ?`, deviceID, ruleID,
	).Scan(
		&r.ID, &r.DeviceID, &r.ModuleID, &r.RuleType, &r.SchemaVersion,
		&enabledInt, &r.Priority, &payloadStr, &createdStr, &updatedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.Enabled = enabledInt == 1
	r.Payload = json.RawMessage(payloadStr)
	if r.CreatedAt, err = ParseTime(createdStr); err != nil {
		return nil, err
	}
	if r.UpdatedAt, err = ParseTime(updatedStr); err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *SQLiteStore) CreatePolicyRule(ctx context.Context, rule PolicyRuleRecord, check ConcurrencyCheck, conflictFn RuleConflictCheckFunc, now time.Time) (PolicyRuleRecord, protocol.PolicyBundle, error) {
	nowUTC := now.UTC()
	nowStr := FormatTime(nowUTC)
	rule.CreatedAt = nowUTC
	rule.UpdatedAt = nowUTC
	enabledInt := 0
	if rule.Enabled {
		enabledInt = 1
	}

	var updatedBundle protocol.PolicyBundle
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		curBundle, storedHash, err := loadPolicyBundleExec(ctx, tx, rule.DeviceID, nowUTC)
		if err != nil {
			return err
		}
		if err := verifyConcurrency(curBundle, storedHash, check); err != nil {
			return err
		}
		if conflictFn != nil {
			if err := conflictFn(curBundle.Rules); err != nil {
				return err
			}
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO policy_rules (id, device_id, module_id, rule_type, schema_version, enabled, priority, payload_json, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rule.ID, rule.DeviceID, rule.ModuleID, rule.RuleType, rule.SchemaVersion,
			enabledInt, rule.Priority, string(rule.Payload), nowStr, nowStr,
		); err != nil {
			return err
		}
		updatedBundle, err = bumpAndPersistPolicyExec(ctx, tx, rule.DeviceID, nowUTC)
		return err
	})
	if err != nil {
		return PolicyRuleRecord{}, protocol.PolicyBundle{}, err
	}
	return rule, updatedBundle, nil
}

func (s *SQLiteStore) UpdatePolicyRule(ctx context.Context, rule PolicyRuleRecord, check ConcurrencyCheck, conflictFn RuleConflictCheckFunc, now time.Time) (PolicyRuleRecord, protocol.PolicyBundle, error) {
	nowUTC := now.UTC()
	nowStr := FormatTime(nowUTC)
	rule.UpdatedAt = nowUTC
	enabledInt := 0
	if rule.Enabled {
		enabledInt = 1
	}

	var (
		outRule       PolicyRuleRecord
		updatedBundle protocol.PolicyBundle
	)
	err := s.withTx(ctx, func(tx *sql.Tx) error {
		curBundle, storedHash, err := loadPolicyBundleExec(ctx, tx, rule.DeviceID, nowUTC)
		if err != nil {
			return err
		}
		if err := verifyConcurrency(curBundle, storedHash, check); err != nil {
			return err
		}

		// Verify target rule exists and construct slice of OTHER rules for conflict checking.
		var (
			found      bool
			createdAt  time.Time
			otherRules = make([]protocol.PolicyRule, 0, len(curBundle.Rules))
		)
		for _, r := range curBundle.Rules {
			if r.CanonicalID() == rule.ID {
				found = true
				createdAt = r.CreatedAt
				continue
			}
			otherRules = append(otherRules, r)
		}
		if !found {
			return ErrNotFound
		}
		if conflictFn != nil {
			if err := conflictFn(otherRules); err != nil {
				return err
			}
		}

		res, err := tx.ExecContext(ctx, `
			UPDATE policy_rules
			SET module_id = ?, rule_type = ?, schema_version = ?, enabled = ?, priority = ?, payload_json = ?, updated_at = ?
			WHERE device_id = ? AND id = ?`,
			rule.ModuleID, rule.RuleType, rule.SchemaVersion, enabledInt, rule.Priority, string(rule.Payload), nowStr,
			rule.DeviceID, rule.ID,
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
		rule.CreatedAt = createdAt
		outRule = rule
		updatedBundle, err = bumpAndPersistPolicyExec(ctx, tx, rule.DeviceID, nowUTC)
		return err
	})
	if err != nil {
		return PolicyRuleRecord{}, protocol.PolicyBundle{}, err
	}
	return outRule, updatedBundle, nil
}

func (s *SQLiteStore) DeletePolicyRule(ctx context.Context, deviceID, ruleID string, check ConcurrencyCheck, now time.Time) (protocol.PolicyBundle, error) {
	nowUTC := now.UTC()
	var updatedBundle protocol.PolicyBundle

	err := s.withTx(ctx, func(tx *sql.Tx) error {
		curBundle, storedHash, err := loadPolicyBundleExec(ctx, tx, deviceID, nowUTC)
		if err != nil {
			return err
		}
		if err := verifyConcurrency(curBundle, storedHash, check); err != nil {
			return err
		}

		res, err := tx.ExecContext(ctx, `DELETE FROM policy_rules WHERE device_id = ? AND id = ?`, deviceID, ruleID)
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
		updatedBundle, err = bumpAndPersistPolicyExec(ctx, tx, deviceID, nowUTC)
		return err
	})
	if err != nil {
		return protocol.PolicyBundle{}, err
	}
	return updatedBundle, nil
}

func (s *SQLiteStore) UpsertDeviceExtensionConfig(ctx context.Context, deviceID, moduleID string, cfg json.RawMessage, check ConcurrencyCheck, now time.Time) (protocol.PolicyBundle, error) {
	nowUTC := now.UTC()
	nowStr := FormatTime(nowUTC)
	var updatedBundle protocol.PolicyBundle

	err := s.withTx(ctx, func(tx *sql.Tx) error {
		curBundle, storedHash, err := loadPolicyBundleExec(ctx, tx, deviceID, nowUTC)
		if err != nil {
			return err
		}
		if err := verifyConcurrency(curBundle, storedHash, check); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_extension_configs (device_id, module_id, config_json, updated_at)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(device_id, module_id) DO UPDATE SET config_json = excluded.config_json, updated_at = excluded.updated_at`,
			deviceID, moduleID, string(cfg), nowStr,
		); err != nil {
			return err
		}
		updatedBundle, err = bumpAndPersistPolicyExec(ctx, tx, deviceID, nowUTC)
		return err
	})
	if err != nil {
		return protocol.PolicyBundle{}, err
	}
	return updatedBundle, nil
}

func (s *SQLiteStore) CreateTemporaryGrant(ctx context.Context, grant TemporaryGrantRecord, now time.Time) (TemporaryGrantRecord, protocol.PolicyBundle, error) {
	nowUTC := now.UTC()
	grant.CreatedAt = nowUTC
	overrideInt := 0
	if grant.OverrideHardBlock {
		overrideInt = 1
	}
	var createdByNS sql.NullString
	if grant.CreatedBy != "" {
		createdByNS = sql.NullString{String: grant.CreatedBy, Valid: true}
	}
	var updatedBundle protocol.PolicyBundle

	err := s.withTx(ctx, func(tx *sql.Tx) error {
		// Verify device exists first
		if _, err := getDeviceByIDExec(ctx, tx, grant.DeviceID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO temporary_grants (
				id, device_id, module_id, grant_type, duration_sec, override_hard_block,
				payload_json, created_by, created_at, expires_at, revoked_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
			grant.ID, grant.DeviceID, grant.ModuleID, grant.GrantType, grant.DurationSec,
			overrideInt, string(grant.Payload), createdByNS, FormatTime(grant.CreatedAt), FormatTime(grant.ExpiresAt),
		); err != nil {
			return err
		}
		var err error
		updatedBundle, err = bumpAndPersistPolicyExec(ctx, tx, grant.DeviceID, nowUTC)
		return err
	})
	if err != nil {
		return TemporaryGrantRecord{}, protocol.PolicyBundle{}, err
	}
	return grant, updatedBundle, nil
}

func (s *SQLiteStore) DeleteTemporaryGrant(ctx context.Context, deviceID, grantID string, now time.Time) (protocol.PolicyBundle, error) {
	nowUTC := now.UTC()
	nowStr := FormatTime(nowUTC)
	var updatedBundle protocol.PolicyBundle

	err := s.withTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE temporary_grants SET revoked_at = ?
			WHERE device_id = ? AND id = ? AND revoked_at IS NULL`,
			nowStr, deviceID, grantID,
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
		updatedBundle, err = bumpAndPersistPolicyExec(ctx, tx, deviceID, nowUTC)
		return err
	})
	if err != nil {
		return protocol.PolicyBundle{}, err
	}
	return updatedBundle, nil
}

func (s *SQLiteStore) MarkPolicySynced(ctx context.Context, deviceID string, version int64, syncedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE policy_documents
		SET last_synced_version = CASE WHEN ? > last_synced_version THEN ? ELSE last_synced_version END,
		    last_synced_at = ?
		WHERE device_id = ?`,
		version, version, FormatTime(syncedAt), deviceID,
	)
	return err
}

func (s *SQLiteStore) BumpGroupDevicePolicies(ctx context.Context, groupID string, now time.Time) ([]protocol.PolicyBundle, error) {
	nowUTC := now.UTC()
	var bundles []protocol.PolicyBundle

	err := s.withTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT id FROM devices WHERE group_id = ? AND revoked_at IS NULL`, groupID)
		if err != nil {
			return err
		}
		deviceIDs := make([]string, 0)
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			deviceIDs = append(deviceIDs, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()

		bundles = make([]protocol.PolicyBundle, 0, len(deviceIDs))
		for _, devID := range deviceIDs {
			b, err := bumpAndPersistPolicyExec(ctx, tx, devID, nowUTC)
			if err != nil {
				return err
			}
			bundles = append(bundles, b)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return bundles, nil
}
