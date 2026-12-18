package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

var pinLockoutDurationsSec = [3]int{30, 120, 600}

func (s *SQLiteStore) RegisterUserWithGroup(ctx context.Context, p RegisterParams) (*User, *GuardGroup, *GroupMember, error) {
	var (
		user   *User
		group  *GuardGroup
		member *GroupMember
	)
	now := p.Now.UTC()
	nowStr := FormatTime(now)
	email := strings.ToLower(strings.TrimSpace(p.Email))

	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var userCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&userCount); err != nil {
			return err
		}
		isAdmin := p.ForceAdmin || userCount == 0
		isAdminInt := 0
		if isAdmin {
			isAdminInt = 1
		}

		_, err := tx.ExecContext(ctx, `
			INSERT INTO users (id, email, password_hash, display_name, is_admin, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			p.UserID, email, p.PasswordHash, p.DisplayName, isAdminInt, nowStr, nowStr,
		)
		if err != nil {
			if isUniqueConstraintErr(err) {
				return ErrConflict
			}
			return err
		}

		_, err = tx.ExecContext(ctx, `
			INSERT INTO guard_groups (id, name, owner_user_id, protection_pin_hash, pin_updated_at, created_at, updated_at)
			VALUES (?, ?, ?, NULL, NULL, ?, ?)`,
			p.GroupID, p.GroupName, p.UserID, nowStr, nowStr,
		)
		if err != nil {
			return err
		}

		_, err = tx.ExecContext(ctx, `
			INSERT INTO group_members (group_id, user_id, role, joined_at)
			VALUES (?, ?, 'OWNER', ?)`,
			p.GroupID, p.UserID, nowStr,
		)
		if err != nil {
			return err
		}

		user = &User{
			ID:           p.UserID,
			Email:        email,
			PasswordHash: p.PasswordHash,
			DisplayName:  p.DisplayName,
			IsAdmin:      isAdmin,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		group = &GuardGroup{
			ID:          p.GroupID,
			Name:        p.GroupName,
			OwnerUserID: p.UserID,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		member = &GroupMember{
			GroupID:  p.GroupID,
			UserID:   p.UserID,
			Role:     "OWNER",
			JoinedAt: now,
		}
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return user, group, member, nil
}

func scanUser(row *sql.Row) (*User, error) {
	var (
		u          User
		isAdminInt int
		createdStr string
		updatedStr string
	)
	if err := row.Scan(&u.ID, &u.Email, &u.PasswordHash, &u.DisplayName, &isAdminInt, &createdStr, &updatedStr); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	u.IsAdmin = isAdminInt == 1
	var err error
	if u.CreatedAt, err = ParseTime(createdStr); err != nil {
		return nil, err
	}
	if u.UpdatedAt, err = ParseTime(updatedStr); err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *SQLiteStore) GetUserByID(ctx context.Context, userID string) (*User, error) {
	return getUserByIDExec(ctx, s.db, userID)
}

func getUserByIDExec(ctx context.Context, q sqlExecer, userID string) (*User, error) {
	row := q.QueryRowContext(ctx, `
		SELECT id, email, password_hash, display_name, is_admin, created_at, updated_at
		FROM users WHERE id = ?`, userID)
	return scanUser(row)
}

func (s *SQLiteStore) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, email, password_hash, display_name, is_admin, created_at, updated_at
		FROM users WHERE email = ? COLLATE NOCASE`, strings.ToLower(strings.TrimSpace(email)))
	return scanUser(row)
}

func (s *SQLiteStore) CreateRefreshToken(ctx context.Context, tok RefreshToken) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, expires_at, revoked_at, replaced_by_id, created_at)
		VALUES (?, ?, ?, ?, ?, NULL, NULL, ?)`,
		tok.ID, tok.UserID, tok.TokenHash, tok.FamilyID, FormatTime(tok.ExpiresAt), FormatTime(tok.CreatedAt),
	)
	return err
}

func (s *SQLiteStore) RotateRefreshToken(ctx context.Context, oldTokenHash string, next RefreshToken, now time.Time) (*User, error) {
	nowUTC := now.UTC()
	nowStr := FormatTime(nowUTC)
	var (
		user          *User
		familyRevoked bool
	)

	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var (
			id         string
			userID     string
			familyID   string
			expiresStr string
			revokedNS  sql.NullString
		)
		err := tx.QueryRowContext(ctx, `
			SELECT id, user_id, family_id, expires_at, revoked_at
			FROM refresh_tokens WHERE token_hash = ?`, oldTokenHash,
		).Scan(&id, &userID, &familyID, &expiresStr, &revokedNS)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		// Reuse of a revoked token invalidates the ENTIRE token family atomically!
		if revokedNS.Valid && revokedNS.String != "" {
			if _, err := tx.ExecContext(ctx, `
				UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, ?)
				WHERE family_id = ?`, nowStr, familyID,
			); err != nil {
				return err
			}
			familyRevoked = true
			return nil
		}

		expiresAt, err := ParseTime(expiresStr)
		if err != nil {
			return err
		}
		if !nowUTC.Before(expiresAt) {
			return ErrRefreshTokenExpired
		}

		next.UserID = userID
		next.FamilyID = familyID

		if _, err := tx.ExecContext(ctx, `
			UPDATE refresh_tokens SET revoked_at = ?, replaced_by_id = ?
			WHERE id = ?`, nowStr, next.ID, id,
		); err != nil {
			return err
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, expires_at, revoked_at, replaced_by_id, created_at)
			VALUES (?, ?, ?, ?, ?, NULL, NULL, ?)`,
			next.ID, next.UserID, next.TokenHash, next.FamilyID, FormatTime(next.ExpiresAt), FormatTime(next.CreatedAt),
		); err != nil {
			return err
		}

		u, err := getUserByIDExec(ctx, tx, userID)
		if err != nil {
			return err
		}
		user = u
		return nil
	})
	if err != nil {
		return nil, err
	}
	if familyRevoked {
		return nil, ErrRefreshTokenRevoked
	}
	return user, nil
}

func (s *SQLiteStore) RevokeRefreshToken(ctx context.Context, tokenHash, userID string, now time.Time) error {
	nowStr := FormatTime(now)
	_, err := s.db.ExecContext(ctx, `
		UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, ?)
		WHERE token_hash = ? AND user_id = ?`, nowStr, tokenHash, userID)
	return err
}

func (s *SQLiteStore) RevokeAllUserRefreshTokens(ctx context.Context, userID string, now time.Time) error {
	nowStr := FormatTime(now)
	_, err := s.db.ExecContext(ctx, `
		UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, ?)
		WHERE user_id = ?`, nowStr, userID)
	return err
}

func scanGroup(row *sql.Row) (*GuardGroup, error) {
	var (
		g          GuardGroup
		pinHashNS  sql.NullString
		pinUpdNS   sql.NullString
		createdStr string
		updatedStr string
	)
	if err := row.Scan(&g.ID, &g.Name, &g.OwnerUserID, &pinHashNS, &pinUpdNS, &createdStr, &updatedStr); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if pinHashNS.Valid {
		g.ProtectionPinHash = pinHashNS.String
	}
	var err error
	if g.PinUpdatedAt, err = ParseNullTime(pinUpdNS); err != nil {
		return nil, err
	}
	if g.CreatedAt, err = ParseTime(createdStr); err != nil {
		return nil, err
	}
	if g.UpdatedAt, err = ParseTime(updatedStr); err != nil {
		return nil, err
	}
	return &g, nil
}

func (s *SQLiteStore) GetGroup(ctx context.Context, groupID string) (*GuardGroup, error) {
	return getGroupExec(ctx, s.db, groupID)
}

func getGroupExec(ctx context.Context, q sqlExecer, groupID string) (*GuardGroup, error) {
	row := q.QueryRowContext(ctx, `
		SELECT id, name, owner_user_id, protection_pin_hash, pin_updated_at, created_at, updated_at
		FROM guard_groups WHERE id = ?`, groupID)
	return scanGroup(row)
}

func (s *SQLiteStore) GetPrimaryGroupForUser(ctx context.Context, userID string) (*GuardGroup, *GroupMember, error) {
	var (
		g          GuardGroup
		m          GroupMember
		pinHashNS  sql.NullString
		pinUpdNS   sql.NullString
		createdStr string
		updatedStr string
		joinedStr  string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT g.id, g.name, g.owner_user_id, g.protection_pin_hash, g.pin_updated_at, g.created_at, g.updated_at,
		       m.group_id, m.user_id, m.role, m.joined_at
		FROM group_members m
		JOIN guard_groups g ON g.id = m.group_id
		WHERE m.user_id = ?
		ORDER BY CASE WHEN m.role = 'OWNER' THEN 0 ELSE 1 END, m.joined_at ASC
		LIMIT 1`, userID,
	).Scan(
		&g.ID, &g.Name, &g.OwnerUserID, &pinHashNS, &pinUpdNS, &createdStr, &updatedStr,
		&m.GroupID, &m.UserID, &m.Role, &joinedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	if pinHashNS.Valid {
		g.ProtectionPinHash = pinHashNS.String
	}
	if g.PinUpdatedAt, err = ParseNullTime(pinUpdNS); err != nil {
		return nil, nil, err
	}
	if g.CreatedAt, err = ParseTime(createdStr); err != nil {
		return nil, nil, err
	}
	if g.UpdatedAt, err = ParseTime(updatedStr); err != nil {
		return nil, nil, err
	}
	if m.JoinedAt, err = ParseTime(joinedStr); err != nil {
		return nil, nil, err
	}
	return &g, &m, nil
}

func (s *SQLiteStore) GetGroupMember(ctx context.Context, groupID, userID string) (*GroupMember, error) {
	var (
		m         GroupMember
		joinedStr string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT group_id, user_id, role, joined_at
		FROM group_members WHERE group_id = ? AND user_id = ?`, groupID, userID,
	).Scan(&m.GroupID, &m.UserID, &m.Role, &joinedStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if m.JoinedAt, err = ParseTime(joinedStr); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *SQLiteStore) ListUserGroupIDs(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT group_id FROM group_members WHERE user_id = ? ORDER BY joined_at ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	ids := make([]string, 0)
	for rows.Next() {
		var gid string
		if err := rows.Scan(&gid); err != nil {
			return nil, err
		}
		ids = append(ids, gid)
	}
	return ids, rows.Err()
}

func (s *SQLiteStore) IsUserAnyGroupOwner(ctx context.Context, userID string) (bool, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM group_members WHERE user_id = ? AND role = 'OWNER'`, userID,
	).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *SQLiteStore) ListGroupMembers(ctx context.Context, groupID string) ([]GroupMemberDetail, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT m.group_id, m.user_id, u.email, u.display_name, m.role, m.joined_at
		FROM group_members m
		JOIN users u ON u.id = m.user_id
		WHERE m.group_id = ?
		ORDER BY CASE WHEN m.role = 'OWNER' THEN 0 ELSE 1 END, m.joined_at ASC`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	members := make([]GroupMemberDetail, 0)
	for rows.Next() {
		var (
			d         GroupMemberDetail
			joinedStr string
		)
		if err := rows.Scan(&d.GroupID, &d.UserID, &d.Email, &d.DisplayName, &d.Role, &joinedStr); err != nil {
			return nil, err
		}
		if d.JoinedAt, err = ParseTime(joinedStr); err != nil {
			return nil, err
		}
		members = append(members, d)
	}
	return members, rows.Err()
}

func (s *SQLiteStore) AddGroupMember(ctx context.Context, groupID, userID, role string, now time.Time) (*GroupMember, error) {
	nowUTC := now.UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO group_members (group_id, user_id, role, joined_at)
		VALUES (?, ?, ?, ?)`, groupID, userID, role, FormatTime(nowUTC))
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return &GroupMember{
		GroupID:  groupID,
		UserID:   userID,
		Role:     role,
		JoinedAt: nowUTC,
	}, nil
}

func (s *SQLiteStore) UpdateGroupProtectionPIN(ctx context.Context, groupID, pinHash string, now time.Time) error {
	nowStr := FormatTime(now)
	res, err := s.db.ExecContext(ctx, `
		UPDATE guard_groups
		SET protection_pin_hash = ?, pin_updated_at = ?, updated_at = ?
		WHERE id = ?`, pinHash, nowStr, nowStr, groupID)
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

func (s *SQLiteStore) GetPINLockState(ctx context.Context, deviceID string, now time.Time) (PINLockState, error) {
	var (
		level    int
		lockedNS sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT pin_lockout_level, pin_locked_until FROM devices WHERE id = ?`, deviceID,
	).Scan(&level, &lockedNS)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PINLockState{}, ErrNotFound
		}
		return PINLockState{}, err
	}
	lockedUntil, err := ParseNullTime(lockedNS)
	if err != nil {
		return PINLockState{}, err
	}
	nowUTC := now.UTC()
	if lockedUntil != nil && nowUTC.Before(*lockedUntil) {
		retrySec := int(math.Ceil(lockedUntil.Sub(nowUTC).Seconds()))
		if retrySec < 1 {
			retrySec = 1
		}
		return PINLockState{
			Locked:        true,
			RetryAfterSec: retrySec,
			LockoutLevel:  level,
		}, nil
	}
	return PINLockState{
		Locked:       false,
		LockoutLevel: level,
	}, nil
}

func (s *SQLiteStore) RecordPINAttempt(ctx context.Context, deviceID string, valid bool, now time.Time) (PINAttemptOutcome, error) {
	nowUTC := now.UTC()
	nowStr := FormatTime(nowUTC)
	var outcome PINAttemptOutcome

	err := s.withTx(ctx, func(tx *sql.Tx) error {
		var (
			failed   int
			level    int
			lockedNS sql.NullString
		)
		err := tx.QueryRowContext(ctx, `
			SELECT pin_failed_attempts, pin_lockout_level, pin_locked_until
			FROM devices WHERE id = ?`, deviceID,
		).Scan(&failed, &level, &lockedNS)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		lockedUntil, err := ParseNullTime(lockedNS)
		if err != nil {
			return err
		}

		// Re-check lockout atomically inside transaction.
		if lockedUntil != nil && nowUTC.Before(*lockedUntil) {
			retrySec := int(math.Ceil(lockedUntil.Sub(nowUTC).Seconds()))
			if retrySec < 1 {
				retrySec = 1
			}
			outcome = PINAttemptOutcome{
				Valid:             false,
				Locked:            true,
				JustLocked:        false,
				RetryAfterSec:     retrySec,
				AttemptsRemaining: 0,
				LockoutLevel:      level,
			}
			return nil
		}

		// Lockout window has elapsed: reset failed counter, retain lockout level for escalation.
		if lockedUntil != nil && !nowUTC.Before(*lockedUntil) {
			failed = 0
			lockedUntil = nil
		}

		if valid {
			if _, err := tx.ExecContext(ctx, `
				UPDATE devices
				SET pin_failed_attempts = 0, pin_lockout_level = 0, pin_locked_until = NULL, updated_at = ?
				WHERE id = ?`, nowStr, deviceID,
			); err != nil {
				return err
			}
			outcome = PINAttemptOutcome{
				Valid:             true,
				Locked:            false,
				AttemptsRemaining: 3,
				LockoutLevel:      0,
			}
			return nil
		}

		// Invalid PIN attempt
		failed++
		if failed < 3 {
			if _, err := tx.ExecContext(ctx, `
				UPDATE devices
				SET pin_failed_attempts = ?, pin_locked_until = NULL, updated_at = ?
				WHERE id = ?`, failed, nowStr, deviceID,
			); err != nil {
				return err
			}
			outcome = PINAttemptOutcome{
				Valid:             false,
				Locked:            false,
				AttemptsRemaining: 3 - failed,
				LockoutLevel:      level,
			}
			return nil
		}

		// 3rd consecutive failure -> trigger / escalate exponential lockout (30s -> 120s -> 600s)
		level++
		if level > len(pinLockoutDurationsSec) {
			level = len(pinLockoutDurationsSec)
		}
		lockSec := pinLockoutDurationsSec[level-1]
		until := nowUTC.Add(time.Duration(lockSec) * time.Second)
		if _, err := tx.ExecContext(ctx, `
			UPDATE devices
			SET pin_failed_attempts = ?, pin_lockout_level = ?, pin_locked_until = ?, updated_at = ?
			WHERE id = ?`, failed, level, FormatTime(until), nowStr, deviceID,
		); err != nil {
			return fmt.Errorf("persist pin lockout: %w", err)
		}
		outcome = PINAttemptOutcome{
			Valid:             false,
			Locked:            true,
			JustLocked:        true,
			RetryAfterSec:     lockSec,
			AttemptsRemaining: 0,
			LockoutLevel:      level,
		}
		return nil
	})
	if err != nil {
		return PINAttemptOutcome{}, err
	}
	return outcome, nil
}
