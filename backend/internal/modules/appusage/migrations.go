package appusage

import (
	"context"
	"database/sql"
	"fmt"
)

const appUsageDDL = `
-- 1. Per-device installed app inventory + Guardian category override lock
CREATE TABLE IF NOT EXISTS mod_app_usage_apps (
    device_id           TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    package_id          TEXT NOT NULL,
    display_name        TEXT NOT NULL,
    category            TEXT NOT NULL DEFAULT 'other',
    category_overridden INTEGER NOT NULL DEFAULT 0 CHECK (category_overridden IN (0, 1)),
    is_system_app       INTEGER NOT NULL DEFAULT 0 CHECK (is_system_app IN (0, 1)),
    version_name        TEXT NOT NULL DEFAULT '',
    icon_hash           TEXT NOT NULL DEFAULT '',
    updated_at          TEXT NOT NULL,
    PRIMARY KEY (device_id, package_id)
);
CREATE INDEX IF NOT EXISTS idx_mod_app_usage_apps_device_cat
    ON mod_app_usage_apps(device_id, category);

-- 2. Custom App Groups scoped strictly to Guard Group
CREATE TABLE IF NOT EXISTS mod_app_usage_groups (
    id            TEXT PRIMARY KEY,
    group_id      TEXT NOT NULL REFERENCES guard_groups(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    packages_json TEXT NOT NULL DEFAULT '[]',
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    UNIQUE (group_id, name COLLATE NOCASE)
);
CREATE INDEX IF NOT EXISTS idx_mod_app_usage_groups_group_id
    ON mod_app_usage_groups(group_id);

-- 3. Lossless raw foreground usage sessions (monotonic duration_ms, double-idempotent on (device_id, id) & (device_id, event_id))
CREATE TABLE IF NOT EXISTS mod_app_usage_sessions (
    id                  TEXT NOT NULL,
    event_id            TEXT NOT NULL,
    device_id           TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    package_id          TEXT NOT NULL,
    display_name        TEXT NOT NULL DEFAULT '',
    category            TEXT NOT NULL DEFAULT 'other',
    started_at          TEXT NOT NULL,
    ended_at            TEXT NOT NULL,
    duration_ms         INTEGER NOT NULL CHECK (duration_ms > 0),
    timezone_offset_min INTEGER NOT NULL DEFAULT 0,
    termination_reason  TEXT NOT NULL DEFAULT 'app_switched',
    source              TEXT NOT NULL DEFAULT 'realtime_event',
    created_at          TEXT NOT NULL,
    PRIMARY KEY (device_id, id),
    UNIQUE (device_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_mod_app_usage_sessions_device_started
    ON mod_app_usage_sessions(device_id, started_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_mod_app_usage_sessions_device_pkg
    ON mod_app_usage_sessions(device_id, package_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_mod_app_usage_sessions_device_cat
    ON mod_app_usage_sessions(device_id, category, started_at DESC);

-- 4. Local-midnight-split daily rollups with 24-element hourly_ms_json
CREATE TABLE IF NOT EXISTS mod_app_usage_daily_rollups (
    device_id      TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    local_date     TEXT NOT NULL,
    package_id     TEXT NOT NULL,
    display_name   TEXT NOT NULL DEFAULT '',
    category       TEXT NOT NULL DEFAULT 'other',
    duration_ms    INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    launch_count   INTEGER NOT NULL DEFAULT 0 CHECK (launch_count >= 0),
    hourly_ms_json TEXT NOT NULL DEFAULT '[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]',
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (device_id, local_date, package_id)
);
CREATE INDEX IF NOT EXISTS idx_mod_app_usage_rollups_device_date
    ON mod_app_usage_daily_rollups(device_id, local_date);

-- 5. Extra-time unlock requests with TTL & atomic resolution
CREATE TABLE IF NOT EXISTS mod_app_usage_unlock_requests (
    id            TEXT PRIMARY KEY,
    device_id     TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    group_id      TEXT NOT NULL REFERENCES guard_groups(id) ON DELETE CASCADE,
    package_id    TEXT NOT NULL,
    requested_sec INTEGER NOT NULL CHECK (requested_sec > 0),
    reason        TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
    granted_sec   INTEGER,
    grant_id      TEXT,
    note          TEXT NOT NULL DEFAULT '',
    decided_by    TEXT REFERENCES users(id) ON DELETE SET NULL,
    decided_at    TEXT,
    expires_at    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mod_app_usage_unlock_group_status
    ON mod_app_usage_unlock_requests(group_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mod_app_usage_unlock_device_status
    ON mod_app_usage_unlock_requests(device_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_mod_app_usage_unlock_status_expires
    ON mod_app_usage_unlock_requests(status, expires_at);

-- 6. Enforcement & unlock events for interleaved chronological /timeline
CREATE TABLE IF NOT EXISTS mod_app_usage_enforcement_events (
    id           TEXT PRIMARY KEY,
    event_id     TEXT NOT NULL,
    device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    package_id   TEXT NOT NULL DEFAULT '',
    category     TEXT NOT NULL DEFAULT 'other',
    event_type   TEXT NOT NULL,
    rule_id      TEXT NOT NULL DEFAULT '',
    decision     TEXT NOT NULL DEFAULT '',
    reason       TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',
    occurred_at  TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    UNIQUE (device_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_mod_app_usage_enforce_device_occurred
    ON mod_app_usage_enforcement_events(device_id, occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_mod_app_usage_enforce_device_pkg
    ON mod_app_usage_enforcement_events(device_id, package_id, occurred_at DESC);
`

func runMigrations(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("app_usage migrate: db is nil")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("app_usage migrate begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, appUsageDDL); err != nil {
		return fmt.Errorf("app_usage migrate exec ddl: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("app_usage migrate commit: %w", err)
	}
	return nil
}
