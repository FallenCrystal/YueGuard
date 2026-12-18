-- 1. Schema migrations ledger (bootstrapped by runner as well)
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

-- 2. Guardian / Admin user accounts
CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    display_name  TEXT NOT NULL,
    is_admin      INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

-- 3. Rotating refresh tokens (hashed at rest; family_id enables reuse revocation)
CREATE TABLE IF NOT EXISTS refresh_tokens (
    id             TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash     TEXT NOT NULL UNIQUE,
    family_id      TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    revoked_at     TEXT,
    replaced_by_id TEXT,
    created_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id   ON refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family_id ON refresh_tokens(family_id);

-- 4. Guard Groups (multi-tenant isolation boundary + Guardian Protection PIN)
CREATE TABLE IF NOT EXISTS guard_groups (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    owner_user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    protection_pin_hash TEXT,
    pin_updated_at      TEXT,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

-- 5. Group Memberships (OWNER / GUARDIAN)
CREATE TABLE IF NOT EXISTS group_members (
    group_id  TEXT NOT NULL REFERENCES guard_groups(id) ON DELETE CASCADE,
    user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role      TEXT NOT NULL CHECK (role IN ('OWNER', 'GUARDIAN')),
    joined_at TEXT NOT NULL,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_group_members_user_id ON group_members(user_id);

-- 6. Paired Devices (device_token stored SHA-256 hashed; PIN lockout persisted atomically)
CREATE TABLE IF NOT EXISTS devices (
    id                    TEXT PRIMARY KEY,
    group_id              TEXT NOT NULL REFERENCES guard_groups(id) ON DELETE CASCADE,
    name                  TEXT NOT NULL,
    platform              TEXT NOT NULL CHECK (length(trim(platform)) > 0),
    app_version           TEXT NOT NULL DEFAULT '',
    device_token_hash     TEXT NOT NULL UNIQUE,
    offline_unlock_secret TEXT NOT NULL,
    capabilities_json     TEXT NOT NULL DEFAULT '[]',
    timezone_offset_min   INTEGER NOT NULL DEFAULT 0,
    permissions_json      TEXT NOT NULL DEFAULT '{"usage_stats":true,"overlay":true,"accessibility":true}',
    pin_failed_attempts   INTEGER NOT NULL DEFAULT 0,
    pin_lockout_level     INTEGER NOT NULL DEFAULT 0,
    pin_locked_until      TEXT,
    revoked_at            TEXT,
    created_at            TEXT NOT NULL,
    updated_at            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_devices_group_id ON devices(group_id);

-- 7. Single-use TTL Pairing Tokens
CREATE TABLE IF NOT EXISTS pairing_tokens (
    id             TEXT PRIMARY KEY,
    group_id       TEXT NOT NULL REFERENCES guard_groups(id) ON DELETE CASCADE,
    code           TEXT NOT NULL UNIQUE,
    label          TEXT NOT NULL DEFAULT '',
    created_by     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at     TEXT NOT NULL,
    used_at        TEXT,
    used_device_id TEXT REFERENCES devices(id) ON DELETE SET NULL,
    created_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pairing_tokens_group_id   ON pairing_tokens(group_id);
CREATE INDEX IF NOT EXISTS idx_pairing_tokens_expires_at ON pairing_tokens(expires_at);

-- 8. 8-State Device Presence FSM State + connection_id Fencing
CREATE TABLE IF NOT EXISTS device_presence_state (
    device_id            TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    presence_state       TEXT NOT NULL CHECK (presence_state IN (
                             'UNPAIRED', 'ACTIVE', 'STANDBY', 'DISCONNECT_GRACE',
                             'INTERRUPTED_KILLED', 'OFFLINE_TIMEOUT',
                             'PERMISSION_REVOKED', 'PAUSED'
                         )),
    active_conn_id       TEXT NOT NULL DEFAULT '',
    last_state_seq       INTEGER NOT NULL DEFAULT 0,
    standby_since        TEXT,
    grace_started_at     TEXT,
    paused_until         TEXT,
    pause_reason         TEXT NOT NULL DEFAULT '',
    last_seen_at         TEXT,
    last_state_change_at TEXT NOT NULL,
    last_exit_info_json  TEXT,
    open_interruption_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_device_presence_state_state ON device_presence_state(presence_state);

-- 9. Persistent Interruption & Kill Audit Log
CREATE TABLE IF NOT EXISTS device_interruption_logs (
    id                  TEXT PRIMARY KEY,
    device_id           TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    group_id            TEXT NOT NULL REFERENCES guard_groups(id) ON DELETE CASCADE,
    reason              TEXT NOT NULL,
    state_entered       TEXT NOT NULL CHECK (state_entered IN (
                            'INTERRUPTED_KILLED', 'OFFLINE_TIMEOUT', 'PERMISSION_REVOKED'
                        )),
    started_at          TEXT NOT NULL,
    recovered_at        TEXT,
    downtime_ms         INTEGER,
    last_exit_info_json TEXT,
    details_json        TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_interruption_logs_device_started ON device_interruption_logs(device_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_interruption_logs_group_started  ON device_interruption_logs(group_id, started_at DESC);

-- 10. Versioned Policy Document Metadata (ETag / Optimistic Concurrency anchor)
CREATE TABLE IF NOT EXISTS policy_documents (
    device_id           TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    policy_version      INTEGER NOT NULL DEFAULT 1,
    policy_hash         TEXT NOT NULL,
    last_synced_version INTEGER NOT NULL DEFAULT 0,
    last_synced_at      TEXT,
    updated_at          TEXT NOT NULL
);

-- 11. Generic Module-Agnostic Policy Rules
CREATE TABLE IF NOT EXISTS policy_rules (
    id             TEXT PRIMARY KEY,
    device_id      TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    module_id      TEXT NOT NULL,
    rule_type      TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1,
    enabled        INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    priority       INTEGER NOT NULL DEFAULT 100,
    payload_json   TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_policy_rules_device_module ON policy_rules(device_id, module_id, rule_type);

-- 12. Temporary Unlock / Bonus-Time Grants
CREATE TABLE IF NOT EXISTS temporary_grants (
    id                  TEXT PRIMARY KEY,
    device_id           TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    module_id           TEXT NOT NULL,
    grant_type          TEXT NOT NULL,
    duration_sec        INTEGER NOT NULL CHECK (duration_sec > 0),
    override_hard_block INTEGER NOT NULL DEFAULT 0 CHECK (override_hard_block IN (0, 1)),
    payload_json        TEXT NOT NULL DEFAULT '{}',
    created_by          TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at          TEXT NOT NULL,
    expires_at          TEXT NOT NULL,
    revoked_at          TEXT
);
CREATE INDEX IF NOT EXISTS idx_temporary_grants_device_active ON temporary_grants(device_id, revoked_at, expires_at);

-- 13. Real-Time & Audited Alerts (Tenant-scoped + Global Admin Audit Source)
CREATE TABLE IF NOT EXISTS alerts (
    id              TEXT PRIMARY KEY,
    group_id        TEXT NOT NULL REFERENCES guard_groups(id) ON DELETE CASCADE,
    device_id       TEXT REFERENCES devices(id) ON DELETE CASCADE,
    module_id       TEXT NOT NULL,
    alert_type      TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    title           TEXT NOT NULL,
    message         TEXT NOT NULL,
    payload_json    TEXT NOT NULL DEFAULT '{}',
    occurred_at     TEXT NOT NULL,
    acknowledged_at TEXT,
    acknowledged_by TEXT REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_group_occurred  ON alerts(group_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_group_unack     ON alerts(group_id, acknowledged_at);
CREATE INDEX IF NOT EXISTS idx_alerts_device_occurred ON alerts(device_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_occurred        ON alerts(occurred_at DESC);

-- 14. Idempotent Telemetry Event Deduplication Log
CREATE TABLE IF NOT EXISTS telemetry_dedup_log (
    device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    event_id    TEXT NOT NULL,
    batch_id    TEXT NOT NULL DEFAULT '',
    module_id   TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (device_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_telemetry_dedup_received_at ON telemetry_dedup_log(received_at);

-- 15. Dynamic Runtime Extension Modules & Built-in Module Overrides
CREATE TABLE IF NOT EXISTS dynamic_modules (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL,
    version            TEXT NOT NULL,
    description        TEXT NOT NULL DEFAULT '',
    built_in_override  INTEGER NOT NULL DEFAULT 0 CHECK (built_in_override IN (0, 1)),
    enabled            INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    capabilities_json  TEXT NOT NULL DEFAULT '[]',
    config_schema_json TEXT NOT NULL DEFAULT '{"type":"object","properties":{}}',
    event_types_json   TEXT NOT NULL DEFAULT '[]',
    created_by         TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);

-- 16. Per-Device Extension Module Configurations (propagated in PolicyBundle.extension_configs)
CREATE TABLE IF NOT EXISTS device_extension_configs (
    device_id   TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    module_id   TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (device_id, module_id)
);
