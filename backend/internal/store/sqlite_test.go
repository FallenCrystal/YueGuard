package store

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

func TestSQLiteOpenMigrateWALAndModuleHook(t *testing.T) {
	ctx := context.Background()
	dbFile := filepath.Join(t.TempDir(), "nested", "yueguard.db")
	st, err := OpenSQLite(ctx, dbFile)
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer st.Close()

	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("first Migrate failed: %v", err)
	}
	// Running Migrate twice must be idempotent.
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate failed: %v", err)
	}

	var journalMode string
	if err := st.DB().QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("expected journal_mode=wal, got %q", journalMode)
	}

	var fk int
	if err := st.DB().QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil {
		t.Fatalf("PRAGMA foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", fk)
	}

	// Verify all 16 core tables exist.
	tables := []string{
		"schema_migrations", "users", "refresh_tokens", "guard_groups", "group_members",
		"devices", "pairing_tokens", "device_presence_state", "device_interruption_logs",
		"policy_documents", "policy_rules", "temporary_grants", "alerts",
		"telemetry_dedup_log", "dynamic_modules", "device_extension_configs",
	}
	for _, tbl := range tables {
		var name string
		err := st.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&name)
		if err != nil || name != tbl {
			t.Fatalf("expected core table %q to exist, err=%v", tbl, err)
		}
	}

	// Verify M2 GuardModule.Migrate(ctx, db) seam works without editing store.
	if _, err := st.DB().ExecContext(ctx, `CREATE TABLE IF NOT EXISTS mod_test_items (id TEXT PRIMARY KEY, val TEXT NOT NULL)`); err != nil {
		t.Fatalf("module custom table creation failed: %v", err)
	}
}

func TestFixedWidthTimeFormatLexicographicalOrder(t *testing.T) {
	t1 := time.Date(2026, 12, 18, 8, 42, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 18, 8, 42, 0, 900_000_000, time.UTC)
	s1 := FormatTime(t1)
	s2 := FormatTime(t2)
	if len(s1) != 27 || len(s2) != 27 {
		t.Fatalf("expected 27-char timestamps, got %q (%d) and %q (%d)", s1, len(s1), s2, len(s2))
	}
	if !(s1 < s2) {
		t.Fatalf("expected %q < %q lexicographically", s1, s2)
	}
	p1, err := ParseTime(s1)
	if err != nil || !p1.Equal(t1) {
		t.Fatalf("ParseTime round-trip mismatch: %v, err=%v", p1, err)
	}
}

func TestSQLiteConcurrentWritesRaceFree(t *testing.T) {
	ctx := context.Background()
	st, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "concurrent.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	now := time.Now().UTC()
	u, g, _, err := st.RegisterUserWithGroup(ctx, RegisterParams{
		UserID: "usr_1", Email: "owner@example.com", PasswordHash: "hash",
		DisplayName: "Owner", GroupID: "grp_1", GroupName: "Family", Now: now,
	})
	if err != nil || !u.IsAdmin {
		t.Fatalf("first user register failed or not admin: u=%+v err=%v", u, err)
	}

	if err := st.CreatePairingToken(ctx, PairingToken{
		ID: "ptk_1", GroupID: g.ID, Code: "YUE-ABCD-EF", CreatedBy: u.ID,
		ExpiresAt: now.Add(10 * time.Minute), CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePairingToken: %v", err)
	}
	dev, _, err := st.RedeemPairingToken(ctx, RedeemPairingParams{
		Code: "YUE-ABCD-EF", DeviceID: "dev_1", DeviceName: "Phone", Platform: "android",
		AppVersion: "1.0.0", DeviceTokenHash: "tokhash_1", OfflineUnlockSecret: "secret_1", Now: now,
	})
	if err != nil {
		t.Fatalf("RedeemPairingToken: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, err := st.TryRecordTelemetryEvent(ctx, dev.ID, fmt.Sprintf("evt_%d", idx), "b1", "core", "ping", now); err != nil {
				errs <- err
			}
			if _, _, err := st.CreatePolicyRule(ctx, PolicyRuleRecord{
				ID:            "rul_" + uuid.NewString(),
				DeviceID:      dev.ID,
				ModuleID:      "custom_mod",
				RuleType:      "limit",
				SchemaVersion: 1,
				Enabled:       true,
				Priority:      100,
				Payload:       json.RawMessage(`{"max":10}`),
			}, ConcurrencyCheck{}, nil, now); err != nil {
				errs <- err
			}
			if err := st.CreateAlert(ctx, protocol.AlertEnvelope{
				ID:         "alt_" + uuid.NewString(),
				AlertID:    "alt_" + uuid.NewString(),
				GroupID:    g.ID,
				DeviceID:   dev.ID,
				ModuleID:   "core",
				AlertType:  "test.concurrent",
				Severity:   protocol.SeverityInfo,
				Title:      "Test",
				Message:    "Concurrent",
				OccurredAt: now,
			}); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent write error: %v", err)
	}

	bundle, err := st.GetPolicyBundle(ctx, dev.ID, now)
	if err != nil {
		t.Fatalf("GetPolicyBundle: %v", err)
	}
	if bundle.PolicyVersion != 17 || len(bundle.Rules) != 16 {
		t.Fatalf("expected version=17 and 16 rules, got version=%d rules=%d", bundle.PolicyVersion, len(bundle.Rules))
	}
}
