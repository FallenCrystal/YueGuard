package appusage

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/fallencrystal/yueguard/internal/modules/appusage/eval"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

// InstalledApp represents an installed app reported for a device.
type InstalledApp struct {
	DeviceID           string    `json:"device_id,omitempty"`
	PackageID          string    `json:"package_id"`
	DisplayName        string    `json:"display_name"`
	Category           string    `json:"category"`
	CategoryOverridden bool      `json:"category_overridden,omitempty"`
	IsSystemApp        bool      `json:"is_system_app"`
	VersionName        string    `json:"version_name"`
	IconHash           string    `json:"icon_hash,omitempty"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// AppGroup is a custom Guardian-managed package group scoped to a Guard Group.
type AppGroup struct {
	ID        string    `json:"id"`
	GroupID   string    `json:"group_id"`
	Name      string    `json:"name"`
	Packages  []string  `json:"packages"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// UnlockRequest represents a Guarded device's extra-time unlock request.
type UnlockRequest struct {
	ID           string     `json:"id"`
	DeviceID     string     `json:"device_id"`
	GroupID      string     `json:"group_id"`
	PackageID    string     `json:"package_id"`
	RequestedSec int        `json:"requested_sec"`
	Reason       string     `json:"reason"`
	Status       string     `json:"status"`
	GrantedSec   *int       `json:"granted_sec"`
	GrantID      *string    `json:"grant_id"`
	Note         string     `json:"note"`
	DecidedBy    *string    `json:"decided_by"`
	DecidedAt    *time.Time `json:"decided_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// DailyBreakdownItem represents total device usage on a single local calendar day.
type DailyBreakdownItem struct {
	Date       string `json:"date"`
	DurationMs int64  `json:"duration_ms"`
}

// AppUsageSummaryItem aggregates usage for one package over a summary period.
type AppUsageSummaryItem struct {
	PackageID      string  `json:"package_id"`
	DisplayName    string  `json:"display_name"`
	Category       string  `json:"category"`
	DurationMs     int64   `json:"duration_ms"`
	LaunchCount    int64   `json:"launch_count"`
	DailyLimitSec  *int64  `json:"daily_limit_sec"`
	DailyLimitMode string  `json:"daily_limit_mode,omitempty"`
	UtilizationPct float64 `json:"utilization_pct"`
}

// CategoryUsageSummaryItem aggregates usage for one category over a summary period.
type CategoryUsageSummaryItem struct {
	Category   string  `json:"category"`
	DurationMs int64   `json:"duration_ms"`
	SharePct   float64 `json:"share_pct"`
}

// UsageSummaryResponse is returned by GET /api/v1/modules/app_usage/devices/{id}/summary.
type UsageSummaryResponse struct {
	Period                string                     `json:"period"`
	Date                  string                     `json:"date"`
	StartDate             string                     `json:"start_date"`
	EndDate               string                     `json:"end_date"`
	TotalDurationMs       int64                      `json:"total_duration_ms"`
	PriorPeriodDurationMs int64                      `json:"prior_period_duration_ms"`
	DeltaMs               int64                      `json:"delta_ms"`
	DailyAverageMs        int64                      `json:"daily_average_ms"`
	HourlyMs              []int64                    `json:"hourly_ms"`
	DailyBreakdown        []DailyBreakdownItem       `json:"daily_breakdown"`
	ByApp                 []AppUsageSummaryItem      `json:"by_app"`
	ByCategory            []CategoryUsageSummaryItem `json:"by_category"`
}

// TimelineItem represents either a foreground usage session or an enforcement/unlock event.
type TimelineItem struct {
	ID                string          `json:"id"`
	ItemType          string          `json:"item_type"` // "session" | "enforcement"
	EventType         string          `json:"event_type"`
	PackageID         string          `json:"package_id"`
	DisplayName       string          `json:"display_name"`
	Category          string          `json:"category"`
	OccurredAt        time.Time       `json:"occurred_at"`
	StartedAt         *time.Time      `json:"started_at,omitempty"`
	EndedAt           *time.Time      `json:"ended_at,omitempty"`
	DurationMs        *int64          `json:"duration_ms,omitempty"`
	TerminationReason string          `json:"termination_reason,omitempty"`
	RuleID            string          `json:"rule_id,omitempty"`
	Decision          string          `json:"decision,omitempty"`
	Reason            string          `json:"reason,omitempty"`
	Payload           json.RawMessage `json:"payload,omitempty"`
}

// ExportSessionRow is a session row included in JSON/CSV exports.
type ExportSessionRow struct {
	ID                string    `json:"id"`
	EventID           string    `json:"event_id"`
	PackageID         string    `json:"package_id"`
	DisplayName       string    `json:"display_name"`
	Category          string    `json:"category"`
	StartedAt         time.Time `json:"started_at"`
	EndedAt           time.Time `json:"ended_at"`
	DurationMs        int64     `json:"duration_ms"`
	TimezoneOffsetMin int       `json:"timezone_offset_min"`
	TerminationReason string    `json:"termination_reason"`
	Source            string    `json:"source"`
}

// ExportEnforcementRow is an enforcement/unlock row included in JSON/CSV exports.
type ExportEnforcementRow struct {
	ID         string          `json:"id"`
	EventID    string          `json:"event_id"`
	PackageID  string          `json:"package_id"`
	Category   string          `json:"category"`
	EventType  string          `json:"event_type"`
	RuleID     string          `json:"rule_id"`
	Decision   string          `json:"decision"`
	Reason     string          `json:"reason"`
	OccurredAt time.Time       `json:"occurred_at"`
	Payload    json.RawMessage `json:"payload"`
}

type sessionRecordInput struct {
	SessionID         string
	EventID           string
	DeviceID          string
	PackageID         string
	DisplayName       string
	Category          string
	StartedAt         time.Time
	EndedAt           time.Time
	DurationMs        int64
	TimezoneOffsetMin int
	TerminationReason string
	Source            string
	Now               time.Time
}

type enforcementRecordInput struct {
	ID         string
	EventID    string
	DeviceID   string
	PackageID  string
	Category   string
	EventType  string
	RuleID     string
	Decision   string
	Reason     string
	Payload    json.RawMessage
	OccurredAt time.Time
	Now        time.Time
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint failed") || strings.Contains(msg, "constraint failed: unique")
}

// --- Installed Apps ---

func upsertInstalledApps(ctx context.Context, db *sql.DB, deviceID string, apps []InstalledApp, now time.Time) (int, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	nowStr := store.FormatTime(now)
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO mod_app_usage_apps (
			device_id, package_id, display_name, category, category_overridden,
			is_system_app, version_name, icon_hash, updated_at
		) VALUES (?, ?, COALESCE(NULLIF(?, ''), ?), ?, 0, ?, ?, ?, ?)
		ON CONFLICT(device_id, package_id) DO UPDATE SET
			display_name  = CASE
				WHEN ? <> '' THEN ?
				WHEN mod_app_usage_apps.display_name <> '' THEN mod_app_usage_apps.display_name
				ELSE excluded.package_id
			END,
			category      = CASE WHEN mod_app_usage_apps.category_overridden = 1 THEN mod_app_usage_apps.category ELSE excluded.category END,
			is_system_app = excluded.is_system_app,
			version_name  = excluded.version_name,
			icon_hash     = CASE WHEN excluded.icon_hash <> '' THEN excluded.icon_hash ELSE mod_app_usage_apps.icon_hash END,
			updated_at    = excluded.updated_at
	`)
	if err != nil {
		return 0, err
	}
	defer func() { _ = stmt.Close() }()

	for _, a := range apps {
		sysInt := 0
		if a.IsSystemApp {
			sysInt = 1
		}
		cat := NormalizeCategory(a.Category)
		if !IsValidCategory(cat) {
			cat = "other"
		}
		disp := strings.TrimSpace(a.DisplayName)
		if _, err := stmt.ExecContext(ctx,
			deviceID, a.PackageID, disp, a.PackageID, cat, sysInt,
			strings.TrimSpace(a.VersionName), strings.TrimSpace(a.IconHash), nowStr,
			disp, disp,
		); err != nil {
			return 0, err
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(apps), nil
}

func listInstalledApps(ctx context.Context, db *sql.DB, deviceID string) ([]InstalledApp, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT device_id, package_id, display_name, category, category_overridden,
		       is_system_app, version_name, icon_hash, updated_at
		FROM mod_app_usage_apps
		WHERE device_id = ?
		ORDER BY display_name COLLATE NOCASE ASC, package_id ASC
	`, deviceID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]InstalledApp, 0)
	for rows.Next() {
		var (
			a          InstalledApp
			overridden int
			sysApp     int
			updatedStr string
		)
		if err := rows.Scan(
			&a.DeviceID, &a.PackageID, &a.DisplayName, &a.Category,
			&overridden, &sysApp, &a.VersionName, &a.IconHash, &updatedStr,
		); err != nil {
			return nil, err
		}
		a.CategoryOverridden = overridden == 1
		a.IsSystemApp = sysApp == 1
		if t, err := store.ParseTime(updatedStr); err == nil {
			a.UpdatedAt = t
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	return out, nil
}

func updateAppCategory(ctx context.Context, db *sql.DB, deviceID, packageID, category string, now time.Time) (time.Time, error) {
	nowUTC := now.UTC()
	nowStr := store.FormatTime(nowUTC)
	_, err := db.ExecContext(ctx, `
		INSERT INTO mod_app_usage_apps (
			device_id, package_id, display_name, category, category_overridden,
			is_system_app, version_name, icon_hash, updated_at
		) VALUES (?, ?, ?, ?, 1, 0, '', '', ?)
		ON CONFLICT(device_id, package_id) DO UPDATE SET
			category = excluded.category,
			category_overridden = 1,
			updated_at = excluded.updated_at
	`, deviceID, packageID, packageID, category, nowStr)
	if err != nil {
		return time.Time{}, err
	}
	return nowUTC, nil
}

// --- App Groups ---

func listAppGroups(ctx context.Context, db *sql.DB, groupID string) ([]AppGroup, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT id, group_id, name, packages_json, created_at, updated_at
		FROM mod_app_usage_groups
		WHERE group_id = ?
		ORDER BY name COLLATE NOCASE ASC, id ASC
	`, groupID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]AppGroup, 0)
	for rows.Next() {
		var (
			ag                     AppGroup
			pkgsJSON, crStr, upStr string
		)
		if err := rows.Scan(&ag.ID, &ag.GroupID, &ag.Name, &pkgsJSON, &crStr, &upStr); err != nil {
			return nil, err
		}
		ag.Packages = make([]string, 0)
		_ = json.Unmarshal([]byte(pkgsJSON), &ag.Packages)
		if ag.Packages == nil {
			ag.Packages = make([]string, 0)
		}
		if t, err := store.ParseTime(crStr); err == nil {
			ag.CreatedAt = t
		}
		if t, err := store.ParseTime(upStr); err == nil {
			ag.UpdatedAt = t
		}
		out = append(out, ag)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	return out, nil
}

func createAppGroup(ctx context.Context, db *sql.DB, groupID, name string, packages []string, now time.Time) (AppGroup, error) {
	if packages == nil {
		packages = make([]string, 0)
	}
	pkgsBytes, err := json.Marshal(packages)
	if err != nil {
		return AppGroup{}, err
	}
	nowUTC := now.UTC()
	nowStr := store.FormatTime(nowUTC)
	ag := AppGroup{
		ID:        "ag_" + uuid.NewString(),
		GroupID:   groupID,
		Name:      name,
		Packages:  packages,
		CreatedAt: nowUTC,
		UpdatedAt: nowUTC,
	}
	_, err = db.ExecContext(ctx, `
		INSERT INTO mod_app_usage_groups (id, group_id, name, packages_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, ag.ID, ag.GroupID, ag.Name, string(pkgsBytes), nowStr, nowStr)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return AppGroup{}, protocol.NewAPIError(http.StatusConflict, "CONFLICT", fmt.Sprintf("app group %q already exists in this guard group", name))
		}
		return AppGroup{}, err
	}
	return ag, nil
}

func updateAppGroup(ctx context.Context, db *sql.DB, groupID, agID, name string, packages []string, now time.Time) (AppGroup, error) {
	if packages == nil {
		packages = make([]string, 0)
	}
	pkgsBytes, err := json.Marshal(packages)
	if err != nil {
		return AppGroup{}, err
	}
	nowUTC := now.UTC()
	nowStr := store.FormatTime(nowUTC)

	res, err := db.ExecContext(ctx, `
		UPDATE mod_app_usage_groups
		SET name = ?, packages_json = ?, updated_at = ?
		WHERE id = ? AND group_id = ?
	`, name, string(pkgsBytes), nowStr, agID, groupID)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return AppGroup{}, protocol.NewAPIError(http.StatusConflict, "CONFLICT", fmt.Sprintf("app group %q already exists in this guard group", name))
		}
		return AppGroup{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return AppGroup{}, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "app group not found")
	}

	var crStr string
	if err := db.QueryRowContext(ctx, `SELECT created_at FROM mod_app_usage_groups WHERE id = ? AND group_id = ?`, agID, groupID).Scan(&crStr); err != nil {
		return AppGroup{}, err
	}
	crAt, _ := store.ParseTime(crStr)
	return AppGroup{
		ID:        agID,
		GroupID:   groupID,
		Name:      name,
		Packages:  packages,
		CreatedAt: crAt,
		UpdatedAt: nowUTC,
	}, nil
}

func deleteAppGroup(ctx context.Context, db *sql.DB, groupID, agID string) error {
	res, err := db.ExecContext(ctx, `DELETE FROM mod_app_usage_groups WHERE id = ? AND group_id = ?`, agID, groupID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "app group not found")
	}
	return nil
}

// --- Session & Enforcement Recording ---

func recordUsageSession(ctx context.Context, db *sql.DB, in sessionRecordInput) (inserted bool, latestDate string, latestDayTotalMs int64, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", 0, err
	}
	defer func() { _ = tx.Rollback() }()

	cat := NormalizeCategory(in.Category)
	if !IsValidCategory(cat) {
		cat = "other"
	}
	disp := strings.TrimSpace(in.DisplayName)
	if disp == "" {
		disp = in.PackageID
	}

	// Ensure app exists in inventory without clobbering existing display_name or Guardian category override.
	nowStr := store.FormatTime(in.Now)
	if _, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO mod_app_usage_apps (
			device_id, package_id, display_name, category, category_overridden,
			is_system_app, version_name, icon_hash, updated_at
		) VALUES (?, ?, ?, ?, 0, 0, '', '', ?)
	`, in.DeviceID, in.PackageID, disp, cat, nowStr); err != nil {
		return false, "", 0, err
	}

	// Read authoritative category/display_name from inventory (respects Guardian override!).
	var effDisp, effCat string
	if err := tx.QueryRowContext(ctx, `
		SELECT display_name, category FROM mod_app_usage_apps WHERE device_id = ? AND package_id = ?
	`, in.DeviceID, in.PackageID).Scan(&effDisp, &effCat); err == nil {
		if effDisp != "" {
			disp = effDisp
		}
		if effCat != "" {
			cat = effCat
		}
	}

	res, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO mod_app_usage_sessions (
			id, event_id, device_id, package_id, display_name, category,
			started_at, ended_at, duration_ms, timezone_offset_min,
			termination_reason, source, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		in.SessionID, in.EventID, in.DeviceID, in.PackageID, disp, cat,
		store.FormatTime(in.StartedAt), store.FormatTime(in.EndedAt), in.DurationMs,
		in.TimezoneOffsetMin, in.TerminationReason, in.Source, nowStr,
	)
	if err != nil {
		return false, "", 0, err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		// Double-idempotency: session already stored (same id or same (device_id, event_id)).
		if err := tx.Commit(); err != nil {
			return false, "", 0, err
		}
		return false, "", 0, nil
	}

	// Split monotonic duration across local-midnight and local-hour boundaries.
	slices := SplitSessionByLocalMidnight(in.StartedAt, in.DurationMs, in.TimezoneOffsetMin)
	for i, sl := range slices {
		launchInc := int64(0)
		if i == 0 {
			launchInc = 1
		}

		var (
			existingDur    int64
			existingLaunch int64
			existingHourly string
		)
		err := tx.QueryRowContext(ctx, `
			SELECT duration_ms, launch_count, hourly_ms_json
			FROM mod_app_usage_daily_rollups
			WHERE device_id = ? AND local_date = ? AND package_id = ?
		`, in.DeviceID, sl.LocalDate, in.PackageID).Scan(&existingDur, &existingLaunch, &existingHourly)

		var hourly [24]int64
		if err == nil {
			var parsed []int64
			if uErr := json.Unmarshal([]byte(existingHourly), &parsed); uErr == nil && len(parsed) == 24 {
				copy(hourly[:], parsed)
			}
			for h := 0; h < 24; h++ {
				hourly[h] += sl.HourlyMs[h]
			}
			hourlyBytes, _ := json.Marshal(hourly[:])
			if _, err := tx.ExecContext(ctx, `
				UPDATE mod_app_usage_daily_rollups
				SET display_name = ?, category = ?, duration_ms = ?, launch_count = ?, hourly_ms_json = ?, updated_at = ?
				WHERE device_id = ? AND local_date = ? AND package_id = ?
			`, disp, cat, existingDur+sl.DurationMs, existingLaunch+launchInc, string(hourlyBytes), nowStr,
				in.DeviceID, sl.LocalDate, in.PackageID); err != nil {
				return false, "", 0, err
			}
		} else if errors.Is(err, sql.ErrNoRows) {
			hourly = sl.HourlyMs
			hourlyBytes, _ := json.Marshal(hourly[:])
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO mod_app_usage_daily_rollups (
					device_id, local_date, package_id, display_name, category,
					duration_ms, launch_count, hourly_ms_json, updated_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, in.DeviceID, sl.LocalDate, in.PackageID, disp, cat,
				sl.DurationMs, launchInc, string(hourlyBytes), nowStr); err != nil {
				return false, "", 0, err
			}
		} else {
			return false, "", 0, err
		}
		latestDate = sl.LocalDate
	}

	if latestDate != "" {
		_ = tx.QueryRowContext(ctx, `
			SELECT COALESCE(SUM(duration_ms), 0)
			FROM mod_app_usage_daily_rollups
			WHERE device_id = ? AND local_date = ?
		`, in.DeviceID, latestDate).Scan(&latestDayTotalMs)
	}

	if err := tx.Commit(); err != nil {
		return false, "", 0, err
	}
	return true, latestDate, latestDayTotalMs, nil
}

func recordEnforcementEvent(ctx context.Context, db *sql.DB, in enforcementRecordInput) error {
	id := in.ID
	if id == "" {
		id = "enf_" + uuid.NewString()
	}
	payloadStr := "{}"
	if len(in.Payload) > 0 {
		payloadStr = string(in.Payload)
	}
	cat := NormalizeCategory(in.Category)
	if !IsValidCategory(cat) {
		cat = "other"
	}
	// Resolve known category from inventory if package_id is provided and caller didn't supply a category.
	if in.PackageID != "" && in.Category == "" {
		var invCat string
		if err := db.QueryRowContext(ctx, `SELECT category FROM mod_app_usage_apps WHERE device_id = ? AND package_id = ?`, in.DeviceID, in.PackageID).Scan(&invCat); err == nil && invCat != "" {
			cat = invCat
		}
	}

	_, err := db.ExecContext(ctx, `
		INSERT OR IGNORE INTO mod_app_usage_enforcement_events (
			id, event_id, device_id, package_id, category, event_type,
			rule_id, decision, reason, payload_json, occurred_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		id, in.EventID, in.DeviceID, in.PackageID, cat, in.EventType,
		in.RuleID, in.Decision, in.Reason, payloadStr,
		store.FormatTime(in.OccurredAt), store.FormatTime(in.Now),
	)
	return err
}

// --- Analytics Summary ---

func getUsageSummary(
	ctx context.Context,
	db *sql.DB,
	deviceID, groupID, period, dateStr string,
	bundle protocol.PolicyBundle,
) (UsageSummaryResponse, error) {
	anchor, err := time.Parse("2006-01-02", dateStr)
	if err != nil {
		return UsageSummaryResponse{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "date must be formatted as YYYY-MM-DD")
	}

	var numDays int
	switch period {
	case "daily":
		numDays = 1
	case "weekly":
		numDays = 7
	case "monthly":
		numDays = 30
	default:
		return UsageSummaryResponse{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "period must be daily, weekly, or monthly")
	}

	startDate := anchor.AddDate(0, 0, -(numDays - 1))
	endDate := anchor
	priorStart := startDate.AddDate(0, 0, -numDays)
	priorEnd := startDate.AddDate(0, 0, -1)

	startStr := startDate.Format("2006-01-02")
	endStr := endDate.Format("2006-01-02")
	priorStartStr := priorStart.Format("2006-01-02")
	priorEndStr := priorEnd.Format("2006-01-02")

	// Query 1: Rollup rows in [startStr..endStr], joined with mod_app_usage_apps so Guardian overrides apply retroactively.
	type rollupRow struct {
		localDate   string
		packageID   string
		displayName string
		category    string
		durationMs  int64
		launchCount int64
		hourlyJSON  string
	}
	rows, err := db.QueryContext(ctx, `
		SELECT r.local_date, r.package_id,
		       COALESCE(NULLIF(a.display_name, ''), NULLIF(r.display_name, ''), r.package_id) AS display_name,
		       COALESCE(NULLIF(a.category, ''), NULLIF(r.category, ''), 'other') AS category,
		       r.duration_ms, r.launch_count, r.hourly_ms_json
		FROM mod_app_usage_daily_rollups r
		LEFT JOIN mod_app_usage_apps a
		  ON a.device_id = r.device_id AND a.package_id = r.package_id
		WHERE r.device_id = ? AND r.local_date >= ? AND r.local_date <= ?
	`, deviceID, startStr, endStr)
	if err != nil {
		return UsageSummaryResponse{}, err
	}
	rollups := make([]rollupRow, 0)
	for rows.Next() {
		var rr rollupRow
		if err := rows.Scan(&rr.localDate, &rr.packageID, &rr.displayName, &rr.category, &rr.durationMs, &rr.launchCount, &rr.hourlyJSON); err != nil {
			_ = rows.Close()
			return UsageSummaryResponse{}, err
		}
		rollups = append(rollups, rr)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return UsageSummaryResponse{}, err
	}
	_ = rows.Close() // Strictly close before next query on MaxOpenConns(1)!

	// Query 2: Prior period total duration.
	var priorTotalMs int64
	if err := db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(duration_ms), 0)
		FROM mod_app_usage_daily_rollups
		WHERE device_id = ? AND local_date >= ? AND local_date <= ?
	`, deviceID, priorStartStr, priorEndStr).Scan(&priorTotalMs); err != nil {
		return UsageSummaryResponse{}, err
	}

	// Query 3: Guard group's custom app groups for app_group rule matching.
	appGroupList, err := listAppGroups(ctx, db, groupID)
	if err != nil {
		return UsageSummaryResponse{}, err
	}
	appGroupsMap := make(map[string][]string, len(appGroupList)*2)
	for _, ag := range appGroupList {
		appGroupsMap[ag.ID] = ag.Packages
		appGroupsMap[ag.Name] = ag.Packages
	}

	// Aggregate in memory.
	hourlyMs := make([]int64, 24)
	dailyTotals := make(map[string]int64, numDays)
	byAppMap := make(map[string]*AppUsageSummaryItem)
	appDailyMs := make(map[string]map[string]int64)
	byCatMap := make(map[string]int64)
	var totalMs int64

	for _, rr := range rollups {
		totalMs += rr.durationMs
		dailyTotals[rr.localDate] += rr.durationMs
		byCatMap[rr.category] += rr.durationMs

		var h []int64
		if err := json.Unmarshal([]byte(rr.hourlyJSON), &h); err == nil && len(h) == 24 {
			for i := 0; i < 24; i++ {
				hourlyMs[i] += h[i]
			}
		}

		item, ok := byAppMap[rr.packageID]
		if !ok {
			item = &AppUsageSummaryItem{
				PackageID:   rr.packageID,
				DisplayName: rr.displayName,
				Category:    rr.category,
			}
			byAppMap[rr.packageID] = item
		}
		item.DurationMs += rr.durationMs
		item.LaunchCount += rr.launchCount
		if appDailyMs[rr.packageID] == nil {
			appDailyMs[rr.packageID] = make(map[string]int64)
		}
		appDailyMs[rr.packageID][rr.localDate] += rr.durationMs
	}

	// Build complete zero-filled daily_breakdown in ascending date order.
	dailyBreakdown := make([]DailyBreakdownItem, 0, numDays)
	for i := 0; i < numDays; i++ {
		d := startDate.AddDate(0, 0, i).Format("2006-01-02")
		dailyBreakdown = append(dailyBreakdown, DailyBreakdownItem{
			Date:       d,
			DurationMs: dailyTotals[d],
		})
	}

	// Compute daily_limit_sec, daily_limit_mode, and utilization_pct per app using PolicyBundle rules.
	// For multi-day summaries (weekly/monthly), evaluate each local calendar day separately so
	// temporary effective_from/effective_to rules are not extrapolated across the entire period.
	byApp := make([]AppUsageSummaryItem, 0, len(byAppMap))
	for _, item := range byAppMap {
		limitSec, limitMode := computeEffectiveDailyLimitSec(item.PackageID, anchor, bundle, appGroupsMap)
		item.DailyLimitSec = limitSec
		item.DailyLimitMode = limitMode
		if numDays == 1 {
			if limitSec != nil {
				denomSec := float64(*limitSec)
				if denomSec > 0 {
					item.UtilizationPct = math.Round((float64(item.DurationMs)/1000.0)/denomSec*10000.0) / 100.0
				} else if item.DurationMs > 0 {
					item.UtilizationPct = 100.0
				}
			}
		} else {
			var denomSec float64
			var boundedUsageMs int64
			boundedDays := 0
			pkgDays := appDailyMs[item.PackageID]
			for i := 0; i < numDays; i++ {
				day := startDate.AddDate(0, 0, i)
				dayLimit, _ := computeEffectiveDailyLimitSec(item.PackageID, day, bundle, appGroupsMap)
				if dayLimit != nil {
					boundedDays++
					denomSec += float64(*dayLimit)
					boundedUsageMs += pkgDays[day.Format("2006-01-02")]
				}
			}
			if boundedDays > 0 {
				if denomSec > 0 {
					item.UtilizationPct = math.Round((float64(boundedUsageMs)/1000.0)/denomSec*10000.0) / 100.0
				} else if boundedUsageMs > 0 {
					item.UtilizationPct = 100.0
				}
			}
		}
		byApp = append(byApp, *item)
	}
	sort.Slice(byApp, func(i, j int) bool {
		if byApp[i].DurationMs != byApp[j].DurationMs {
			return byApp[i].DurationMs > byApp[j].DurationMs
		}
		return byApp[i].PackageID < byApp[j].PackageID
	})

	byCategory := make([]CategoryUsageSummaryItem, 0, len(byCatMap))
	for cat, dur := range byCatMap {
		var share float64
		if totalMs > 0 {
			share = math.Round(float64(dur)/float64(totalMs)*10000.0) / 100.0
		}
		byCategory = append(byCategory, CategoryUsageSummaryItem{
			Category:   cat,
			DurationMs: dur,
			SharePct:   share,
		})
	}
	sort.Slice(byCategory, func(i, j int) bool {
		if byCategory[i].DurationMs != byCategory[j].DurationMs {
			return byCategory[i].DurationMs > byCategory[j].DurationMs
		}
		return byCategory[i].Category < byCategory[j].Category
	})

	return UsageSummaryResponse{
		Period:                period,
		Date:                  dateStr,
		StartDate:             startStr,
		EndDate:               endStr,
		TotalDurationMs:       totalMs,
		PriorPeriodDurationMs: priorTotalMs,
		DeltaMs:               totalMs - priorTotalMs,
		DailyAverageMs:        totalMs / int64(numDays),
		HourlyMs:              hourlyMs,
		DailyBreakdown:        dailyBreakdown,
		ByApp:                 byApp,
		ByCategory:            byCategory,
	}, nil
}

func computeEffectiveDailyLimitSec(
	packageID string,
	anchor time.Time,
	bundle protocol.PolicyBundle,
	appGroups map[string][]string,
) (*int64, string) {
	// Check Tier 1 system mandatory whitelist -> unbounded (nil).
	for _, sys := range DefaultSystemMandatoryWhitelist {
		if sys == packageID {
			return nil, ""
		}
	}

	dateStr := anchor.Format("2006-01-02")
	isWeekend := anchor.Weekday() == time.Saturday || anchor.Weekday() == time.Sunday
	todayISO := int(anchor.Weekday())
	if anchor.Weekday() == time.Sunday {
		todayISO = 7
	}
	dayContains := func(days []int, d int) bool {
		for _, v := range days {
			if v == d {
				return true
			}
		}
		return false
	}

	// If an all-day allowlist with bypass_quotas=true applies today and beats all all-day blocklists,
	// treat the app's daily limit as unbounded (nil).
	hasAllDayAllow := false
	maxAllowPriority := 0
	hasAllDayBlock := false
	maxBlockPriority := 0
	for _, r := range bundle.Rules {
		if r.ModuleID != ModuleID || !r.Enabled {
			continue
		}
		switch r.RuleType {
		case RuleTypeAllowlist:
			al, err := eval.ParseAllowlist(r.Payload)
			if err != nil || !al.BypassQuotas || al.Schedule.HasTimeWindow {
				continue
			}
			if !al.DateRange.ContainsDate(dateStr) || !dayContains(al.Schedule.DaysOfWeek, todayISO) {
				continue
			}
			if eval.MatchesTarget(al.Target, packageID, appGroups) {
				if !hasAllDayAllow || r.Priority > maxAllowPriority {
					hasAllDayAllow = true
					maxAllowPriority = r.Priority
				}
			}
		case RuleTypeBlocklist:
			bl, err := eval.ParseBlocklist(r.Payload)
			if err != nil || bl.Schedule.HasTimeWindow {
				continue
			}
			if !bl.DateRange.ContainsDate(dateStr) || !dayContains(bl.Schedule.DaysOfWeek, todayISO) {
				continue
			}
			if eval.MatchesTarget(bl.Target, packageID, appGroups) {
				if !hasAllDayBlock || r.Priority > maxBlockPriority {
					hasAllDayBlock = true
					maxBlockPriority = r.Priority
				}
			}
		}
	}
	if hasAllDayAllow && (!hasAllDayBlock || maxAllowPriority > maxBlockPriority) {
		return nil, ""
	}

	var best *int64
	bestMode := ""
	for _, r := range bundle.Rules {
		if r.ModuleID != ModuleID || !r.Enabled || r.RuleType != RuleTypeDailyQuota {
			continue
		}
		dq, err := eval.ParseDailyQuota(r.Payload)
		if err != nil {
			continue
		}
		if !dq.DateRange.ContainsDate(dateStr) || !dayContains(dq.DaysOfWeek, todayISO) {
			continue
		}
		if !eval.MatchesTarget(dq.Target, packageID, appGroups) {
			continue
		}
		lim := dq.WeekdayLimitSec
		if isWeekend {
			lim = dq.WeekendLimitSec
		}
		mode := string(dq.QuotaMode)
		if dq.Target.Type == eval.TargetPackage || mode == "" {
			mode = string(eval.QuotaModePerApp)
		}
		if best == nil || lim < *best || (lim == *best && mode == string(eval.QuotaModeShared) && bestMode != string(eval.QuotaModeShared)) {
			v := lim
			best = &v
			bestMode = mode
		}
	}
	return best, bestMode
}

// --- Timeline & Export ---

type timelineFilter struct {
	DeviceID  string
	From      *time.Time
	To        *time.Time
	PackageID string
	Category  string
	CursorTS  string
	CursorID  string
	Limit     int
}

func encodeTimelineCursor(tsStr, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(tsStr + "|" + id))
}

func decodeTimelineCursor(raw string) (string, string, error) {
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return "", "", protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "invalid timeline cursor")
	}
	parts := strings.SplitN(string(b), "|", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "invalid timeline cursor")
	}
	if _, err := store.ParseTime(parts[0]); err != nil {
		return "", "", protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "invalid timeline cursor timestamp")
	}
	return parts[0], parts[1], nil
}

func getTimeline(ctx context.Context, db *sql.DB, f timelineFilter) ([]TimelineItem, string, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	if f.Limit > 200 {
		f.Limit = 200
	}

	query := `
		SELECT item_type, id, ts, event_type, package_id, display_name, category,
		       ended_at, duration_ms, termination_reason, rule_id, decision, reason, payload_json
		FROM (
			SELECT 'session' AS item_type,
			       s.id AS id,
			       s.started_at AS ts,
			       'usage_session_recorded' AS event_type,
			       s.package_id AS package_id,
			       COALESCE(NULLIF(a.display_name, ''), NULLIF(s.display_name, ''), s.package_id) AS display_name,
			       COALESCE(NULLIF(a.category, ''), NULLIF(s.category, ''), 'other') AS category,
			       s.ended_at AS ended_at,
			       s.duration_ms AS duration_ms,
			       s.termination_reason AS termination_reason,
			       '' AS rule_id,
			       '' AS decision,
			       '' AS reason,
			       '' AS payload_json
			FROM mod_app_usage_sessions s
			LEFT JOIN mod_app_usage_apps a
			  ON a.device_id = s.device_id AND a.package_id = s.package_id
			WHERE s.device_id = ?

			UNION ALL

			SELECT 'enforcement' AS item_type,
			       e.id AS id,
			       e.occurred_at AS ts,
			       e.event_type AS event_type,
			       e.package_id AS package_id,
			       COALESCE(NULLIF(a.display_name, ''), e.package_id) AS display_name,
			       COALESCE(NULLIF(a.category, ''), NULLIF(e.category, ''), 'other') AS category,
			       '' AS ended_at,
			       0 AS duration_ms,
			       '' AS termination_reason,
			       e.rule_id AS rule_id,
			       e.decision AS decision,
			       e.reason AS reason,
			       e.payload_json AS payload_json
			FROM mod_app_usage_enforcement_events e
			LEFT JOIN mod_app_usage_apps a
			  ON a.device_id = e.device_id AND a.package_id = e.package_id
			WHERE e.device_id = ?
		) combined
		WHERE 1=1
	`
	args := []any{f.DeviceID, f.DeviceID}

	if f.From != nil {
		query += " AND ts >= ?"
		args = append(args, store.FormatTime(*f.From))
	}
	if f.To != nil {
		query += " AND ts <= ?"
		args = append(args, store.FormatTime(*f.To))
	}
	if f.PackageID != "" {
		query += " AND package_id = ?"
		args = append(args, f.PackageID)
	}
	if f.Category != "" {
		query += " AND category = ?"
		args = append(args, f.Category)
	}
	if f.CursorTS != "" && f.CursorID != "" {
		query += " AND (ts < ? OR (ts = ? AND id < ?))"
		args = append(args, f.CursorTS, f.CursorTS, f.CursorID)
	}
	query += " ORDER BY ts DESC, id DESC LIMIT ?"
	args = append(args, f.Limit+1)

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = rows.Close() }()

	items := make([]TimelineItem, 0, f.Limit)
	rawTS := make([]string, 0, f.Limit+1)
	for rows.Next() {
		var (
			itemType, id, tsStr, eventType, pkg, disp, cat string
			endedStr, termReason, ruleID, decision, reason string
			payloadStr                                     string
			durMs                                          int64
		)
		if err := rows.Scan(
			&itemType, &id, &tsStr, &eventType, &pkg, &disp, &cat,
			&endedStr, &durMs, &termReason, &ruleID, &decision, &reason, &payloadStr,
		); err != nil {
			return nil, "", err
		}
		occ, _ := store.ParseTime(tsStr)
		it := TimelineItem{
			ID:          id,
			ItemType:    itemType,
			EventType:   eventType,
			PackageID:   pkg,
			DisplayName: disp,
			Category:    cat,
			OccurredAt:  occ,
		}
		if itemType == "session" {
			st := occ
			it.StartedAt = &st
			if endedStr != "" {
				if et, err := store.ParseTime(endedStr); err == nil {
					it.EndedAt = &et
				}
			}
			d := durMs
			it.DurationMs = &d
			it.TerminationReason = termReason
		} else {
			it.RuleID = ruleID
			it.Decision = decision
			it.Reason = reason
			if payloadStr != "" {
				it.Payload = json.RawMessage(payloadStr)
			}
		}
		items = append(items, it)
		rawTS = append(rawTS, tsStr)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	_ = rows.Close()

	var nextCursor string
	if len(items) > f.Limit {
		items = items[:f.Limit]
		lastIdx := f.Limit - 1
		nextCursor = encodeTimelineCursor(rawTS[lastIdx], items[lastIdx].ID)
	}
	return items, nextCursor, nil
}

func listExportData(ctx context.Context, db *sql.DB, deviceID string, from, to *time.Time) ([]ExportSessionRow, []ExportEnforcementRow, error) {
	// Query 1: sessions
	sQuery := `
		SELECT s.id, s.event_id, s.package_id,
		       COALESCE(NULLIF(a.display_name, ''), NULLIF(s.display_name, ''), s.package_id),
		       COALESCE(NULLIF(a.category, ''), NULLIF(s.category, ''), 'other'),
		       s.started_at, s.ended_at, s.duration_ms, s.timezone_offset_min,
		       s.termination_reason, s.source
		FROM mod_app_usage_sessions s
		LEFT JOIN mod_app_usage_apps a
		  ON a.device_id = s.device_id AND a.package_id = s.package_id
		WHERE s.device_id = ?
	`
	sArgs := []any{deviceID}
	if from != nil {
		sQuery += " AND s.started_at >= ?"
		sArgs = append(sArgs, store.FormatTime(*from))
	}
	if to != nil {
		sQuery += " AND s.started_at <= ?"
		sArgs = append(sArgs, store.FormatTime(*to))
	}
	sQuery += " ORDER BY s.started_at DESC, s.id DESC"

	sRows, err := db.QueryContext(ctx, sQuery, sArgs...)
	if err != nil {
		return nil, nil, err
	}
	sessions := make([]ExportSessionRow, 0)
	for sRows.Next() {
		var (
			r           ExportSessionRow
			stStr, eStr string
		)
		if err := sRows.Scan(
			&r.ID, &r.EventID, &r.PackageID, &r.DisplayName, &r.Category,
			&stStr, &eStr, &r.DurationMs, &r.TimezoneOffsetMin,
			&r.TerminationReason, &r.Source,
		); err != nil {
			_ = sRows.Close()
			return nil, nil, err
		}
		r.StartedAt, _ = store.ParseTime(stStr)
		r.EndedAt, _ = store.ParseTime(eStr)
		sessions = append(sessions, r)
	}
	if err := sRows.Err(); err != nil {
		_ = sRows.Close()
		return nil, nil, err
	}
	_ = sRows.Close() // Strictly close before Query 2 on MaxOpenConns(1)!

	// Query 2: enforcement events
	eQuery := `
		SELECT e.id, e.event_id, e.package_id,
		       COALESCE(NULLIF(a.category, ''), NULLIF(e.category, ''), 'other'),
		       e.event_type, e.rule_id, e.decision, e.reason, e.occurred_at, e.payload_json
		FROM mod_app_usage_enforcement_events e
		LEFT JOIN mod_app_usage_apps a
		  ON a.device_id = e.device_id AND a.package_id = e.package_id
		WHERE e.device_id = ?
	`
	eArgs := []any{deviceID}
	if from != nil {
		eQuery += " AND e.occurred_at >= ?"
		eArgs = append(eArgs, store.FormatTime(*from))
	}
	if to != nil {
		eQuery += " AND e.occurred_at <= ?"
		eArgs = append(eArgs, store.FormatTime(*to))
	}
	eQuery += " ORDER BY e.occurred_at DESC, e.id DESC"

	eRows, err := db.QueryContext(ctx, eQuery, eArgs...)
	if err != nil {
		return nil, nil, err
	}
	enforcements := make([]ExportEnforcementRow, 0)
	for eRows.Next() {
		var (
			r                 ExportEnforcementRow
			occStr, pldString string
		)
		if err := eRows.Scan(
			&r.ID, &r.EventID, &r.PackageID, &r.Category,
			&r.EventType, &r.RuleID, &r.Decision, &r.Reason, &occStr, &pldString,
		); err != nil {
			_ = eRows.Close()
			return nil, nil, err
		}
		r.OccurredAt, _ = store.ParseTime(occStr)
		if pldString == "" {
			pldString = "{}"
		}
		r.Payload = json.RawMessage(pldString)
		enforcements = append(enforcements, r)
	}
	if err := eRows.Err(); err != nil {
		_ = eRows.Close()
		return nil, nil, err
	}
	_ = eRows.Close()

	return sessions, enforcements, nil
}

// --- Unlock Requests ---

func scanUnlockRequest(scan func(dest ...any) error) (UnlockRequest, error) {
	var (
		ur             UnlockRequest
		grantedSec     sql.NullInt64
		grantID        sql.NullString
		decidedBy      sql.NullString
		decidedAtStr   sql.NullString
		expiresAtStr   string
		createdAtStr   string
		updatedAtStr   string
	)
	if err := scan(
		&ur.ID, &ur.DeviceID, &ur.GroupID, &ur.PackageID, &ur.RequestedSec,
		&ur.Reason, &ur.Status, &grantedSec, &grantID, &ur.Note,
		&decidedBy, &decidedAtStr, &expiresAtStr, &createdAtStr, &updatedAtStr,
	); err != nil {
		return UnlockRequest{}, err
	}
	if grantedSec.Valid {
		v := int(grantedSec.Int64)
		ur.GrantedSec = &v
	}
	if grantID.Valid && grantID.String != "" {
		v := grantID.String
		ur.GrantID = &v
	}
	if decidedBy.Valid && decidedBy.String != "" {
		v := decidedBy.String
		ur.DecidedBy = &v
	}
	if t, err := store.ParseNullTime(decidedAtStr); err == nil {
		ur.DecidedAt = t
	}
	ur.ExpiresAt, _ = store.ParseTime(expiresAtStr)
	ur.CreatedAt, _ = store.ParseTime(createdAtStr)
	ur.UpdatedAt, _ = store.ParseTime(updatedAtStr)
	return ur, nil
}

func createUnlockRequest(ctx context.Context, db *sql.DB, deviceID, groupID, packageID string, requestedSec int, reason string, ttlSec int, now time.Time) (UnlockRequest, error) {
	if ttlSec <= 0 {
		ttlSec = 900
	}
	nowUTC := now.UTC()
	expiresAt := nowUTC.Add(time.Duration(ttlSec) * time.Second)
	ur := UnlockRequest{
		ID:           "ulr_" + uuid.NewString(),
		DeviceID:     deviceID,
		GroupID:      groupID,
		PackageID:    packageID,
		RequestedSec: requestedSec,
		Reason:       reason,
		Status:       "pending",
		Note:         "",
		ExpiresAt:    expiresAt,
		CreatedAt:    nowUTC,
		UpdatedAt:    nowUTC,
	}
	_, err := db.ExecContext(ctx, `
		INSERT INTO mod_app_usage_unlock_requests (
			id, device_id, group_id, package_id, requested_sec, reason,
			status, granted_sec, grant_id, note, decided_by, decided_at,
			expires_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, '', NULL, NULL, ?, ?, ?)
	`, ur.ID, ur.DeviceID, ur.GroupID, ur.PackageID, ur.RequestedSec, ur.Reason,
		store.FormatTime(ur.ExpiresAt), store.FormatTime(ur.CreatedAt), store.FormatTime(ur.UpdatedAt),
	)
	if err != nil {
		return UnlockRequest{}, err
	}
	return ur, nil
}

func getUnlockRequestByID(ctx context.Context, db *sql.DB, id string) (UnlockRequest, error) {
	row := db.QueryRowContext(ctx, `
		SELECT id, device_id, group_id, package_id, requested_sec, reason,
		       status, granted_sec, grant_id, note, decided_by, decided_at,
		       expires_at, created_at, updated_at
		FROM mod_app_usage_unlock_requests
		WHERE id = ?
	`, id)
	ur, err := scanUnlockRequest(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UnlockRequest{}, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "unlock request not found")
		}
		return UnlockRequest{}, err
	}
	return ur, nil
}

func listUnlockRequestsByGroup(ctx context.Context, db *sql.DB, groupID, statusFilter, deviceID string, limit int, now time.Time) ([]UnlockRequest, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	nowStr := store.FormatTime(now)

	// Lazy TTL expiration before query so status=pending and status=expired are always exact.
	if _, err := db.ExecContext(ctx, `
		UPDATE mod_app_usage_unlock_requests
		SET status = 'expired', updated_at = ?
		WHERE group_id = ? AND status = 'pending' AND expires_at <= ?
	`, nowStr, groupID, nowStr); err != nil {
		return nil, err
	}

	query := `
		SELECT id, device_id, group_id, package_id, requested_sec, reason,
		       status, granted_sec, grant_id, note, decided_by, decided_at,
		       expires_at, created_at, updated_at
		FROM mod_app_usage_unlock_requests
		WHERE group_id = ?
	`
	args := []any{groupID}
	if statusFilter != "" {
		query += " AND status = ?"
		args = append(args, statusFilter)
	}
	if deviceID != "" {
		query += " AND device_id = ?"
		args = append(args, deviceID)
	}
	query += " ORDER BY created_at DESC, id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]UnlockRequest, 0)
	for rows.Next() {
		ur, err := scanUnlockRequest(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, ur)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	return out, nil
}

// claimUnlockRequestDecision atomically claims a pending unlock request in Phase 1 (Tx 1).
// Commits BEFORE Core PolicyMutator.CreateGrantForDevice is called to prevent MaxOpenConns(1) deadlocks.
func claimUnlockRequestDecision(
	ctx context.Context,
	db *sql.DB,
	requestID, decision string,
	grantedSec *int,
	note, decidedBy string,
	now time.Time,
) (UnlockRequest, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return UnlockRequest{}, err
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRowContext(ctx, `
		SELECT id, device_id, group_id, package_id, requested_sec, reason,
		       status, granted_sec, grant_id, note, decided_by, decided_at,
		       expires_at, created_at, updated_at
		FROM mod_app_usage_unlock_requests
		WHERE id = ?
	`, requestID)
	ur, err := scanUnlockRequest(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UnlockRequest{}, protocol.NewAPIError(http.StatusNotFound, "NOT_FOUND", "unlock request not found")
		}
		return UnlockRequest{}, err
	}

	nowUTC := now.UTC()
	nowStr := store.FormatTime(nowUTC)

	if ur.Status == "approved" || ur.Status == "denied" {
		return UnlockRequest{}, protocol.NewAPIError(http.StatusConflict, "UNLOCK_REQUEST_ALREADY_RESOLVED", "unlock request has already been resolved")
	}
	if ur.Status == "expired" || !nowUTC.Before(ur.ExpiresAt) {
		if ur.Status == "pending" {
			_, _ = tx.ExecContext(ctx, `UPDATE mod_app_usage_unlock_requests SET status = 'expired', updated_at = ? WHERE id = ? AND status = 'pending'`, nowStr, requestID)
			_ = tx.Commit()
		}
		return UnlockRequest{}, protocol.NewAPIError(http.StatusGone, "UNLOCK_REQUEST_EXPIRED", "unlock request has expired")
	}

	newStatus := "denied"
	var grantedNull sql.NullInt64
	if decision == "approve" {
		newStatus = "approved"
		g := ur.RequestedSec
		if grantedSec != nil {
			g = *grantedSec
		}
		grantedNull = sql.NullInt64{Int64: int64(g), Valid: true}
		ur.GrantedSec = &g
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE mod_app_usage_unlock_requests
		SET status = ?, granted_sec = ?, note = ?, decided_by = ?, decided_at = ?, updated_at = ?
		WHERE id = ? AND status = 'pending'
	`, newStatus, grantedNull, note, decidedBy, nowStr, nowStr, requestID)
	if err != nil {
		return UnlockRequest{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return UnlockRequest{}, protocol.NewAPIError(http.StatusConflict, "UNLOCK_REQUEST_ALREADY_RESOLVED", "unlock request has already been resolved")
	}

	if err := tx.Commit(); err != nil {
		return UnlockRequest{}, err
	}

	ur.Status = newStatus
	ur.Note = note
	ur.DecidedBy = &decidedBy
	ur.DecidedAt = &nowUTC
	ur.UpdatedAt = nowUTC
	return ur, nil
}

func revertUnlockRequestClaim(ctx context.Context, db *sql.DB, requestID string, now time.Time) {
	_, _ = db.ExecContext(ctx, `
		UPDATE mod_app_usage_unlock_requests
		SET status = 'pending', granted_sec = NULL, note = '', decided_by = NULL, decided_at = NULL, updated_at = ?
		WHERE id = ? AND status = 'approved' AND grant_id IS NULL
	`, store.FormatTime(now), requestID)
}

func attachUnlockRequestGrantAndEvent(ctx context.Context, db *sql.DB, ur UnlockRequest, grant protocol.TemporaryGrant, now time.Time) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	nowStr := store.FormatTime(now)
	grantID := grant.CanonicalID()
	if _, err := tx.ExecContext(ctx, `
		UPDATE mod_app_usage_unlock_requests
		SET grant_id = ?, updated_at = ?
		WHERE id = ?
	`, grantID, nowStr, ur.ID); err != nil {
		return err
	}

	var cat string
	if err := tx.QueryRowContext(ctx, `SELECT category FROM mod_app_usage_apps WHERE device_id = ? AND package_id = ?`, ur.DeviceID, ur.PackageID).Scan(&cat); err != nil || cat == "" {
		cat = "other"
	}

	payloadBytes, _ := json.Marshal(map[string]any{
		"unlock_request_id":   ur.ID,
		"grant_id":            grantID,
		"granted_sec":         grant.DurationSec,
		"override_hard_block": grant.OverrideHardBlock,
		"expires_at":          grant.ExpiresAt.UTC(),
	})

	if _, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO mod_app_usage_enforcement_events (
			id, event_id, device_id, package_id, category, event_type,
			rule_id, decision, reason, payload_json, occurred_at, created_at
		) VALUES (?, ?, ?, ?, ?, 'unlock_granted', '', 'UNLOCK_GRANTED', ?, ?, ?, ?)
	`, "enf_"+uuid.NewString(), "unlock_granted_"+ur.ID, ur.DeviceID, ur.PackageID, cat,
		ur.Note, string(payloadBytes), nowStr, nowStr); err != nil {
		return err
	}

	return tx.Commit()
}

func countPendingUnlockRequestsGlobal(ctx context.Context, db *sql.DB, now time.Time) (int, error) {
	var count int
	err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM mod_app_usage_unlock_requests
		WHERE status = 'pending' AND expires_at > ?
	`, store.FormatTime(now)).Scan(&count)
	return count, err
}

func countPendingUnlockRequestsByGroup(ctx context.Context, db *sql.DB, groupID string, now time.Time) (int, error) {
	var count int
	err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM mod_app_usage_unlock_requests
		WHERE group_id = ? AND status = 'pending' AND expires_at > ?
	`, groupID, store.FormatTime(now)).Scan(&count)
	return count, err
}
