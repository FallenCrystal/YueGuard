package appusage_test

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/modules/appusage"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/server"
	"github.com/fallencrystal/yueguard/internal/store"
)

type testEnv struct {
	srv      *server.Server
	httpSrv  *httptest.Server
	st       store.Store
	now      time.Time
	nowMu    sync.Mutex
	baseURL  string
	wsURL    string
	client   *http.Client
	adminJWT string
	groupAID string
	otherJWT string
	groupBID string
	deviceID string
	devToken string
}

func (e *testEnv) clock() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *testEnv) advanceClock(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

func setupTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "appusage_test.db")
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}

	cfg := config.Default()
	cfg.AllowPublicRegistration = true
	cfg.DBPath = dbPath
	cfg.JWTSecret = "test-secret-appusage-m2"
	cfg.HeartbeatIntervalSec = 5
	cfg.HeartbeatTimeoutSec = 15
	cfg.GraceWindowSec = 3
	cfg.ClockSkewThresholdSec = 60

	env := &testEnv{
		st:     st,
		now:    time.Date(2026, 6, 16, 12, 0, 0, 0, time.UTC),
		client: &http.Client{Timeout: 5 * time.Second},
	}

	srv, err := server.New(ctx, cfg, st, server.WithClock(env.clock))
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { srv.Close() })

	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)

	env.srv = srv
	env.httpSrv = hs
	env.baseURL = hs.URL
	env.wsURL = "ws" + strings.TrimPrefix(hs.URL, "http")

	// Register Guardian A (Admin + Group A OWNER)
	var regA struct {
		AccessToken string `json:"access_token"`
		Group       struct {
			ID string `json:"id"`
		} `json:"group"`
	}
	code := env.doJSON(t, "POST", "/api/v1/auth/register", "", map[string]any{
		"email":        "guarda@example.com",
		"password":     "SecurePass123!",
		"display_name": "Guard A",
		"group_name":   "Family A",
	}, &regA)
	if code != http.StatusCreated {
		t.Fatalf("register A status %d", code)
	}
	env.adminJWT = regA.AccessToken
	env.groupAID = regA.Group.ID

	// Register Guardian B (Group B OWNER)
	var regB struct {
		AccessToken string `json:"access_token"`
		Group       struct {
			ID string `json:"id"`
		} `json:"group"`
	}
	code = env.doJSON(t, "POST", "/api/v1/auth/register", "", map[string]any{
		"email":        "guardb@example.com",
		"password":     "SecurePass123!",
		"display_name": "Guard B",
		"group_name":   "Family B",
	}, &regB)
	if code != http.StatusCreated {
		t.Fatalf("register B status %d", code)
	}
	env.otherJWT = regB.AccessToken
	env.groupBID = regB.Group.ID

	// Pair Device 1 under Group A
	var pairTok struct {
		Code string `json:"code"`
	}
	code = env.doJSON(t, "POST", "/api/v1/groups/"+env.groupAID+"/pairing-tokens", env.adminJWT, map[string]any{"ttl_sec": 600}, &pairTok)
	if code != http.StatusCreated {
		t.Fatalf("create pairing token status %d", code)
	}
	var pairResp struct {
		Device struct {
			ID string `json:"id"`
		} `json:"device"`
		DeviceToken string `json:"device_token"`
	}
	code = env.doJSON(t, "POST", "/api/v1/devices/pair", "", map[string]any{
		"code":         pairTok.Code,
		"device_name":  "Kid Phone",
		"platform":     "android",
		"app_version":  "1.0.0",
		"capabilities": []string{"core.presence.v1", "app_usage.recording.v1", "app_usage.quota.v1"},
	}, &pairResp)
	if code != http.StatusCreated {
		t.Fatalf("pair device status %d", code)
	}
	env.deviceID = pairResp.Device.ID
	env.devToken = pairResp.DeviceToken

	return env
}

func (e *testEnv) doJSON(t *testing.T, method, path, token string, body any, dst any) int {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.baseURL+path, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if dst != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			t.Fatalf("unmarshal %s %s (status %d) body %q: %v", method, path, resp.StatusCode, string(raw), err)
		}
	}
	return resp.StatusCode
}

func (e *testEnv) doRaw(t *testing.T, method, path, token string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, e.baseURL+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, raw
}

func TestAppUsageRoutesPolicyTelemetryAnalyticsAndUnlockFlow(t *testing.T) {
	env := setupTestEnv(t)

	// 0. Verify app_usage is registered in /api/v1/modules & /healthz
	var health struct {
		RegisteredModules []string `json:"registered_modules"`
	}
	if code := env.doJSON(t, "GET", "/healthz", "", nil, &health); code != http.StatusOK {
		t.Fatalf("healthz status %d", code)
	}
	foundMod := false
	for _, m := range health.RegisteredModules {
		if m == "app_usage" {
			foundMod = true
		}
	}
	if !foundMod {
		t.Fatalf("expected app_usage in registered_modules, got %v", health.RegisteredModules)
	}

	// 1. Installed Apps Inventory & Category Override Preservation + RBAC
	appsPath := "/api/v1/modules/app_usage/devices/" + env.deviceID + "/apps"
	// Guardian cannot PUT device apps (self-only -> 403)
	if code := env.doJSON(t, "PUT", appsPath, env.adminJWT, map[string]any{"apps": []any{}}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for guardian PUT apps, got %d", code)
	}
	// Device PUT apps -> 200
	var syncResp struct {
		Synced int `json:"synced"`
	}
	code := env.doJSON(t, "PUT", appsPath, env.devToken, map[string]any{
		"apps": []map[string]any{
			{"package_id": "com.game.alpha", "display_name": "Alpha Game", "category": "other", "is_system_app": false, "version_name": "1.2"},
			{"package_id": "com.edu.math", "display_name": "Math Tutor", "category": "education", "is_system_app": false, "version_name": "2.0"},
		},
	}, &syncResp)
	if code != http.StatusOK || syncResp.Synced != 2 {
		t.Fatalf("expected 200 synced=2, got %d %+v", code, syncResp)
	}

	// Guardian overrides category for com.game.alpha -> games; device_token -> 403
	catPath := appsPath + "/com.game.alpha/category"
	if code := env.doJSON(t, "PUT", catPath, env.devToken, map[string]any{"category": "games"}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for device PUT category, got %d", code)
	}
	if code := env.doJSON(t, "PUT", catPath, env.otherJWT, map[string]any{"category": "games"}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-group PUT category, got %d", code)
	}
	if code := env.doJSON(t, "PUT", catPath, env.adminJWT, map[string]any{"category": "games"}, nil); code != http.StatusOK {
		t.Fatalf("expected 200 for guardian PUT category, got %d", code)
	}

	// Device re-syncs apps with old category "other" -> override "games" MUST be preserved!
	if code := env.doJSON(t, "PUT", appsPath, env.devToken, map[string]any{
		"apps": []map[string]any{
			{"package_id": "com.game.alpha", "display_name": "Alpha Game", "category": "other", "version_name": "1.3"},
		},
	}, nil); code != http.StatusOK {
		t.Fatalf("re-sync apps failed: %d", code)
	}
	var appsList struct {
		Apps      []appusage.InstalledApp `json:"apps"`
		AppGroups []appusage.AppGroup     `json:"app_groups"`
	}
	if code := env.doJSON(t, "GET", appsPath, env.adminJWT, nil, &appsList); code != http.StatusOK {
		t.Fatalf("GET apps failed: %d", code)
	}
	for _, a := range appsList.Apps {
		if a.PackageID == "com.game.alpha" && a.Category != "games" {
			t.Fatalf("category override clobbered: got %q, want games", a.Category)
		}
	}

	// 2. App Groups CRUD + Duplicate 409 + Cross-group 403
	agBase := "/api/v1/modules/app_usage/groups/" + env.groupAID + "/app-groups"
	if code := env.doJSON(t, "GET", agBase, env.otherJWT, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 cross-group app-groups, got %d", code)
	}
	var ag appusage.AppGroup
	if code := env.doJSON(t, "POST", agBase, env.adminJWT, map[string]any{
		"name":     "Games",
		"packages": []string{"com.game.alpha", "com.game.beta", "com.game.alpha"},
	}, &ag); code != http.StatusCreated || len(ag.Packages) != 2 {
		t.Fatalf("create app group failed: %d %+v", code, ag)
	}
	// Duplicate name (case-insensitive) -> 409
	if code := env.doJSON(t, "POST", agBase, env.adminJWT, map[string]any{
		"name":     "games",
		"packages": []string{"com.game.c"},
	}, nil); code != http.StatusConflict {
		t.Fatalf("expected 409 duplicate app group, got %d", code)
	}
	// Update app group
	if code := env.doJSON(t, "PUT", agBase+"/"+ag.ID, env.adminJWT, map[string]any{
		"name":     "All Games",
		"packages": []string{"com.game.alpha"},
	}, &ag); code != http.StatusOK || ag.Name != "All Games" {
		t.Fatalf("update app group failed: %d %+v", code, ag)
	}

	// 3. Policy Rules Validation & Priority Coexistence (POST & PUT)
	rulesPath := "/api/v1/devices/" + env.deviceID + "/policy/rules"
	// Removed category target -> 400
	if code := env.doJSON(t, "POST", rulesPath, env.adminJWT, map[string]any{
		"module_id":      "app_usage",
		"rule_type":      "blocklist",
		"schema_version": 1,
		"enabled":        true,
		"priority":       100,
		"payload":        map[string]any{"target": map[string]any{"type": "category", "value": "games"}, "action": "hard_block"},
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for category target, got %d", code)
	}
	// Removed legacy rule_type -> 400
	if code := env.doJSON(t, "POST", rulesPath, env.adminJWT, map[string]any{
		"module_id":      "app_usage",
		"rule_type":      "app_block",
		"schema_version": 1,
		"enabled":        true,
		"priority":       100,
		"payload":        map[string]any{"package_id": "com.game.blocked", "action": "hard_block"},
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for legacy app_block, got %d", code)
	}
	// Create daily_quota on Games app_group
	var quotaResp struct {
		Rule protocol.PolicyRule `json:"rule"`
	}
	if code := env.doJSON(t, "POST", rulesPath, env.adminJWT, map[string]any{
		"module_id":      "app_usage",
		"rule_type":      "daily_quota",
		"schema_version": 1,
		"enabled":        true,
		"priority":       100,
		"payload": map[string]any{
			"target":              map[string]any{"type": "app_group", "value": ag.ID},
			"quota_mode":          "shared",
			"weekday_limit_sec":   3600,
			"weekend_limit_sec":   7200,
			"warn_thresholds_sec": []int{300, 60},
			"action":              "hard_block",
		},
	}, &quotaResp); code != http.StatusCreated {
		t.Fatalf("create daily_quota failed: %d", code)
	}
	// Create blocklist for com.game.blocked (priority 100)
	var blockResp struct {
		Rule protocol.PolicyRule `json:"rule"`
	}
	if code := env.doJSON(t, "POST", rulesPath, env.adminJWT, map[string]any{
		"module_id":      "app_usage",
		"rule_type":      "blocklist",
		"schema_version": 1,
		"enabled":        true,
		"priority":       100,
		"payload": map[string]any{
			"target": map[string]any{"type": "packages", "packages": []string{"com.game.blocked"}},
			"action": "hard_block",
		},
	}, &blockResp); code != http.StatusCreated {
		t.Fatalf("create blocklist failed: %d", code)
	}
	// Higher-priority temporary allowlist on the same package coexists (201, resolved by priority)
	var alResp struct {
		Rule protocol.PolicyRule `json:"rule"`
	}
	if code := env.doJSON(t, "POST", rulesPath, env.adminJWT, map[string]any{
		"module_id":      "app_usage",
		"rule_type":      "allowlist",
		"schema_version": 1,
		"enabled":        true,
		"priority":       200,
		"payload": map[string]any{
			"target":           map[string]any{"type": "packages", "packages": []string{"com.game.blocked"}},
			"days_of_week":     []int{6, 7},
			"start_local_time": "14:00",
			"end_local_time":   "16:00",
			"effective_from":   "2026-06-15",
			"effective_to":     "2026-06-30",
			"bypass_quotas":    false,
		},
	}, &alResp); code != http.StatusCreated {
		t.Fatalf("create coexisting allowlist failed: %d", code)
	}
	// Edit allowlist via PUT
	if code := env.doJSON(t, "PUT", rulesPath+"/"+alResp.Rule.ID, env.adminJWT, map[string]any{
		"module_id":      "app_usage",
		"rule_type":      "allowlist",
		"schema_version": 1,
		"enabled":        false,
		"priority":       250,
		"payload": map[string]any{
			"target":           map[string]any{"type": "packages", "packages": []string{"com.game.blocked", "com.game.extra"}},
			"days_of_week":     []int{6, 7},
			"start_local_time": "15:00",
			"end_local_time":   "17:00",
		},
	}, nil); code != http.StatusOK {
		t.Fatalf("edit allowlist via PUT failed: %d", code)
	}

	// 4. Telemetry Ingestion (midnight-splitting + alerts + tamper.auth_failed + usage.updated WS!)
	// Connect Guardian WS first to observe live usage.updated & alert.created & unlock_request.*
	gWS, _, err := websocket.DefaultDialer.Dial(env.wsURL+"/api/v1/ws/guardian?token="+env.adminJWT, nil)
	if err != nil {
		t.Fatalf("dial guardian ws: %v", err)
	}
	defer func() { _ = gWS.Close() }()
	// Consume initial snapshot
	var initSnap protocol.RealtimeEvent
	_ = gWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err := gWS.ReadJSON(&initSnap); err != nil || initSnap.Type != protocol.EventSnapshot {
		t.Fatalf("expected initial guardian snapshot, got %+v err=%v", initSnap, err)
	}

	// Submit telemetry batch:
	// - Session 1: crosses local midnight in UTC+8 (2026-06-15 23:50 to 2026-06-16 00:15 = 1500000ms)
	// - Session 2: prior week 2026-06-08 10:00 UTC+8 (600000ms) for weekly delta verification
	// - soft_block_bypassed -> warning alert
	// - offline_unlock_redeemed -> info alert
	// - tamper.auth_failed -> critical alert with module_id="core"
	nowWall := env.clock()
	telPath := "/api/v1/devices/" + env.deviceID + "/telemetry"
	var batchRes struct {
		Accepted     int `json:"accepted"`
		Deduplicated int `json:"deduplicated"`
	}
	tz := 480
	code = env.doJSON(t, "POST", telPath, env.devToken, map[string]any{
		"batch_id":         "b_appusage_1",
		"device_wall_time": nowWall,
		"events": []map[string]any{
			{
				"event_id":       "ev_sess_midnight",
				"module_id":      "app_usage",
				"event_type":     "usage_session_recorded",
				"schema_version": 1,
				"occurred_at":    time.Date(2026, 6, 15, 16, 15, 0, 0, time.UTC),
				"payload": map[string]any{
					"session_id":          "sess_mid_1",
					"package_id":          "com.game.alpha",
					"display_name":        "Alpha Game",
					"category":            "other",
					"started_at":          time.Date(2026, 6, 15, 15, 50, 0, 0, time.UTC).Format(time.RFC3339),
					"ended_at":            time.Date(2026, 6, 15, 16, 15, 0, 0, time.UTC).Format(time.RFC3339),
					"duration_ms":         1500000, // 10m on June 15 + 15m on June 16
					"timezone_offset_min": tz,
					"termination_reason":  "app_switched",
				},
			},
			{
				"event_id":       "ev_sess_prior_week",
				"module_id":      "app_usage",
				"event_type":     "usage_session_recorded",
				"schema_version": 1,
				"occurred_at":    time.Date(2026, 6, 8, 2, 10, 0, 0, time.UTC),
				"payload": map[string]any{
					"session_id":          "sess_pw_1",
					"package_id":          "com.edu.math",
					"display_name":        "Math Tutor",
					"category":            "education",
					"started_at":          time.Date(2026, 6, 8, 2, 0, 0, 0, time.UTC).Format(time.RFC3339),
					"duration_ms":         600000, // 10m on 2026-06-08
					"timezone_offset_min": tz,
					"termination_reason":  "screen_off_standby",
				},
			},
			{
				"event_id":       "ev_bypass_1",
				"module_id":      "app_usage",
				"event_type":     "soft_block_bypassed",
				"schema_version": 1,
				"occurred_at":    nowWall.Add(-30 * time.Second),
				"payload":        map[string]any{"package_id": "com.game.alpha", "rule_id": quotaResp.Rule.ID, "reason": "user_continue"},
			},
			{
				"event_id":       "ev_off_unlock_1",
				"module_id":      "app_usage",
				"event_type":     "offline_unlock_redeemed",
				"schema_version": 1,
				"occurred_at":    nowWall.Add(-20 * time.Second),
				"payload":        map[string]any{"package_id": "com.game.alpha", "duration_bucket_min": 15},
			},
			{
				"event_id":       "ev_offline_pin_tamper",
				"module_id":      "app_usage",
				"event_type":     "tamper.auth_failed",
				"schema_version": 1,
				"occurred_at":    nowWall.Add(-10 * time.Second),
				"payload":        map[string]any{"device_name": "Kid Phone", "failed_attempts": 3, "retry_after_sec": 30, "verified_offline": true},
			},
		},
	}, &batchRes)
	if code != http.StatusOK || batchRes.Accepted != 5 || batchRes.Deduplicated != 0 {
		t.Fatalf("telemetry batch failed: status=%d res=%+v", code, batchRes)
	}

	// Verify alerts persisted (including tamper.auth_failed with module_id=="core"!)
	var alertsResp struct {
		Alerts []protocol.AlertEnvelope `json:"alerts"`
	}
	if code := env.doJSON(t, "GET", "/api/v1/groups/"+env.groupAID+"/alerts", env.adminJWT, nil, &alertsResp); code != http.StatusOK {
		t.Fatalf("GET alerts failed: %d", code)
	}
	seenAlertTypes := map[string]string{}
	for _, a := range alertsResp.Alerts {
		seenAlertTypes[a.AlertType] = a.ModuleID
	}
	if seenAlertTypes["app_usage.soft_block_bypassed"] != "app_usage" {
		t.Fatalf("missing soft_block_bypassed alert: %+v", seenAlertTypes)
	}
	if seenAlertTypes["app_usage.offline_unlock_redeemed"] != "app_usage" {
		t.Fatalf("missing offline_unlock_redeemed alert: %+v", seenAlertTypes)
	}
	if seenAlertTypes["tamper.auth_failed"] != "core" {
		t.Fatalf("expected tamper.auth_failed alert with module_id=core, got %+v", seenAlertTypes)
	}

	// Verify Guardian WS received usage.updated & alert.created events
	sawUsageUpdated := false
	for i := 0; i < 8; i++ {
		_ = gWS.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		var ev protocol.RealtimeEvent
		if err := gWS.ReadJSON(&ev); err != nil {
			break
		}
		if ev.Type == protocol.EventUsageUpdated {
			sawUsageUpdated = true
		}
	}
	if !sawUsageUpdated {
		t.Fatalf("expected usage.updated event on Guardian WS")
	}

	// 5. Daily & Weekly Analytics Summary Verification (exact midnight split + prior-week delta + category override + quota %)
	var daily16 appusage.UsageSummaryResponse
	if code := env.doJSON(t, "GET", "/api/v1/modules/app_usage/devices/"+env.deviceID+"/summary?period=daily&date=2026-06-16", env.adminJWT, nil, &daily16); code != http.StatusOK {
		t.Fatalf("GET daily summary failed: %d", code)
	}
	if daily16.TotalDurationMs != 900000 || daily16.PriorPeriodDurationMs != 600000 || daily16.DeltaMs != 300000 {
		t.Fatalf("unexpected daily 2026-06-16 totals: total=%d prior=%d delta=%d", daily16.TotalDurationMs, daily16.PriorPeriodDurationMs, daily16.DeltaMs)
	}
	if len(daily16.HourlyMs) != 24 || daily16.HourlyMs[0] != 900000 {
		t.Fatalf("unexpected hourly_ms[0]: %v", daily16.HourlyMs)
	}
	if len(daily16.ByApp) != 1 || daily16.ByApp[0].Category != "games" || daily16.ByApp[0].DailyLimitSec == nil || *daily16.ByApp[0].DailyLimitSec != 3600 || daily16.ByApp[0].DailyLimitMode == "" || daily16.ByApp[0].UtilizationPct != 25.0 {
		t.Fatalf("unexpected by_app: %+v", daily16.ByApp)
	}

	var weekly16 appusage.UsageSummaryResponse
	if code := env.doJSON(t, "GET", "/api/v1/modules/app_usage/devices/"+env.deviceID+"/summary?period=weekly&date=2026-06-16", env.adminJWT, nil, &weekly16); code != http.StatusOK {
		t.Fatalf("GET weekly summary failed: %d", code)
	}
	// Week 2026-06-10..2026-06-16 has 1500000ms; prior week 2026-06-03..2026-06-09 has 600000ms -> delta=900000ms
	if weekly16.TotalDurationMs != 1500000 || weekly16.PriorPeriodDurationMs != 600000 || weekly16.DeltaMs != 900000 || len(weekly16.DailyBreakdown) != 7 {
		t.Fatalf("unexpected weekly summary: %+v", weekly16)
	}

	// 6. Cursor-paginated Timeline & JSON/CSV Export
	var page1 struct {
		Items      []appusage.TimelineItem `json:"items"`
		NextCursor string                  `json:"next_cursor"`
	}
	if code := env.doJSON(t, "GET", "/api/v1/modules/app_usage/devices/"+env.deviceID+"/timeline?limit=2", env.adminJWT, nil, &page1); code != http.StatusOK || len(page1.Items) != 2 || page1.NextCursor == "" {
		t.Fatalf("timeline page 1 failed: code=%d len=%d cursor=%q", code, len(page1.Items), page1.NextCursor)
	}
	var page2 struct {
		Items      []appusage.TimelineItem `json:"items"`
		NextCursor string                  `json:"next_cursor"`
	}
	if code := env.doJSON(t, "GET", "/api/v1/modules/app_usage/devices/"+env.deviceID+"/timeline?limit=2&cursor="+page1.NextCursor, env.adminJWT, nil, &page2); code != http.StatusOK || len(page2.Items) != 2 {
		t.Fatalf("timeline page 2 failed: code=%d len=%d", code, len(page2.Items))
	}
	if page2.Items[0].ID == page1.Items[1].ID {
		t.Fatalf("cursor pagination overlapped!")
	}

	// Export RBAC (device_token -> 403) + JSON + CSV parsing
	exportPath := "/api/v1/modules/app_usage/devices/" + env.deviceID + "/export"
	if status, _, _ := env.doRaw(t, "GET", exportPath+"?format=csv", env.devToken); status != http.StatusForbidden {
		t.Fatalf("expected 403 for device export, got %d", status)
	}
	status, hdr, csvBytes := env.doRaw(t, "GET", exportPath+"?format=csv", env.adminJWT)
	if status != http.StatusOK || !strings.HasPrefix(hdr.Get("Content-Type"), "text/csv") {
		t.Fatalf("CSV export failed: status=%d ct=%q", status, hdr.Get("Content-Type"))
	}
	csvRows, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil || len(csvRows) < 5 {
		t.Fatalf("invalid CSV export: err=%v rows=%d", err, len(csvRows))
	}

	// 7. Unlock Request Lifecycle, Overview Hooks (Global & Tenant Isolation), Concurrent Decision & STANDBY 0-Push!
	ulrPath := "/api/v1/modules/app_usage/devices/" + env.deviceID + "/unlock-requests"
	var ulr1 appusage.UnlockRequest
	if code := env.doJSON(t, "POST", ulrPath, env.devToken, map[string]any{
		"package_id":    "com.game.alpha",
		"requested_sec": 900,
		"reason":        "Finish level",
	}, &ulr1); code != http.StatusCreated || ulr1.Status != "pending" {
		t.Fatalf("create unlock request failed: %d %+v", code, ulr1)
	}

	// Check Admin global overview hook == 1 AND Guardian Group B snapshot == 0 (tenant isolation!)
	var adminOv struct {
		PendingUnlockRequests int `json:"pending_unlock_requests"`
	}
	if code := env.doJSON(t, "GET", "/api/v1/admin/overview", env.adminJWT, nil, &adminOv); code != http.StatusOK || adminOv.PendingUnlockRequests != 1 {
		t.Fatalf("expected admin pending_unlock_requests=1, got %d %+v", code, adminOv)
	}
	gBWS, _, err := websocket.DefaultDialer.Dial(env.wsURL+"/api/v1/ws/guardian?token="+env.otherJWT, nil)
	if err != nil {
		t.Fatalf("dial group B ws: %v", err)
	}
	defer func() { _ = gBWS.Close() }()
	var snapB struct {
		Type    string                   `json:"type"`
		Payload protocol.SnapshotPayload `json:"payload"`
	}
	_ = gBWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := gBWS.ReadJSON(&snapB); err != nil || snapB.Payload.PendingUnlockRequests != 0 {
		t.Fatalf("expected Group B pending_unlock_requests=0, got %+v err=%v", snapB, err)
	}

	// device_token attempting /decision -> 403
	decPath := "/api/v1/modules/app_usage/unlock-requests/" + ulr1.ID + "/decision"
	if code := env.doJSON(t, "POST", decPath, env.devToken, map[string]any{"decision": "approve"}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for device decision, got %d", code)
	}
	// Cross-group Guardian attempting /decision -> 403
	if code := env.doJSON(t, "POST", decPath, env.otherJWT, map[string]any{"decision": "approve"}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-group decision, got %d", code)
	}

	// Connect Device WS (ACTIVE) so we verify live policy_update push on approve!
	dWS, _, err := websocket.DefaultDialer.Dial(env.wsURL+"/api/v1/ws/device", http.Header{"Authorization": {"Bearer " + env.devToken}})
	if err != nil {
		t.Fatalf("dial device ws: %v", err)
	}
	defer func() { _ = dWS.Close() }()
	perms := protocol.DefaultDevicePermissions()
	if err := dWS.WriteJSON(protocol.HelloMessage{
		Type:              protocol.MsgTypeHello,
		ConnectionID:      "conn_appusage_1",
		PolicyVersion:     0,
		TimezoneOffsetMin: 480,
		DeviceWallTime:    &nowWall,
		Permissions:       &perms,
	}); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	var hAck protocol.HelloAckMessage
	_ = dWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := dWS.ReadJSON(&hAck); err != nil || hAck.Type != protocol.MsgTypeHelloAck {
		t.Fatalf("expected hello_ack, got %+v err=%v", hAck, err)
	}

	// Concurrent 2-way approval race -> exactly 1×200 and 1×409!
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			codes[idx] = env.doJSON(t, "POST", decPath, env.adminJWT, map[string]any{
				"decision":    "approve",
				"granted_sec": 600,
				"note":        "10 min bonus",
			}, nil)
		}(i)
	}
	wg.Wait()
	if !((codes[0] == 200 && codes[1] == 409) || (codes[0] == 409 && codes[1] == 200)) {
		t.Fatalf("expected concurrent decision race to yield 1x200 & 1x409, got %v", codes)
	}

	// ACTIVE device WS MUST receive live policy_update containing the new TemporaryGrant!
	var polPush protocol.PolicyUpdateMessage
	_ = dWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := dWS.ReadJSON(&polPush); err != nil || polPush.Type != protocol.MsgTypePolicyUpdate || polPush.PolicyBundle == nil || len(polPush.PolicyBundle.ActiveGrants) != 1 {
		t.Fatalf("expected active WS policy_update with 1 grant, got %+v err=%v", polPush, err)
	}

	// Verify deny emits explicit "grant": null and TTL expiration returns 410 GONE
	var ulr2 appusage.UnlockRequest
	_ = env.doJSON(t, "POST", ulrPath, env.devToken, map[string]any{"package_id": "com.game.alpha", "requested_sec": 300}, &ulr2)
	var denyRaw map[string]any
	if code := env.doJSON(t, "POST", "/api/v1/modules/app_usage/unlock-requests/"+ulr2.ID+"/decision", env.adminJWT, map[string]any{"decision": "deny", "note": "Homework first"}, &denyRaw); code != http.StatusOK {
		t.Fatalf("deny failed: %d", code)
	}
	if v, exists := denyRaw["grant"]; !exists || v != nil {
		t.Fatalf("expected explicit grant: null on deny, got %+v", denyRaw)
	}

	// Transition device to STANDBY, create & approve unlock request -> ZERO WS bytes pushed!
	if err := dWS.WriteJSON(protocol.StateTransitionMessage{
		Type:     protocol.MsgTypeStateTransition,
		StateSeq: 1,
		ToState:  protocol.StateStandby,
		Reason:   "screen_off",
	}); err != nil {
		t.Fatalf("write standby transition: %v", err)
	}
	var stAck protocol.StandbyAckMessage
	_ = dWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := dWS.ReadJSON(&stAck); err != nil || stAck.Type != protocol.MsgTypeStandbyAck {
		t.Fatalf("expected standby_ack, got %+v err=%v", stAck, err)
	}
	var ulr3 appusage.UnlockRequest
	_ = env.doJSON(t, "POST", ulrPath, env.devToken, map[string]any{"package_id": "com.game.alpha", "requested_sec": 300}, &ulr3)
	if code := env.doJSON(t, "POST", "/api/v1/modules/app_usage/unlock-requests/"+ulr3.ID+"/decision", env.adminJWT, map[string]any{"decision": "approve", "granted_sec": 300}, nil); code != http.StatusOK {
		t.Fatalf("approve in standby failed: %d", code)
	}
	// Assert NO WS frame sent to STANDBY device!
	_ = dWS.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, msg, err := dWS.ReadMessage(); err == nil {
		t.Fatalf("STANDBY device unexpectedly received WS push: %s", string(msg))
	}

	// TTL expiration check: create ulr4, advance clock by 20m -> 410 GONE
	var ulr4 appusage.UnlockRequest
	_ = env.doJSON(t, "POST", ulrPath, env.devToken, map[string]any{"package_id": "com.game.alpha", "requested_sec": 300}, &ulr4)
	env.advanceClock(20 * time.Minute)
	if code := env.doJSON(t, "POST", "/api/v1/modules/app_usage/unlock-requests/"+ulr4.ID+"/decision", env.adminJWT, map[string]any{"decision": "approve"}, nil); code != http.StatusGone {
		t.Fatalf("expected 410 GONE for expired unlock request, got %d", code)
	}

	// Delete App Group
	if code := env.doJSON(t, "DELETE", agBase+"/"+ag.ID, env.adminJWT, nil, nil); code != http.StatusNoContent {
		t.Fatalf("delete app group failed: %d", code)
	}
	if code := env.doJSON(t, "DELETE", agBase+"/"+ag.ID, env.adminJWT, nil, nil); code != http.StatusNotFound {
		t.Fatalf("delete missing app group expected 404, got %d", code)
	}

	// Ensure unused import warning doesn't happen
	_ = fmt.Sprintf("verified %d unlock requests", 4)
}

func TestAppUsageEdgeCasesMonthlyExportAndIdempotency(t *testing.T) {
	env := setupTestEnv(t)
	nowWall := env.clock()
	telPath := "/api/v1/devices/" + env.deviceID + "/telemetry"

	// Send session with session_id="dup_sess_1" under event_id="ev_dup_a"
	var b1 struct {
		Accepted     int `json:"accepted"`
		Deduplicated int `json:"deduplicated"`
	}
	if code := env.doJSON(t, "POST", telPath, env.devToken, map[string]any{
		"batch_id": "b_dup_1", "device_wall_time": nowWall,
		"events": []map[string]any{{
			"event_id": "ev_dup_a", "module_id": "app_usage", "event_type": "usage_session_recorded",
			"schema_version": 1, "occurred_at": nowWall,
			"payload": map[string]any{
				"session_id": "dup_sess_1", "package_id": "com.video.tube", "display_name": "Tube",
				"category": "video", "duration_ms": 600000, "timezone_offset_min": 0, "termination_reason": "checkpoint_flush",
			},
		}},
	}, &b1); code != http.StatusOK || b1.Accepted != 1 {
		t.Fatalf("first session batch failed: %d %+v", code, b1)
	}

	// Send SAME session_id="dup_sess_1" under a DIFFERENT event_id="ev_dup_b" -> rollups MUST NOT double-count!
	if code := env.doJSON(t, "POST", telPath, env.devToken, map[string]any{
		"batch_id": "b_dup_2", "device_wall_time": nowWall,
		"events": []map[string]any{{
			"event_id": "ev_dup_b", "module_id": "app_usage", "event_type": "usage_session_recorded",
			"schema_version": 1, "occurred_at": nowWall,
			"payload": map[string]any{
				"session_id": "dup_sess_1", "package_id": "com.video.tube", "display_name": "Tube",
				"category": "video", "duration_ms": 600000, "timezone_offset_min": 0, "termination_reason": "checkpoint_flush",
			},
		}},
	}, nil); code != http.StatusOK {
		t.Fatalf("second session batch failed: %d", code)
	}

	// Monthly summary MUST show 600000ms (NOT 1200000ms!) and exactly 30 daily_breakdown entries!
	var monthly appusage.UsageSummaryResponse
	if code := env.doJSON(t, "GET", "/api/v1/modules/app_usage/devices/"+env.deviceID+"/summary?period=monthly&date=2026-06-16", env.adminJWT, nil, &monthly); code != http.StatusOK {
		t.Fatalf("GET monthly summary failed: %d", code)
	}
	if monthly.TotalDurationMs != 600000 || len(monthly.DailyBreakdown) != 30 {
		t.Fatalf("unexpected monthly summary (double-count check): total=%d days=%d", monthly.TotalDurationMs, len(monthly.DailyBreakdown))
	}

	// JSON export check
	var exp struct {
		DeviceID string                      `json:"device_id"`
		Sessions []appusage.ExportSessionRow `json:"sessions"`
	}
	if code := env.doJSON(t, "GET", "/api/v1/modules/app_usage/devices/"+env.deviceID+"/export?format=json&from=2026-06-15&to=2026-06-17", env.adminJWT, nil, &exp); code != http.StatusOK || exp.DeviceID != env.deviceID || len(exp.Sessions) != 1 {
		t.Fatalf("JSON export failed: code=%d exp=%+v", code, exp)
	}

	// Defensive validation via /extensions/app_usage/events (bypasses ValidateTelemetry, hits HandleTelemetry directly!)
	if code := env.doJSON(t, "POST", "/api/v1/devices/"+env.deviceID+"/extensions/app_usage/events", env.devToken, map[string]any{
		"event_type": "usage_session_recorded",
		"payload":    map[string]any{"package_id": "com.bad", "duration_ms": 0},
	}, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 from HandleTelemetry defensive validation, got %d", code)
	}

	// Unlock request list status filter & lazy TTL expiration
	ulrPath := "/api/v1/modules/app_usage/devices/" + env.deviceID + "/unlock-requests"
	_ = env.doJSON(t, "POST", ulrPath, env.devToken, map[string]any{"package_id": "com.video.tube", "requested_sec": 300}, nil)
	var listPending struct {
		UnlockRequests []appusage.UnlockRequest `json:"unlock_requests"`
	}
	if code := env.doJSON(t, "GET", "/api/v1/modules/app_usage/groups/"+env.groupAID+"/unlock-requests?status=pending", env.adminJWT, nil, &listPending); code != http.StatusOK || len(listPending.UnlockRequests) != 1 {
		t.Fatalf("expected 1 pending unlock request, got %d %+v", code, listPending)
	}
	env.advanceClock(20 * time.Minute)
	var listExpired struct {
		UnlockRequests []appusage.UnlockRequest `json:"unlock_requests"`
	}
	if code := env.doJSON(t, "GET", "/api/v1/modules/app_usage/groups/"+env.groupAID+"/unlock-requests?status=expired", env.adminJWT, nil, &listExpired); code != http.StatusOK || len(listExpired.UnlockRequests) != 1 {
		t.Fatalf("expected 1 lazy-expired unlock request, got %d %+v", code, listExpired)
	}
}

func TestAppUsageCrossTenantSameSessionAndEventIDIsolationAndDisplayNamePreservation(t *testing.T) {
	env := setupTestEnv(t)
	nowWall := env.clock()

	// Pair Device B under completely separate Guard Group B.
	var pairTokB struct {
		Code string `json:"code"`
	}
	if code := env.doJSON(t, "POST", "/api/v1/groups/"+env.groupBID+"/pairing-tokens", env.otherJWT, map[string]any{"ttl_sec": 600}, &pairTokB); code != http.StatusCreated {
		t.Fatalf("create Group B pairing token failed: %d", code)
	}
	var pairResB struct {
		Device      protocol.DeviceSummary `json:"device"`
		DeviceToken string                 `json:"device_token"`
	}
	if code := env.doJSON(t, "POST", "/api/v1/devices/pair", "", map[string]any{
		"code": pairTokB.Code, "device_name": "Device B", "platform": "linux", "app_version": "1.0.0",
	}, &pairResB); code != http.StatusCreated {
		t.Fatalf("pair Device B failed: %d", code)
	}
	devBID := pairResB.Device.ID
	devBToken := pairResB.DeviceToken

	// Both Device A (Group A) and Device B (Group B) submit the EXACT SAME event_id AND session_id!
	var resA, resB struct {
		Accepted     int `json:"accepted"`
		Deduplicated int `json:"deduplicated"`
	}
	if code := env.doJSON(t, "POST", "/api/v1/devices/"+env.deviceID+"/telemetry", env.devToken, map[string]any{
		"batch_id": "b_cross_a", "device_wall_time": nowWall,
		"events": []map[string]any{{
			"event_id": "evt_shared_1", "module_id": "app_usage", "event_type": "usage_session_recorded",
			"schema_version": 1, "occurred_at": nowWall,
			"payload": map[string]any{
				"session_id": "sess_shared_1", "package_id": "com.game.a", "display_name": "Game A",
				"category": "games", "duration_ms": 600000, "timezone_offset_min": 0, "termination_reason": "app_switched",
			},
		}},
	}, &resA); code != http.StatusOK || resA.Accepted != 1 || resA.Deduplicated != 0 {
		t.Fatalf("Device A telemetry failed: %d %+v", code, resA)
	}

	if code := env.doJSON(t, "POST", "/api/v1/devices/"+devBID+"/telemetry", devBToken, map[string]any{
		"batch_id": "b_cross_b", "device_wall_time": nowWall,
		"events": []map[string]any{{
			"event_id": "evt_shared_1", "module_id": "app_usage", "event_type": "usage_session_recorded",
			"schema_version": 1, "occurred_at": nowWall,
			"payload": map[string]any{
				"session_id": "sess_shared_1", "package_id": "com.game.b", "display_name": "Game B",
				"category": "games", "duration_ms": 900000, "timezone_offset_min": 0, "termination_reason": "app_switched",
			},
		}},
	}, &resB); code != http.StatusOK || resB.Accepted != 1 || resB.Deduplicated != 0 {
		t.Fatalf("Device B telemetry failed: %d %+v", code, resB)
	}

	// Verify BOTH devices persisted their sessions & rollups cleanly!
	var sumA, sumB appusage.UsageSummaryResponse
	if code := env.doJSON(t, "GET", "/api/v1/modules/app_usage/devices/"+env.deviceID+"/summary?period=daily&date=2026-06-16", env.adminJWT, nil, &sumA); code != http.StatusOK || sumA.TotalDurationMs != 600000 {
		t.Fatalf("expected Device A summary 600000ms, got code=%d total=%d", code, sumA.TotalDurationMs)
	}
	if code := env.doJSON(t, "GET", "/api/v1/modules/app_usage/devices/"+devBID+"/summary?period=daily&date=2026-06-16", env.otherJWT, nil, &sumB); code != http.StatusOK || sumB.TotalDurationMs != 900000 {
		t.Fatalf("expected Device B summary 900000ms (must NOT be dropped by Device A session_id!), got code=%d total=%d", code, sumB.TotalDurationMs)
	}

	// Same-device duplicate session_id under a DIFFERENT event_id MUST remain double-idempotent!
	if code := env.doJSON(t, "POST", "/api/v1/devices/"+env.deviceID+"/telemetry", env.devToken, map[string]any{
		"batch_id": "b_same_dev_dup", "device_wall_time": nowWall,
		"events": []map[string]any{{
			"event_id": "evt_shared_2", "module_id": "app_usage", "event_type": "usage_session_recorded",
			"schema_version": 1, "occurred_at": nowWall,
			"payload": map[string]any{
				"session_id": "sess_shared_1", "package_id": "com.game.a", "display_name": "Game A",
				"category": "games", "duration_ms": 600000, "timezone_offset_min": 0, "termination_reason": "app_switched",
			},
		}},
	}, nil); code != http.StatusOK {
		t.Fatalf("same-device duplicate session_id telemetry failed: %d", code)
	}
	if code := env.doJSON(t, "GET", "/api/v1/modules/app_usage/devices/"+env.deviceID+"/summary?period=daily&date=2026-06-16", env.adminJWT, nil, &sumA); code != http.StatusOK || sumA.TotalDurationMs != 600000 {
		t.Fatalf("same-device duplicate session_id MUST remain double-idempotent (600000ms), got %d", sumA.TotalDurationMs)
	}

	// Polish 3: upsertInstalledApps preserves existing friendly display_name when subsequent sync omits display_name.
	appsPath := "/api/v1/modules/app_usage/devices/" + env.deviceID + "/apps"
	if code := env.doJSON(t, "PUT", appsPath, env.devToken, map[string]any{
		"apps": []map[string]any{
			{"package_id": "com.friendly.app", "display_name": "Super Friendly App", "category": "education"},
		},
	}, nil); code != http.StatusOK {
		t.Fatalf("first PUT apps failed: %d", code)
	}
	if code := env.doJSON(t, "PUT", appsPath, env.devToken, map[string]any{
		"apps": []map[string]any{
			{"package_id": "com.friendly.app", "display_name": "", "category": "education"},
		},
	}, nil); code != http.StatusOK {
		t.Fatalf("second PUT apps (empty display_name) failed: %d", code)
	}
	var appsResp struct {
		Apps []appusage.InstalledApp `json:"apps"`
	}
	if code := env.doJSON(t, "GET", appsPath, env.adminJWT, nil, &appsResp); code != http.StatusOK {
		t.Fatalf("GET apps failed: %d", code)
	}
	foundFriendly := false
	for _, a := range appsResp.Apps {
		if a.PackageID == "com.friendly.app" {
			foundFriendly = true
			if a.DisplayName != "Super Friendly App" {
				t.Fatalf("expected existing display_name 'Super Friendly App' preserved, got %q", a.DisplayName)
			}
		}
	}
	if !foundFriendly {
		t.Fatalf("com.friendly.app missing from GET /apps")
	}
}

func TestAppUsageAppGroupMutationPushesActiveOnlyZeroBytesStandby(t *testing.T) {
	env := setupTestEnv(t)

	// Connect device WS -> ACTIVE
	dWS, _, err := websocket.DefaultDialer.Dial(env.wsURL+"/api/v1/ws/device?token="+env.devToken, nil)
	if err != nil {
		t.Fatalf("dial device ws: %v", err)
	}
	defer func() { _ = dWS.Close() }()
	wall := env.clock()
	_ = dWS.WriteJSON(protocol.HelloMessage{
		Type: protocol.MsgTypeHello, ProtocolVersion: 1, ConnectionID: "conn_ag_push_1",
		Platform: "linux", AppVersion: "1.0.0", Capabilities: []string{"app_usage.quota.v1"},
		DeviceWallTime: &wall, Permissions: &protocol.DevicePermissions{UsageStats: true, Overlay: true, Accessibility: true},
	})
	_ = dWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := dWS.ReadMessage(); err != nil {
		t.Fatalf("read hello_ack: %v", err)
	}

	agBase := "/api/v1/modules/app_usage/groups/" + env.groupAID + "/app-groups"
	var ag appusage.AppGroup
	if code := env.doJSON(t, "POST", agBase, env.adminJWT, map[string]any{
		"name": "Live Group", "packages": []string{"com.ag.one"},
	}, &ag); code != http.StatusCreated {
		t.Fatalf("POST app-group failed: %d", code)
	}

	expectPolicyPush := func(label string) int64 {
		t.Helper()
		_ = dWS.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, raw, err := dWS.ReadMessage()
		if err != nil {
			t.Fatalf("%s: expected WS policy_update on ACTIVE device, err=%v", label, err)
		}
		var msg protocol.PolicyUpdateMessage
		if err := json.Unmarshal(raw, &msg); err != nil || msg.Type != protocol.MsgTypePolicyUpdate || msg.PolicyBundle == nil {
			t.Fatalf("%s: expected policy_update frame, got %s", label, string(raw))
		}
		return msg.PolicyBundle.PolicyVersion
	}

	v1 := expectPolicyPush("POST app-group")
	if code := env.doJSON(t, "PUT", agBase+"/"+ag.ID, env.adminJWT, map[string]any{
		"name": "Live Group", "packages": []string{"com.ag.one", "com.ag.two"},
	}, &ag); code != http.StatusOK {
		t.Fatalf("PUT app-group failed: %d", code)
	}
	v2 := expectPolicyPush("PUT app-group")
	if v2 <= v1 {
		t.Fatalf("expected policy_version to advance on PUT app-group: v1=%d v2=%d", v1, v2)
	}

	// Transition device to STANDBY -> DELETE app-group MUST emit 0 bytes to STANDBY device!
	_ = dWS.WriteJSON(protocol.StateTransitionMessage{
		Type: protocol.MsgTypeStateTransition, StateSeq: 1, ToState: protocol.StateStandby, Reason: "screen_off",
	})
	_ = dWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := dWS.ReadMessage(); err != nil { // standby_ack
		t.Fatalf("read standby_ack: %v", err)
	}
	if code := env.doJSON(t, "DELETE", agBase+"/"+ag.ID, env.adminJWT, nil, nil); code != http.StatusNoContent {
		t.Fatalf("DELETE app-group failed: %d", code)
	}
	_ = dWS.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, raw, err := dWS.ReadMessage(); err == nil {
		t.Fatalf("STANDBY device unexpectedly received WS push on DELETE app-group: %s", string(raw))
	}

	// Verify policy_version WAS bumped in SQLite so next wake syncs it!
	var bundle protocol.PolicyBundle
	if code := env.doJSON(t, "GET", "/api/v1/devices/"+env.deviceID+"/policy", env.adminJWT, nil, &bundle); code != http.StatusOK || bundle.PolicyVersion <= v2 {
		t.Fatalf("expected policy_version > %d after DELETE app-group in STANDBY, got code=%d v=%d", v2, code, bundle.PolicyVersion)
	}
}

func TestCSVExportFormulaInjectionNeutralizationAndRFC4180(t *testing.T) {
	env := setupTestEnv(t)
	nowWall := env.clock().UTC().Format(time.RFC3339)

	cases := []struct {
		id          string
		pkg         string
		displayName string
		category    string
		wantCell    string
	}{
		{"s_eq", "com.csv.cmd", `=CMD|'/C calc'!A0`, "games", `'=CMD|'/C calc'!A0`},
		{"s_plus", "com.csv.plus", "+1+1", "games", "'+1+1"},
		{"s_at", "com.csv.at", "@SUM(A1:A2)", "social", "'@SUM(A1:A2)"},
		{"s_minus", "com.csv.minus", "-2+3", "social", "'-2+3"},
		{"s_lead_space", "com.csv.space", "  =1+1", "games", "'=1+1"},
		{"s_lead_tab", "com.csv.tab", "\t=1+1", "games", "'=1+1"},
		{"s_lead_cr", "com.csv.cr", "\r+2+2", "games", "'+2+2"},
		{"s_rfc4180", "com.csv.rfc", "Game, \"Super\" Edition\nLine2", "games", "Game, \"Super\" Edition\nLine2"},
	}

	events := make([]map[string]any, 0, len(cases))
	for i, tc := range cases {
		events = append(events, map[string]any{
			"event_id":       fmt.Sprintf("evt_csv_%d", i),
			"module_id":      "app_usage",
			"event_type":     "usage_session_recorded",
			"schema_version": 1,
			"occurred_at":    nowWall,
			"payload": map[string]any{
				"session_id":          tc.id,
				"package_id":          tc.pkg,
				"display_name":        tc.displayName,
				"category":            tc.category,
				"duration_ms":         15000,
				"timezone_offset_min": 0,
				"termination_reason":  "app_switched",
			},
		})
	}
	if code := env.doJSON(t, "POST", "/api/v1/devices/"+env.deviceID+"/telemetry", env.devToken, map[string]any{
		"batch_id":         "batch_csv_sec",
		"device_wall_time": nowWall,
		"events":           events,
	}, nil); code != http.StatusOK {
		t.Fatalf("ingest CSV test events failed: %d", code)
	}

	req, _ := http.NewRequest("GET", env.baseURL+"/api/v1/modules/app_usage/devices/"+env.deviceID+"/export?format=csv", nil)
	req.Header.Set("Authorization", "Bearer "+env.adminJWT)
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("GET csv export: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("csv export status=%d, want 200", resp.StatusCode)
	}
	rawCSV, _ := io.ReadAll(resp.Body)
	rows, err := csv.NewReader(strings.NewReader(string(rawCSV))).ReadAll()
	if err != nil {
		t.Fatalf("parse RFC-4180 CSV: %v\nraw:\n%s", err, string(rawCSV))
	}
	if len(rows) != 1+len(cases) {
		t.Fatalf("expected %d CSV rows, got %d", 1+len(cases), len(rows))
	}

	// Build map pkg -> display_name cell (col 4 = package_id, col 5 = display_name).
	gotByPkg := make(map[string]string, len(cases))
	for _, row := range rows[1:] {
		if len(row) != len(rows[0]) {
			t.Fatalf("RFC-4180 column count mismatch: want %d got %d (%v)", len(rows[0]), len(row), row)
		}
		gotByPkg[row[4]] = row[5]
		// Ensure NO data cell starts with raw formula trigger chars (=, +, -, @, \t, \r).
		for _, cell := range row {
			if cell != "" && strings.ContainsAny(cell[:1], "=+-@\t\r") {
				t.Fatalf("unneutralized CSV formula cell detected: %q", cell)
			}
		}
	}
	for _, tc := range cases {
		got, ok := gotByPkg[tc.pkg]
		if !ok {
			t.Fatalf("missing exported row for package %s", tc.pkg)
		}
		if got != tc.wantCell {
			t.Fatalf("pkg %s display_name cell = %q, want %q", tc.pkg, got, tc.wantCell)
		}
	}
}

