package appusage

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/protocol"
)

// groupPolicyBumper matches M1 *policy.Service.BumpPolicyForGroup without importing internal/policy
// or modifying Core interfaces. It bumps policy_version on paired group devices and pushes WS
// policy_update strictly to ACTIVE devices (0 bytes to STANDBY devices).
type groupPolicyBumper interface {
	BumpPolicyForGroup(ctx context.Context, groupID string) error
}

func (m *Module) bumpGroupPolicyForAppGroups(ctx context.Context, deps modules.ModuleDeps, groupID string) {
	if deps.Policy == nil {
		return
	}
	bumper, ok := deps.Policy.(groupPolicyBumper)
	if !ok {
		return
	}
	if err := bumper.BumpPolicyForGroup(ctx, groupID); err != nil && m.log != nil {
		m.log.Warn("failed to bump group policy after app_group mutation", "group_id", groupID, "err", err)
	}
}

// 1. PUT /api/v1/modules/app_usage/devices/{id}/apps (self device_token ONLY)
func (m *Module) handlePutDeviceApps(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	dev, err := deps.Auth.AuthorizeDeviceSelfOnly(r.Context(), p, r.PathValue("id"))
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		Apps []InstalledApp `json:"apps"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	if req.Apps == nil {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "apps array is required")
		return
	}
	if len(req.Apps) > 2000 {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "apps array exceeds maximum of 2000 items")
		return
	}

	clean := make([]InstalledApp, 0, len(req.Apps))
	for i, a := range req.Apps {
		pkg := strings.TrimSpace(a.PackageID)
		if n := utf8.RuneCountInString(pkg); n < 1 || n > 255 {
			protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("apps[%d].package_id is required (1..255 chars)", i))
			return
		}
		a.PackageID = pkg
		a.DisplayName = strings.TrimSpace(a.DisplayName)
		if a.Category != "" {
			a.Category = NormalizeCategory(a.Category)
			if !IsValidCategory(a.Category) {
				protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("apps[%d].category is invalid", i))
				return
			}
		} else {
			a.Category = "other"
		}
		clean = append(clean, a)
	}

	synced, err := upsertInstalledApps(r.Context(), m.getDB(), dev.ID, clean, m.now())
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to sync installed apps")
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"synced": synced,
	})
}

// 2. GET /api/v1/modules/app_usage/devices/{id}/apps (Guardian or self device_token)
func (m *Module) handleGetDeviceApps(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	dev, err := deps.Auth.AuthorizeDeviceGuardianOrSelf(r.Context(), p, r.PathValue("id"))
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	db := m.getDB()
	apps, err := listInstalledApps(r.Context(), db, dev.ID)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list installed apps")
		return
	}
	groups, err := listAppGroups(r.Context(), db, dev.GroupID)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list app groups")
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"apps":       apps,
		"app_groups": groups,
	})
}

// 3. PUT /api/v1/modules/app_usage/devices/{id}/apps/{pkg}/category (Guardian ONLY)
func (m *Module) handlePutAppCategory(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	dev, err := deps.Auth.AuthorizeDeviceGuardian(r.Context(), p, r.PathValue("id"))
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	pkg := strings.TrimSpace(r.PathValue("pkg"))
	if n := utf8.RuneCountInString(pkg); n < 1 || n > 255 {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "invalid package_id")
		return
	}

	var req struct {
		Category string `json:"category"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	cat := NormalizeCategory(req.Category)
	if !IsValidCategory(cat) {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "category must match ^[a-z][a-z0-9_-]{0,31}$")
		return
	}

	updatedAt, err := updateAppCategory(r.Context(), m.getDB(), dev.ID, pkg, cat, m.now())
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to update app category")
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"package_id": pkg,
		"category":   cat,
		"updated_at": updatedAt,
	})
}

// 4. GET /api/v1/modules/app_usage/groups/{gid}/app-groups (Guardian ONLY)
func (m *Module) handleListAppGroups(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	gid := r.PathValue("gid")
	if _, err := deps.Auth.AuthorizeGroupMember(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	groups, err := listAppGroups(r.Context(), m.getDB(), gid)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list app groups")
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"app_groups": groups,
	})
}

func decodeAndValidateAppGroupInput(w http.ResponseWriter, r *http.Request) (string, []string, error) {
	var req struct {
		Name     string   `json:"name"`
		Packages []string `json:"packages"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		return "", nil, err
	}
	name := strings.TrimSpace(req.Name)
	if n := utf8.RuneCountInString(name); n < 1 || n > 80 {
		return "", nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "name is required (1..80 chars)")
	}
	if len(req.Packages) > 500 {
		return "", nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "packages exceeds maximum of 500 items")
	}
	seen := make(map[string]struct{}, len(req.Packages))
	clean := make([]string, 0, len(req.Packages))
	for _, pkg := range req.Packages {
		pkg = strings.TrimSpace(pkg)
		if pkg == "" {
			continue
		}
		if utf8.RuneCountInString(pkg) > 255 {
			return "", nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "package_id exceeds 255 chars")
		}
		if _, dup := seen[pkg]; dup {
			continue
		}
		seen[pkg] = struct{}{}
		clean = append(clean, pkg)
	}
	return name, clean, nil
}

// 5. POST /api/v1/modules/app_usage/groups/{gid}/app-groups (Guardian ONLY)
func (m *Module) handleCreateAppGroup(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	gid := r.PathValue("gid")
	if _, err := deps.Auth.AuthorizeGroupMember(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	name, pkgs, err := decodeAndValidateAppGroupInput(w, r)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	ag, err := createAppGroup(r.Context(), m.getDB(), gid, name, pkgs, m.now())
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	m.bumpGroupPolicyForAppGroups(r.Context(), deps, gid)
	protocol.WriteJSON(w, http.StatusCreated, ag)
}

// 6. PUT /api/v1/modules/app_usage/groups/{gid}/app-groups/{agid} (Guardian ONLY)
func (m *Module) handleUpdateAppGroup(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	gid := r.PathValue("gid")
	if _, err := deps.Auth.AuthorizeGroupMember(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	name, pkgs, err := decodeAndValidateAppGroupInput(w, r)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	ag, err := updateAppGroup(r.Context(), m.getDB(), gid, r.PathValue("agid"), name, pkgs, m.now())
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	m.bumpGroupPolicyForAppGroups(r.Context(), deps, gid)
	protocol.WriteJSON(w, http.StatusOK, ag)
}

// 7. DELETE /api/v1/modules/app_usage/groups/{gid}/app-groups/{agid} (Guardian ONLY)
func (m *Module) handleDeleteAppGroup(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	gid := r.PathValue("gid")
	if _, err := deps.Auth.AuthorizeGroupMember(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	if err := deleteAppGroup(r.Context(), m.getDB(), gid, r.PathValue("agid")); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	m.bumpGroupPolicyForAppGroups(r.Context(), deps, gid)
	protocol.WriteJSON(w, http.StatusNoContent, nil)
}

// 8. GET /api/v1/modules/app_usage/devices/{id}/summary (Guardian or self device_token)
func (m *Module) handleGetSummary(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	dev, err := deps.Auth.AuthorizeDeviceGuardianOrSelf(r.Context(), p, r.PathValue("id"))
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	q := r.URL.Query()
	period := strings.ToLower(strings.TrimSpace(q.Get("period")))
	if period == "" {
		period = "daily"
	}
	dateStr := strings.TrimSpace(q.Get("date"))
	if dateStr == "" {
		loc := time.FixedZone("device", dev.TimezoneOffsetMin*60)
		dateStr = m.now().In(loc).Format("2006-01-02")
	}

	var bundle protocol.PolicyBundle
	if deps.Policy != nil {
		if b, err := deps.Policy.GetPolicyBundle(r.Context(), dev.ID); err == nil {
			bundle = b
		}
	}

	summary, err := getUsageSummary(r.Context(), m.getDB(), dev.ID, dev.GroupID, period, dateStr, bundle)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, summary)
}

func parseTimeFilterParam(raw string, tzOffsetMin int, endOfDay bool) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		u := t.UTC()
		return &u, nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		u := t.UTC()
		return &u, nil
	}
	if d, err := time.Parse("2006-01-02", raw); err == nil {
		loc := time.FixedZone("device", tzOffsetMin*60)
		localT := time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, loc)
		if endOfDay {
			localT = localT.Add(24*time.Hour - time.Microsecond)
		}
		u := localT.UTC()
		return &u, nil
	}
	return nil, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("invalid timestamp %q (expected RFC3339 or YYYY-MM-DD)", raw))
}

// 9. GET /api/v1/modules/app_usage/devices/{id}/timeline (Guardian or self device_token)
func (m *Module) handleGetTimeline(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	dev, err := deps.Auth.AuthorizeDeviceGuardianOrSelf(r.Context(), p, r.PathValue("id"))
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	q := r.URL.Query()
	fromT, err := parseTimeFilterParam(q.Get("from"), dev.TimezoneOffsetMin, false)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	toT, err := parseTimeFilterParam(q.Get("to"), dev.TimezoneOffsetMin, true)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	limit := 50
	if rawLim := strings.TrimSpace(q.Get("limit")); rawLim != "" {
		v, err := strconv.Atoi(rawLim)
		if err != nil || v < 1 || v > 200 {
			protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "limit must be an integer in 1..200")
			return
		}
		limit = v
	}

	var curTS, curID string
	if rawCur := strings.TrimSpace(q.Get("cursor")); rawCur != "" {
		curTS, curID, err = decodeTimelineCursor(rawCur)
		if err != nil {
			protocol.WriteAPIError(w, err)
			return
		}
	}

	cat := NormalizeCategory(q.Get("category"))
	items, nextCursor, err := getTimeline(r.Context(), m.getDB(), timelineFilter{
		DeviceID:  dev.ID,
		From:      fromT,
		To:        toT,
		PackageID: strings.TrimSpace(q.Get("package_id")),
		Category:  cat,
		CursorTS:  curTS,
		CursorID:  curID,
		Limit:     limit,
	})
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"items":       items,
		"next_cursor": nextCursor,
	})
}

// 10. GET /api/v1/modules/app_usage/devices/{id}/export (Guardian ONLY)
func (m *Module) handleExport(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	dev, err := deps.Auth.AuthorizeDeviceGuardian(r.Context(), p, r.PathValue("id"))
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "format must be json or csv")
		return
	}

	fromT, err := parseTimeFilterParam(q.Get("from"), dev.TimezoneOffsetMin, false)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	toT, err := parseTimeFilterParam(q.Get("to"), dev.TimezoneOffsetMin, true)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	sessions, enforcements, err := listExportData(r.Context(), m.getDB(), dev.ID, fromT, toT)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to export app usage data")
		return
	}

	if format == "csv" {
		var buf bytes.Buffer
		cw := csv.NewWriter(&buf)
		_ = cw.Write([]string{
			"record_type", "id", "occurred_at", "ended_at", "package_id",
			"display_name", "category", "duration_ms", "termination_reason",
			"event_type", "decision", "rule_id", "reason",
		})
		for _, s := range sessions {
			_ = cw.Write([]string{
				"session",
				sanitizeCSVCell(s.ID),
				s.StartedAt.UTC().Format(time.RFC3339),
				s.EndedAt.UTC().Format(time.RFC3339),
				sanitizeCSVCell(s.PackageID),
				sanitizeCSVCell(s.DisplayName),
				sanitizeCSVCell(s.Category),
				strconv.FormatInt(s.DurationMs, 10),
				sanitizeCSVCell(s.TerminationReason),
				EventTypeUsageSessionRecorded,
				"",
				"",
				"",
			})
		}
		for _, e := range enforcements {
			_ = cw.Write([]string{
				"enforcement",
				sanitizeCSVCell(e.ID),
				e.OccurredAt.UTC().Format(time.RFC3339),
				"",
				sanitizeCSVCell(e.PackageID),
				"",
				sanitizeCSVCell(e.Category),
				"",
				"",
				sanitizeCSVCell(e.EventType),
				sanitizeCSVCell(e.Decision),
				sanitizeCSVCell(e.RuleID),
				sanitizeCSVCell(e.Reason),
			})
		}
		cw.Flush()

		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="app_usage_%s.csv"`, dev.ID))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
		return
	}

	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="app_usage_%s.json"`, dev.ID))
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"device_id":          dev.ID,
		"from":               fromT,
		"to":                 toT,
		"exported_at":        m.now(),
		"sessions":           sessions,
		"enforcement_events": enforcements,
	})
}

// 11. POST /api/v1/modules/app_usage/devices/{id}/unlock-requests (self device_token ONLY)
func (m *Module) handleCreateUnlockRequest(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	dev, err := deps.Auth.AuthorizeDeviceSelfOnly(r.Context(), p, r.PathValue("id"))
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		PackageID    string `json:"package_id"`
		RequestedSec int    `json:"requested_sec"`
		Reason       string `json:"reason"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	pkg := strings.TrimSpace(req.PackageID)
	if n := utf8.RuneCountInString(pkg); n < 1 || n > 255 {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "package_id is required (1..255 chars)")
		return
	}
	if req.RequestedSec < 1 || req.RequestedSec > 86400 {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "requested_sec must be in 1..86400")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(reason) > 500 {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "reason must not exceed 500 chars")
		return
	}

	ttlSec := 900
	if deps.Policy != nil {
		if bundle, err := deps.Policy.GetPolicyBundle(r.Context(), dev.ID); err == nil {
			if rawCfg, ok := bundle.ExtensionConfigs[ModuleID]; ok && len(rawCfg) > 0 {
				var extCfg struct {
					DefaultUnlockTTLSec int `json:"default_unlock_ttl_sec"`
				}
				if err := json.Unmarshal(rawCfg, &extCfg); err == nil && extCfg.DefaultUnlockTTLSec >= 60 {
					ttlSec = extCfg.DefaultUnlockTTLSec
				}
			}
		}
	}

	ur, err := createUnlockRequest(r.Context(), m.getDB(), dev.ID, dev.GroupID, pkg, req.RequestedSec, reason, ttlSec, m.now())
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to create unlock request")
		return
	}

	if deps.Realtime != nil {
		deps.Realtime.BroadcastGroupAndAdmin(dev.GroupID, protocol.EventUnlockRequestCreated, protocol.UnlockRequestPayload{
			UnlockRequest: ur,
		})
	}
	protocol.WriteJSON(w, http.StatusCreated, ur)
}

// 12. GET /api/v1/modules/app_usage/groups/{gid}/unlock-requests (Guardian ONLY)
func (m *Module) handleListUnlockRequests(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	gid := r.PathValue("gid")
	if _, err := deps.Auth.AuthorizeGroupMember(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	q := r.URL.Query()
	statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if statusFilter != "" {
		switch statusFilter {
		case "pending", "approved", "denied", "expired":
		default:
			protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "status must be pending, approved, denied, or expired")
			return
		}
	}
	limit := 100
	if rawLim := strings.TrimSpace(q.Get("limit")); rawLim != "" {
		v, err := strconv.Atoi(rawLim)
		if err != nil || v < 1 || v > 500 {
			protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "limit must be in 1..500")
			return
		}
		limit = v
	}

	items, err := listUnlockRequestsByGroup(r.Context(), m.getDB(), gid, statusFilter, strings.TrimSpace(q.Get("device_id")), limit, m.now())
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list unlock requests")
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"unlock_requests": items,
	})
}

type unlockDecisionResponse struct {
	UnlockRequest UnlockRequest            `json:"unlock_request"`
	Grant         *protocol.TemporaryGrant `json:"grant"` // Explicitly emit null on deny!
	PolicyVersion int64                    `json:"policy_version"`
}

// 13. POST /api/v1/modules/app_usage/unlock-requests/{rid}/decision (Guardian ONLY; device_token -> 403)
func (m *Module) handleUnlockRequestDecision(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deps := m.getDeps()
	db := m.getDB()
	rid := r.PathValue("rid")

	// Load request first to verify existence (404) and enforce owning Guard Group isolation (403).
	existing, err := getUnlockRequestByID(r.Context(), db, rid)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	if _, err := deps.Auth.AuthorizeGroupMember(r.Context(), p, existing.GroupID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		Decision          string `json:"decision"`
		GrantedSec        *int   `json:"granted_sec"`
		OverrideHardBlock bool   `json:"override_hard_block"`
		Note              string `json:"note"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	if decision != "approve" && decision != "deny" {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "decision must be 'approve' or 'deny'")
		return
	}
	if req.GrantedSec != nil && (*req.GrantedSec < 1 || *req.GrantedSec > 604800) {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "granted_sec must be in 1..604800")
		return
	}
	note := strings.TrimSpace(req.Note)
	if utf8.RuneCountInString(note) > 500 {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "note must not exceed 500 chars")
		return
	}

	// Phase 1 (Tx 1): Atomically claim pending unlock request and COMMIT before calling Core PolicyMutator.
	now := m.now()
	ur, err := claimUnlockRequestDecision(r.Context(), db, rid, decision, req.GrantedSec, note, p.UserID, now)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	if decision == "deny" {
		var policyVer int64
		if deps.Policy != nil {
			if bundle, err := deps.Policy.GetPolicyBundle(r.Context(), ur.DeviceID); err == nil {
				policyVer = bundle.PolicyVersion
			}
		}
		if deps.Realtime != nil {
			deps.Realtime.BroadcastGroupAndAdmin(ur.GroupID, protocol.EventUnlockRequestResolved, protocol.UnlockRequestPayload{
				UnlockRequest: ur,
				Grant:         nil,
				PolicyVersion: policyVer,
			})
		}
		protocol.WriteJSON(w, http.StatusOK, unlockDecisionResponse{
			UnlockRequest: ur,
			Grant:         nil,
			PolicyVersion: policyVer,
		})
		return
	}

	// Phase 2 (OUTSIDE any SQLite tx!): Create TemporaryGrant via Core PolicyMutator.
	// Core atomically inserts into temporary_grants, bumps policy_version/policy_hash,
	// and pushes WS policy_update ONLY if device is ACTIVE (0 bytes if STANDBY).
	grantedSec := ur.RequestedSec
	if ur.GrantedSec != nil {
		grantedSec = *ur.GrantedSec
	}
	grantPayload, _ := json.Marshal(map[string]any{
		"package_id":        ur.PackageID,
		"unlock_request_id": ur.ID,
		"extra_sec":         grantedSec,
	})

	if deps.Policy == nil {
		compCtx, compCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
		revertUnlockRequestClaim(compCtx, db, ur.ID, m.now())
		compCancel()
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "policy service is not configured")
		return
	}

	grant, policyVer, _, err := deps.Policy.CreateGrantForDevice(r.Context(), modules.CreateGrantInput{
		DeviceID:          ur.DeviceID,
		ModuleID:          ModuleID,
		GrantType:         "extra_time",
		DurationSec:       grantedSec,
		OverrideHardBlock: req.OverrideHardBlock,
		Payload:           grantPayload,
		CreatedBy:         p.UserID,
	})
	if err != nil {
		// Compensate Phase 1 using a detached bounded context so client disconnects cannot strand the claim.
		compCtx, compCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
		revertUnlockRequestClaim(compCtx, db, ur.ID, m.now())
		compCancel()
		protocol.WriteAPIError(w, err)
		return
	}

	// Phase 3 (Tx 2): Persist grant_id and enforcement timeline event using a detached bounded context.
	attachCtx, attachCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	attachErr := attachUnlockRequestGrantAndEvent(attachCtx, db, ur, grant, m.now())
	attachCancel()
	if attachErr != nil {
		if m.log != nil {
			m.log.Warn("failed to attach grant_id to unlock request", "unlock_request_id", ur.ID, "err", attachErr)
		}
	}
	gidStr := grant.CanonicalID()
	ur.GrantID = &gidStr

	// Phase 4 (OUTSIDE tx): Broadcast unlock_request.resolved to Guardian & Admin realtime streams.
	if deps.Realtime != nil {
		deps.Realtime.BroadcastGroupAndAdmin(ur.GroupID, protocol.EventUnlockRequestResolved, protocol.UnlockRequestPayload{
			UnlockRequest: ur,
			Grant:         &grant,
			PolicyVersion: policyVer,
		})
	}

	protocol.WriteJSON(w, http.StatusOK, unlockDecisionResponse{
		UnlockRequest: ur,
		Grant:         &grant,
		PolicyVersion: policyVer,
	})
}

// sanitizeCSVCell neutralizes OWASP CSV/spreadsheet formula injection by prefixing
// a single quote whenever a cell begins with \t or \r, or its left-trimmed content
// begins with '=', '+', '-', or '@'. Standard RFC-4180 quoting is preserved by encoding/csv.
func sanitizeCSVCell(s string) string {
	if s == "" {
		return s
	}
	if s[0] == '\t' || s[0] == '\r' {
		return "'" + s
	}
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + s
		}
	}
	return s
}
