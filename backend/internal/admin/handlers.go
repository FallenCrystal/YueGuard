package admin

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/pairing"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

// FleetLiveInspector exposes live in-memory WS connection info without importing internal/presence.
type FleetLiveInspector interface {
	ActiveConnID(deviceID string) string
	IsWSConnected(deviceID string) bool
}

// DeviceRevoker revokes a device and closes its active WS with 4003 without importing internal/presence.
type DeviceRevoker interface {
	RevokeDevice(ctx context.Context, deviceID, reason string) error
}

// Handlers mounts all 5 Admin-only Backend Management Console API endpoints.
type Handlers struct {
	store     store.Store
	mw        *auth.Middleware
	registry  *modules.Registry
	metrics   *Metrics
	inspector FleetLiveInspector
	revoker   DeviceRevoker
	startedAt time.Time
	clock     func() time.Time
}

// NewHandlers constructs admin HTTP handlers.
func NewHandlers(
	st store.Store,
	mw *auth.Middleware,
	reg *modules.Registry,
	metrics *Metrics,
	inspector FleetLiveInspector,
	revoker DeviceRevoker,
	startedAt time.Time,
	clock func() time.Time,
) *Handlers {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	if startedAt.IsZero() {
		startedAt = clock().UTC()
	}
	return &Handlers{
		store:     st,
		mw:        mw,
		registry:  reg,
		metrics:   metrics,
		inspector: inspector,
		revoker:   revoker,
		startedAt: startedAt,
		clock:     clock,
	}
}

// RegisterRoutes mounts all 5 Admin routes strictly guarded by RequireAdmin (403 for non-admin & device_token).
func (h *Handlers) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/admin/overview", h.mw.RequireAdmin(h.handleOverview))
	mux.HandleFunc("GET /api/v1/admin/fleet", h.mw.RequireAdmin(h.handleFleet))
	mux.HandleFunc("GET /api/v1/admin/audit", h.mw.RequireAdmin(h.handleAudit))
	mux.HandleFunc("GET /api/v1/admin/metrics", h.mw.RequireAdmin(h.handleMetrics))
	mux.HandleFunc("POST /api/v1/admin/devices/{id}/revoke", h.mw.RequireAdmin(h.handleRevokeDevice))
}

func (h *Handlers) handleOverview(w http.ResponseWriter, r *http.Request) {
	counts, err := h.store.GetOverviewCounts(r.Context())
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load overview counts")
		return
	}

	// Ensure ALL 8 presence states are always present in by_state.
	byState := make(map[string]int, len(protocol.AllPresenceStates))
	for _, st := range protocol.AllPresenceStates {
		byState[string(st)] = counts.ByState[st]
	}

	pendingUnlock := 0
	registeredModules := 0
	if h.registry != nil {
		if n, err := h.registry.QueryOverviewHook(r.Context(), "pending_unlock_requests"); err == nil {
			pendingUnlock = n
		}
		if descs, err := h.registry.ListDescriptors(r.Context()); err == nil {
			registeredModules = len(descs)
		}
	}

	uptimeSec := int64(h.clock().UTC().Sub(h.startedAt).Seconds())
	if uptimeSec < 0 {
		uptimeSec = 0
	}

	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"total_devices":           counts.TotalDevices,
		"by_state":                byState,
		"unacknowledged_alerts":   counts.UnacknowledgedAlerts,
		"pending_unlock_requests": pendingUnlock,
		"registered_modules":      registeredModules,
		"uptime_sec":              uptimeSec,
	})
}

func (h *Handlers) handleFleet(w http.ResponseWriter, r *http.Request) {
	rows, err := h.store.ListAllFleetDevices(r.Context())
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list fleet devices")
		return
	}

	items := make([]protocol.FleetDeviceInspectorItem, 0, len(rows))
	for _, row := range rows {
		activeConnID := row.Presence.ActiveConnID
		wsConnected := false
		if h.inspector != nil {
			activeConnID = h.inspector.ActiveConnID(row.ID)
			wsConnected = h.inspector.IsWSConnected(row.ID)
		}
		items = append(items, protocol.FleetDeviceInspectorItem{
			DeviceSummary:     pairing.ToDeviceSummary(row.DeviceWithPresence),
			GroupName:         row.GroupName,
			ActiveConnID:      activeConnID,
			WSConnected:       wsConnected,
			InterruptionCount: row.InterruptionCount,
		})
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"devices": items,
	})
}

func (h *Handlers) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := store.AlertFilter{
		DeviceID: strings.TrimSpace(q.Get("device_id")),
		ModuleID: strings.TrimSpace(q.Get("module_id")),
		Limit:    100,
	}
	if sev := strings.TrimSpace(q.Get("severity")); sev != "" {
		if !protocol.AlertSeverity(sev).IsValid() {
			protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "severity must be info, warning, or critical")
			return
		}
		filter.Severity = sev
	}
	if limitStr := strings.TrimSpace(q.Get("limit")); limitStr != "" {
		n, err := strconv.Atoi(limitStr)
		if err != nil || n < 1 || n > 500 {
			protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "limit must be an integer between 1 and 500")
			return
		}
		filter.Limit = n
	}

	events, err := h.store.ListGlobalAuditAlerts(r.Context(), filter)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list global audit events")
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"events": events,
	})
}

func (h *Handlers) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if h.metrics == nil {
		protocol.WriteJSON(w, http.StatusOK, MetricsSnapshot{})
		return
	}
	protocol.WriteJSON(w, http.StatusOK, h.metrics.Snapshot())
}

func (h *Handlers) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("id")
	if h.revoker == nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "device revoker unavailable")
		return
	}
	if err := h.revoker.RevokeDevice(r.Context(), deviceID, "admin_revoked"); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"presence_state": protocol.StateUnpaired,
	})
}
