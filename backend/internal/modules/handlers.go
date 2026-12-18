package modules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

// Handlers exposes the 4 dynamic module & extension event REST routes.
type Handlers struct {
	registry *Registry
	store    store.Store
	mw       *auth.Middleware
	alerts   AlertDispatcher
	realtime RealtimeBroadcaster
	metrics  ModuleMetrics
	clock    func() time.Time
}

// NewHandlers creates module HTTP handlers.
func NewHandlers(reg *Registry, st store.Store, mw *auth.Middleware, alerts AlertDispatcher, rt RealtimeBroadcaster, metrics ModuleMetrics, clock func() time.Time) *Handlers {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Handlers{
		registry: reg,
		store:    st,
		mw:       mw,
		alerts:   alerts,
		realtime: rt,
		metrics:  metrics,
		clock:    clock,
	}
}

// RegisterRoutes mounts GET/POST /api/v1/modules, PATCH /api/v1/modules/{module_id},
// and POST /api/v1/devices/{id}/extensions/{module_id}/events.
func (h *Handlers) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/modules", h.mw.RequireAuthenticated(h.handleListModules))
	mux.HandleFunc("POST /api/v1/modules", h.mw.RequireAdminOrOwner(h.handleCreateModule))
	mux.HandleFunc("PATCH /api/v1/modules/{module_id}", h.mw.RequireAdminOrOwner(h.handlePatchModule))
	mux.HandleFunc("POST /api/v1/devices/{id}/extensions/{module_id}/events", h.mw.RequireAuthenticated(h.handleExtensionEvent))
}

func (h *Handlers) handleListModules(w http.ResponseWriter, r *http.Request) {
	descs, err := h.registry.ListDescriptors(r.Context())
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list modules")
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"modules": descs,
	})
}

func (h *Handlers) handleCreateModule(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var req CreateDynamicModuleInput
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	desc, err := h.registry.CreateDynamicModule(r.Context(), p.UserID, req)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusCreated, desc)
}

func (h *Handlers) handlePatchModule(w http.ResponseWriter, r *http.Request) {
	moduleID := r.PathValue("module_id")
	var req PatchModuleInput
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	desc, err := h.registry.PatchModule(r.Context(), moduleID, req)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, desc)
}

func (h *Handlers) handleExtensionEvent(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	moduleID := r.PathValue("module_id")

	dev, err := h.mw.AuthorizeDeviceGuardianOrSelf(r.Context(), p, deviceID)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	desc, exists, err := h.registry.GetDescriptor(r.Context(), moduleID)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to look up module")
		return
	}
	if !exists {
		protocol.WriteError(w, http.StatusNotFound, "MODULE_NOT_FOUND", "module not found")
		return
	}
	if !desc.Enabled {
		protocol.WriteError(w, http.StatusConflict, "MODULE_DISABLED", "module is currently disabled")
		return
	}

	var req struct {
		EventID   string          `json:"event_id"`
		EventType string          `json:"event_type"`
		Severity  string          `json:"severity"`
		Title     string          `json:"title"`
		Message   string          `json:"message"`
		Payload   json.RawMessage `json:"payload"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	eventType := strings.TrimSpace(req.EventType)
	if eventType == "" || len(eventType) > 128 {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "event_type is required (1..128 chars)")
		return
	}

	severity := protocol.AlertSeverity(strings.ToLower(strings.TrimSpace(req.Severity)))
	if severity == "" {
		severity = protocol.SeverityInfo
	}
	if !severity.IsValid() {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "severity must be info, warning, or critical")
		return
	}

	payload := bytes.TrimSpace(req.Payload)
	if len(payload) == 0 {
		payload = json.RawMessage("{}")
	} else {
		var obj map[string]any
		if err := json.Unmarshal(payload, &obj); err != nil || obj == nil {
			protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "payload must be a JSON object")
			return
		}
	}

	eventID := strings.TrimSpace(req.EventID)
	if eventID == "" {
		eventID = "evt_" + uuid.NewString()
	} else if len(eventID) > 128 {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "event_id exceeds 128 characters")
		return
	}

	now := h.clock().UTC()
	inserted, err := h.store.TryRecordTelemetryEvent(r.Context(), dev.ID, eventID, "", moduleID, eventType, now)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to record extension event")
		return
	}
	if !inserted {
		if h.metrics != nil {
			h.metrics.AddEventsDeduplicated(1)
		}
		protocol.WriteJSON(w, http.StatusCreated, map[string]any{
			"event_id":      eventID,
			"alert_created": false,
		})
		return
	}

	alertCreated := false

	// If a compile-time GuardModule handles this module_id, route the telemetry envelope through it too.
	if builtinMod, ok := h.registry.Get(moduleID); ok {
		modAlerts, err := builtinMod.HandleTelemetry(r.Context(), dev.ID, protocol.TelemetryEnvelope{
			EventID:       eventID,
			DeviceID:      dev.ID,
			ModuleID:      moduleID,
			EventType:     eventType,
			SchemaVersion: 1,
			OccurredAt:    now,
			Payload:       payload,
		})
		if err != nil {
			_ = h.store.DeleteTelemetryDedup(r.Context(), dev.ID, eventID)
			protocol.WriteAPIError(w, err)
			return
		}
		for _, ma := range modAlerts {
			if ma.GroupID == "" {
				ma.GroupID = dev.GroupID
			}
			if ma.DeviceID == "" {
				ma.DeviceID = dev.ID
			}
			if ma.ModuleID == "" {
				ma.ModuleID = moduleID
			}
			if h.alerts != nil {
				if _, err := h.alerts.Dispatch(r.Context(), ma); err == nil {
					alertCreated = true
				}
			}
		}
	}

	if h.metrics != nil {
		h.metrics.AddEventsIngested(1)
	}

	// Emit a persisted alert/audit record so the event is immediately visible in Guardian Alerts and Admin Audit Stream.
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = fmt.Sprintf("%s: %s", desc.Name, eventType)
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		msg = fmt.Sprintf("Extension module %q emitted event %q on device %q", moduleID, eventType, dev.Name)
	}
	if !alertCreated && h.alerts != nil {
		if _, err := h.alerts.Dispatch(r.Context(), protocol.AlertEnvelope{
			GroupID:    dev.GroupID,
			DeviceID:   dev.ID,
			ModuleID:   moduleID,
			AlertType:  moduleID + "." + eventType,
			Severity:   severity,
			Title:      title,
			Message:    msg,
			OccurredAt: now,
			Payload:    payload,
		}); err == nil {
			alertCreated = true
		}
	}

	if h.realtime != nil {
		h.realtime.BroadcastGroupAndAdmin(dev.GroupID, protocol.EventExtensionEvent, protocol.ExtensionEventPayload{
			EventID:    eventID,
			DeviceID:   dev.ID,
			ModuleID:   moduleID,
			EventType:  eventType,
			Severity:   severity,
			Title:      title,
			OccurredAt: now,
			Payload:    payload,
		})
	}

	protocol.WriteJSON(w, http.StatusCreated, map[string]any{
		"event_id":      eventID,
		"alert_created": alertCreated,
	})
}
