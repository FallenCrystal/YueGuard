package telemetry

import (
	"net/http"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/protocol"
)

const maxTelemetryBodyBytes int64 = 4 << 20 // 4 MiB

// Handler exposes POST /api/v1/devices/{id}/telemetry.
type Handler struct {
	svc *Service
	mw  *auth.Middleware
}

// NewHandler constructs the telemetry HTTP handler.
func NewHandler(svc *Service, mw *auth.Middleware) *Handler {
	return &Handler{svc: svc, mw: mw}
}

// RegisterRoutes mounts the telemetry batch ingestion HTTP fallback route.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/devices/{id}/telemetry", h.mw.RequireAuthenticated(h.handleIngestBatch))
}

func (h *Handler) handleIngestBatch(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	dev, err := h.mw.AuthorizeDeviceSelfOnly(r.Context(), p, deviceID)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req BatchRequest
	if err := protocol.DecodeJSON(w, r, &req, maxTelemetryBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	res, err := h.svc.IngestBatch(r.Context(), dev.ID, dev.GroupID, req)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, res)
}
