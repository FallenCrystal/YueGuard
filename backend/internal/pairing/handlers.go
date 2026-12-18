package pairing

import (
	"net/http"
	"strings"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/protocol"
)

// Handlers mounts pairing and device read REST routes.
type Handlers struct {
	svc *Service
	mw  *auth.Middleware
}

// NewHandlers constructs pairing HTTP handlers.
func NewHandlers(svc *Service, mw *auth.Middleware) *Handlers {
	return &Handlers{svc: svc, mw: mw}
}

// RegisterRoutes mounts all 4 pairing and device read endpoints.
func (h *Handlers) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/groups/{gid}/pairing-tokens", h.mw.RequireGuardian(h.handleCreatePairingToken))
	mux.HandleFunc("POST /api/v1/devices/pair", h.handlePairDevice)
	mux.HandleFunc("GET /api/v1/groups/{gid}/devices", h.mw.RequireGuardian(h.handleListGroupDevices))
	mux.HandleFunc("GET /api/v1/devices/{id}", h.mw.RequireAuthenticated(h.handleGetDeviceDetail))
}

func requestBaseURL(r *http.Request) string {
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return ""
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		scheme = "https"
	}
	return scheme + "://" + host
}

func (h *Handlers) handleCreatePairingToken(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	gid := r.PathValue("gid")
	if _, err := h.mw.AuthorizeGroupMember(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		TTLSec *int   `json:"ttl_sec"`
		Label  string `json:"label"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, true); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	resp, err := h.svc.CreatePairingToken(r.Context(), gid, p.UserID, req.TTLSec, req.Label, requestBaseURL(r))
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusCreated, resp)
}

func (h *Handlers) handlePairDevice(w http.ResponseWriter, r *http.Request) {
	var req PairDeviceRequest
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	resp, err := h.svc.RedeemPairingCode(r.Context(), req)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusCreated, resp)
}

func (h *Handlers) handleListGroupDevices(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	gid := r.PathValue("gid")
	if _, err := h.mw.AuthorizeGroupMember(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	devices, err := h.svc.ListGroupDevices(r.Context(), gid)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"devices": devices,
	})
}

func (h *Handlers) handleGetDeviceDetail(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	if _, err := h.mw.AuthorizeDeviceGuardianOrSelf(r.Context(), p, deviceID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	detail, err := h.svc.GetDeviceDetail(r.Context(), deviceID)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, detail)
}
