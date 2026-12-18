package auth

import (
	"net/http"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

// Handlers exposes all HTTP endpoints for auth, guard groups, and Guardian protection PIN.
type Handlers struct {
	svc *Service
	mw  *Middleware
}

// NewHandlers constructs auth HTTP handlers.
func NewHandlers(svc *Service, mw *Middleware) *Handlers {
	return &Handlers{svc: svc, mw: mw}
}

// RegisterRoutes mounts all 9 auth/group/PIN routes onto apiMux.
func (h *Handlers) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/auth/register", h.handleRegister)
	mux.HandleFunc("POST /api/v1/auth/login", h.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/refresh", h.handleRefresh)
	mux.HandleFunc("POST /api/v1/auth/logout", h.mw.RequireGuardian(h.handleLogout))
	mux.HandleFunc("GET /api/v1/auth/me", h.mw.RequireGuardian(h.handleMe))
	mux.HandleFunc("GET /api/v1/groups/{gid}", h.mw.RequireGuardian(h.handleGetGroup))
	mux.HandleFunc("POST /api/v1/groups/{gid}/members", h.mw.RequireGuardian(h.handleAddGroupMember))
	mux.HandleFunc("PUT /api/v1/groups/{gid}/protection-pin", h.mw.RequireGuardian(h.handleSetProtectionPIN))
	mux.HandleFunc("POST /api/v1/devices/{id}/verify-pin", h.mw.RequireAuthenticated(h.handleVerifyDevicePIN))
}

func (h *Handlers) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		GroupName   string `json:"group_name"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	resp, err := h.svc.Register(r.Context(), req.Email, req.Password, req.DisplayName, req.GroupName)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusCreated, resp)
}

func (h *Handlers) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	resp, err := h.svc.Login(r.Context(), req.Email, req.Password)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handlers) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	resp, err := h.svc.Refresh(r.Context(), req.RefreshToken)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handlers) handleLogout(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, true); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	if err := h.svc.Logout(r.Context(), p.UserID, req.RefreshToken); err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to logout")
		return
	}
	protocol.WriteJSON(w, http.StatusNoContent, nil)
}

func (h *Handlers) handleMe(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	resp, err := h.svc.GetMe(r.Context(), p.UserID)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handlers) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	gid := r.PathValue("gid")
	if _, err := h.mw.AuthorizeGroupMember(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	resp, err := h.svc.GetGroupDetail(r.Context(), gid)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handlers) handleAddGroupMember(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	gid := r.PathValue("gid")
	if _, err := h.mw.AuthorizeGroupOwner(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	var req struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	member, err := h.svc.AddGroupMember(r.Context(), gid, req.Email, req.Role)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusCreated, member)
}

func (h *Handlers) handleSetProtectionPIN(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	gid := r.PathValue("gid")
	if _, err := h.mw.AuthorizeGroupMember(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	var req struct {
		PIN string `json:"pin"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	resp, err := h.svc.SetProtectionPIN(r.Context(), gid, req.PIN)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handlers) handleVerifyDevicePIN(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	dev, err := h.mw.AuthorizeDeviceGuardianOrSelf(r.Context(), p, deviceID)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	var req struct {
		PIN string `json:"pin"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	res, err := h.svc.VerifyDevicePIN(r.Context(), dev, req.PIN)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	if res.Valid {
		protocol.WriteJSON(w, http.StatusOK, map[string]any{"valid": true})
		return
	}
	if res.Locked {
		protocol.WriteErrorWithExtra(w, http.StatusTooManyRequests, "PIN_LOCKED", "too many failed PIN attempts; verification temporarily locked", map[string]any{
			"retry_after_sec":    res.RetryAfterSec,
			"attempts_remaining": 0,
		})
		return
	}
	protocol.WriteErrorWithExtra(w, http.StatusUnauthorized, "INVALID_PIN", "invalid Guardian protection PIN", map[string]any{
		"attempts_remaining": res.AttemptsRemaining,
	})
}
