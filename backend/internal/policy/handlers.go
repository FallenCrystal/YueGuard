package policy

import (
	"encoding/json"
	"net/http"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/protocol"
)

// Handlers mounts all 8 policy, extension config, grant, and offline-unlock-code REST routes.
type Handlers struct {
	svc *Service
	mw  *auth.Middleware
}

// NewHandlers constructs policy HTTP handlers.
func NewHandlers(svc *Service, mw *auth.Middleware) *Handlers {
	return &Handlers{svc: svc, mw: mw}
}

// RegisterRoutes mounts the 8 policy/grant endpoints onto apiMux.
func (h *Handlers) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/devices/{id}/policy", h.mw.RequireAuthenticated(h.handleGetPolicy))
	mux.HandleFunc("POST /api/v1/devices/{id}/policy/rules", h.mw.RequireGuardian(h.handleCreateRule))
	mux.HandleFunc("PUT /api/v1/devices/{id}/policy/rules/{rule_id}", h.mw.RequireGuardian(h.handleUpdateRule))
	mux.HandleFunc("DELETE /api/v1/devices/{id}/policy/rules/{rule_id}", h.mw.RequireGuardian(h.handleDeleteRule))
	mux.HandleFunc("PUT /api/v1/devices/{id}/extensions/{module_id}/config", h.mw.RequireGuardian(h.handleSetExtensionConfig))
	mux.HandleFunc("POST /api/v1/devices/{id}/grants", h.mw.RequireGuardian(h.handleCreateGrant))
	mux.HandleFunc("DELETE /api/v1/devices/{id}/grants/{grant_id}", h.mw.RequireGuardian(h.handleDeleteGrant))
	mux.HandleFunc("POST /api/v1/devices/{id}/offline-unlock-code", h.mw.RequireGuardian(h.handleOfflineUnlockCode))
}

func (h *Handlers) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	if _, err := h.mw.AuthorizeDeviceGuardianOrSelf(r.Context(), p, deviceID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	bundle, err := h.svc.GetPolicyBundle(r.Context(), deviceID)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	w.Header().Set("ETag", FormatETag(bundle.PolicyHash))
	w.Header().Set("Cache-Control", "no-cache")

	if ETagMatches(r.Header.Values("If-None-Match"), bundle.PolicyHash) {
		if h.svc.metrics != nil {
			h.svc.metrics.IncPolicy304Hits()
		}
		// Strictly 0 body bytes on 304 Not Modified!
		w.WriteHeader(http.StatusNotModified)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, bundle)
}

func (h *Handlers) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	if _, err := h.mw.AuthorizeDeviceGuardian(r.Context(), p, deviceID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		CreateRuleInput
		ExpectedPolicyVersion *int64 `json:"expected_policy_version"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	check, err := ExtractConcurrencyCheck(r, req.ExpectedPolicyVersion)
	if err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}

	rule, bundle, err := h.svc.CreateRule(r.Context(), deviceID, req.CreateRuleInput, check)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusCreated, map[string]any{
		"rule":           rule,
		"policy_version": bundle.PolicyVersion,
		"policy_hash":    bundle.PolicyHash,
	})
}

func (h *Handlers) handleUpdateRule(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	ruleID := r.PathValue("rule_id")
	if _, err := h.mw.AuthorizeDeviceGuardian(r.Context(), p, deviceID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		UpdateRuleInput
		ExpectedPolicyVersion *int64 `json:"expected_policy_version"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	check, err := ExtractConcurrencyCheck(r, req.ExpectedPolicyVersion)
	if err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}

	rule, bundle, err := h.svc.UpdateRule(r.Context(), deviceID, ruleID, req.UpdateRuleInput, check)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"rule":           rule,
		"policy_version": bundle.PolicyVersion,
		"policy_hash":    bundle.PolicyHash,
	})
}

func (h *Handlers) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	ruleID := r.PathValue("rule_id")
	if _, err := h.mw.AuthorizeDeviceGuardian(r.Context(), p, deviceID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		ExpectedPolicyVersion *int64 `json:"expected_policy_version"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, true); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	check, err := ExtractConcurrencyCheck(r, req.ExpectedPolicyVersion)
	if err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}

	bundle, err := h.svc.DeleteRule(r.Context(), deviceID, ruleID, check)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"policy_version": bundle.PolicyVersion,
		"policy_hash":    bundle.PolicyHash,
	})
}

func (h *Handlers) handleSetExtensionConfig(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	moduleID := r.PathValue("module_id")
	if _, err := h.mw.AuthorizeDeviceGuardian(r.Context(), p, deviceID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		Config                json.RawMessage `json:"config"`
		ExpectedPolicyVersion *int64          `json:"expected_policy_version"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	check, err := ExtractConcurrencyCheck(r, req.ExpectedPolicyVersion)
	if err != nil {
		protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}

	bundle, canonCfg, err := h.svc.SetExtensionConfig(r.Context(), deviceID, moduleID, req.Config, check)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"policy_version": bundle.PolicyVersion,
		"policy_hash":    bundle.PolicyHash,
		"config":         canonCfg,
	})
}

func (h *Handlers) handleCreateGrant(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	if _, err := h.mw.AuthorizeDeviceGuardian(r.Context(), p, deviceID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		ModuleID          string          `json:"module_id"`
		GrantType         string          `json:"grant_type"`
		DurationSec       int             `json:"duration_sec"`
		OverrideHardBlock bool            `json:"override_hard_block"`
		Payload           json.RawMessage `json:"payload"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	grant, ver, hash, err := h.svc.CreateGrantForDevice(r.Context(), modules.CreateGrantInput{
		DeviceID:          deviceID,
		ModuleID:          req.ModuleID,
		GrantType:         req.GrantType,
		DurationSec:       req.DurationSec,
		OverrideHardBlock: req.OverrideHardBlock,
		Payload:           req.Payload,
		CreatedBy:         p.UserID,
	})
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusCreated, map[string]any{
		"grant":          grant,
		"policy_version": ver,
		"policy_hash":    hash,
	})
}

func (h *Handlers) handleDeleteGrant(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	grantID := r.PathValue("grant_id")
	if _, err := h.mw.AuthorizeDeviceGuardian(r.Context(), p, deviceID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	ver, hash, err := h.svc.RevokeGrantForDevice(r.Context(), deviceID, grantID)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"policy_version": ver,
		"policy_hash":    hash,
	})
}

func (h *Handlers) handleOfflineUnlockCode(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	dev, err := h.mw.AuthorizeDeviceGuardian(r.Context(), p, deviceID)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		DurationBucketMin int `json:"duration_bucket_min"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	code, validUntil, err := h.svc.GenerateOfflineUnlockCode(r.Context(), dev, req.DurationBucketMin)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"code":                code,
		"duration_bucket_min": req.DurationBucketMin,
		"valid_until":         validUntil,
	})
}
