package agent

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/fallencrystal/yueguard/internal/protocol"
)

// ControlServer exposes all 15 frozen /control/* local HTTP endpoints driving genuine
// DeviceMonitorAdapter, NetworkGate, and shared app_usage 9-tier evaluation.
type ControlServer struct {
	rt      *AgentRuntime
	adapter DeviceMonitorAdapter
	mux     *http.ServeMux
}

// NewControlServer constructs the local HTTP control server handler.
func NewControlServer(rt *AgentRuntime) *ControlServer {
	cs := &ControlServer{
		rt:      rt,
		adapter: NewControlAdapter(rt),
		mux:     http.NewServeMux(),
	}
	cs.registerRoutes()
	return cs
}

// Handler returns the http.Handler for the control server.
func (c *ControlServer) Handler() http.Handler {
	return c.mux
}

func (c *ControlServer) registerRoutes() {
	c.mux.HandleFunc("GET /control/status", c.handleStatus)
	c.mux.HandleFunc("POST /control/pair", c.handlePair)
	c.mux.HandleFunc("POST /control/app-switch", c.handleAppSwitch)
	c.mux.HandleFunc("POST /control/tick", c.handleTick)
	c.mux.HandleFunc("POST /control/standby/enter", c.handleStandbyEnter)
	c.mux.HandleFunc("POST /control/standby/wake", c.handleStandbyWake)
	c.mux.HandleFunc("POST /control/permissions", c.handlePermissions)
	c.mux.HandleFunc("POST /control/clock-skew", c.handleClockSkew)
	c.mux.HandleFunc("POST /control/unlock-request", c.handleUnlockRequest)
	c.mux.HandleFunc("POST /control/offline-unlock", c.handleOfflineUnlock)
	c.mux.HandleFunc("POST /control/verify-pin", c.handleVerifyPIN)
	c.mux.HandleFunc("POST /control/soft-block-bypass", c.handleSoftBlockBypass)
	c.mux.HandleFunc("POST /control/extension-event", c.handleExtensionEvent)
	c.mux.HandleFunc("POST /control/flush", c.handleFlush)
	c.mux.HandleFunc("POST /control/terminate", c.handleTerminate)
}

// 1. GET /control/status
func (c *ControlServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
	protocol.WriteJSON(w, http.StatusOK, c.rt.Status())
}

// 2. POST /control/pair
func (c *ControlServer) handlePair(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PairingCode string `json:"pairing_code"`
		Code        string `json:"code"`
		DeviceName  string `json:"device_name"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	code := strings.TrimSpace(req.PairingCode)
	if code == "" {
		code = strings.TrimSpace(req.Code)
	}
	st, err := c.rt.Pair(r.Context(), code, req.DeviceName)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"device_id":      st.DeviceID,
		"paired":         st.Paired,
		"policy_version": st.PolicyVersion,
		"ws_connected":   st.WSConnected,
		"presence_state": st.PresenceState,
	})
}

// 3. POST /control/app-switch
func (c *ControlServer) handleAppSwitch(w http.ResponseWriter, r *http.Request) {
	var req AppSwitchEvent
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	res, err := c.adapter.OnAppSwitch(r.Context(), req)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"decision":           res.Decision,
		"rule_id":            res.RuleID,
		"rule_type":          res.RuleType,
		"reason":             res.Reason,
		"remaining_sec":      res.RemainingSec,
		"warn_threshold_sec": res.WarnThresholdSec,
	})
}

// 4. POST /control/tick
func (c *ControlServer) handleTick(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ElapsedSec int64 `json:"elapsed_sec"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	res, err := c.rt.HandleTick(r.Context(), req.ElapsedSec)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, res)
}

// 5. POST /control/standby/enter
func (c *ControlServer) handleStandbyEnter(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason       string `json:"reason"`
		SkipDebounce *bool  `json:"skip_debounce"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, true); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	skipDebounce := false
	if req.SkipDebounce != nil {
		skipDebounce = *req.SkipDebounce
	}
	res, err := c.adapter.OnStandbyEnter(r.Context(), req.Reason, skipDebounce)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, res)
}

// 6. POST /control/standby/wake
func (c *ControlServer) handleStandbyWake(w http.ResponseWriter, r *http.Request) {
	var empty map[string]any
	if err := protocol.DecodeJSON(w, r, &empty, protocol.DefaultMaxBodyBytes, true); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	res, err := c.adapter.OnStandbyWake(r.Context())
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, res)
}

// 7. POST /control/permissions
func (c *ControlServer) handlePermissions(w http.ResponseWriter, r *http.Request) {
	var req PermissionsUpdate
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	res, err := c.adapter.OnPermissionsChanged(r.Context(), req)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, res)
}

// 8. POST /control/clock-skew
func (c *ControlServer) handleClockSkew(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SkewSec int64 `json:"skew_sec"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	reported, err := c.rt.SetClockSkew(r.Context(), req.SkewSec)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"skew_sec":           req.SkewSec,
		"reported_wall_time": reported,
	})
}

// 9. POST /control/unlock-request
func (c *ControlServer) handleUnlockRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PackageID    string `json:"package_id"`
		RequestedSec int    `json:"requested_sec"`
		Reason       string `json:"reason"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	raw, err := c.rt.SendUnlockRequest(r.Context(), req.PackageID, req.RequestedSec, req.Reason)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// 10. POST /control/offline-unlock
func (c *ControlServer) handleOfflineUnlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code      string `json:"code"`
		PackageID string `json:"package_id"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	res, err := c.rt.OfflineUnlock(req.Code, req.PackageID)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, res)
}

// 11. POST /control/verify-pin
func (c *ControlServer) handleVerifyPIN(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PIN string `json:"pin"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	res, err := c.rt.VerifyPIN(r.Context(), req.PIN)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, res.StatusCode, res.Body)
}

// 12. POST /control/soft-block-bypass
func (c *ControlServer) handleSoftBlockBypass(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PackageID string `json:"package_id"`
		RuleID    string `json:"rule_id"`
		Reason    string `json:"reason"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	flushed, outboxLen, err := c.rt.SoftBlockBypass(r.Context(), req.PackageID, req.RuleID, req.Reason)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"bypassed":   true,
		"package_id": req.PackageID,
		"flushed":    flushed,
		"outbox_len": outboxLen,
	})
}

// 13. POST /control/extension-event
func (c *ControlServer) handleExtensionEvent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ModuleID  string          `json:"module_id"`
		EventType string          `json:"event_type"`
		Severity  string          `json:"severity"`
		Title     string          `json:"title"`
		Payload   json.RawMessage `json:"payload"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, false); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	severity := strings.TrimSpace(req.Severity)
	title := strings.TrimSpace(req.Title)
	if (severity == "" || title == "") && len(req.Payload) > 0 {
		var payloadMap map[string]any
		if err := json.Unmarshal(req.Payload, &payloadMap); err == nil && payloadMap != nil {
			if severity == "" {
				if rawSev, ok := payloadMap["severity"].(string); ok {
					cand := protocol.AlertSeverity(strings.ToLower(strings.TrimSpace(rawSev)))
					if cand.IsValid() {
						severity = string(cand)
					}
				}
			}
			if title == "" {
				if rawTitle, ok := payloadMap["title"].(string); ok {
					if trimmedTitle := strings.TrimSpace(rawTitle); trimmedTitle != "" {
						title = trimmedTitle
					}
				}
			}
		}
	}
	evID, alertCreated, queued, err := c.rt.SendExtensionEvent(r.Context(), req.ModuleID, req.EventType, severity, title, req.Payload)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"event_id":      evID,
		"alert_created": alertCreated,
		"queued":        queued,
	})
}

// 14. POST /control/flush
func (c *ControlServer) handleFlush(w http.ResponseWriter, r *http.Request) {
	var empty map[string]any
	if err := protocol.DecodeJSON(w, r, &empty, protocol.DefaultMaxBodyBytes, true); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	res, err := c.rt.FlushOutbox(r.Context(), true)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, res)
}

// 15. POST /control/terminate
func (c *ControlServer) handleTerminate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason string `json:"reason"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, true); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "task_removed"
	}
	c.rt.PrepareTerminate(r.Context(), reason)
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"terminating": true,
		"reason":      reason,
	})
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	go c.rt.TriggerShutdown()
}
