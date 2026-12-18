package presence

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/protocol"
)

var deviceWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  8192,
	WriteBufferSize: 8192,
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

// Handlers mounts WS /api/v1/ws/device and the 4 device lifecycle REST endpoints.
type Handlers struct {
	mgr     *Manager
	mw      *auth.Middleware
	authSvc *auth.Service
}

// NewHandlers constructs presence HTTP & WS handlers.
func NewHandlers(mgr *Manager, mw *auth.Middleware, authSvc *auth.Service) *Handlers {
	return &Handlers{
		mgr:     mgr,
		mw:      mw,
		authSvc: authSvc,
	}
}

// RegisterRoutes mounts WS /ws/device, /pause, /resume, /unpair, and /interruptions onto apiMux.
func (h *Handlers) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/ws/device", h.handleDeviceWS)
	mux.HandleFunc("POST /api/v1/devices/{id}/pause", h.mw.RequireGuardian(h.handlePause))
	mux.HandleFunc("POST /api/v1/devices/{id}/resume", h.mw.RequireGuardian(h.handleResume))
	mux.HandleFunc("POST /api/v1/devices/{id}/unpair", h.mw.RequireAuthenticated(h.handleUnpair))
	mux.HandleFunc("GET /api/v1/devices/{id}/interruptions", h.mw.RequireGuardian(h.handleInterruptions))
}

func (h *Handlers) handleDeviceWS(w http.ResponseWriter, r *http.Request) {
	p, err := h.mw.AuthenticateRequest(r, true)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	if p.Kind != auth.PrincipalDevice {
		protocol.WriteError(w, http.StatusForbidden, "FORBIDDEN", "device token required")
		return
	}

	ws, err := deviceWSUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(1 << 20) // 1 MiB

	if h.mgr.metrics != nil {
		h.mgr.metrics.IncActiveWSDevices()
		defer h.mgr.metrics.DecActiveWSDevices()
	}

	conn := newDeviceConn(p.DeviceID, p.GroupID, ws)
	conn.startWritePump()

	helloReceived := false
	helloTimer := time.AfterFunc(h.mgr.helloTimeout, func() {
		conn.CloseWithCode(protocol.CloseAuthInvalid, protocol.CloseReasonAuthInvalid)
	})

	defer func() {
		helloTimer.Stop()
		close(conn.readDone)
		h.mgr.handleDisconnect(conn)
		if conn.IsClosingWithCode() {
			conn.WaitWriteDone(750 * time.Millisecond)
		}
		conn.CloseNow()
		<-conn.writeDone
	}()

	for {
		msgType, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		if msgType != websocket.TextMessage && msgType != websocket.BinaryMessage {
			continue
		}

		var frame protocol.WSFrame
		if err := json.Unmarshal(data, &frame); err != nil || strings.TrimSpace(frame.Type) == "" {
			h.mgr.logger.Warn("malformed device ws frame", "device_id", conn.deviceID)
			conn.SendJSON(protocol.WSErrorMessage{
				Type:    protocol.MsgTypeWSError,
				Code:    "INVALID_FRAME",
				Message: "malformed JSON frame or missing type",
			})
			continue
		}

		if !helloReceived {
			if frame.Type != protocol.MsgTypeHello {
				conn.SendJSON(protocol.WSErrorMessage{
					Type:    protocol.MsgTypeWSError,
					Code:    "HELLO_REQUIRED",
					Message: "first frame must be hello",
				})
				continue
			}
			var msg protocol.HelloMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				conn.SendJSON(protocol.WSErrorMessage{
					Type:    protocol.MsgTypeWSError,
					Code:    "INVALID_FRAME",
					Message: "invalid hello payload",
				})
				continue
			}
			helloTimer.Stop()
			helloReceived = true
			if !h.mgr.handleHello(r.Context(), conn, msg, hasHelloTimezoneOffset(data)) {
				return
			}
			continue
		}

		switch frame.Type {
		case protocol.MsgTypeHello:
			var msg protocol.HelloMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				conn.SendJSON(protocol.WSErrorMessage{Type: protocol.MsgTypeWSError, Code: "INVALID_FRAME", Message: "invalid hello payload"})
				continue
			}
			if !h.mgr.handleHello(r.Context(), conn, msg, hasHelloTimezoneOffset(data)) {
				return
			}

		case protocol.MsgTypePing:
			var msg protocol.PingMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				conn.SendJSON(protocol.WSErrorMessage{Type: protocol.MsgTypeWSError, Code: "INVALID_FRAME", Message: "invalid ping payload"})
				continue
			}
			h.mgr.handlePing(r.Context(), conn, msg)

		case protocol.MsgTypeTelemetryBatch:
			var msg protocol.TelemetryBatchMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				conn.SendJSON(protocol.WSErrorMessage{Type: protocol.MsgTypeWSError, Code: "INVALID_FRAME", Message: "invalid telemetry_batch payload"})
				continue
			}
			h.mgr.handleTelemetryBatch(r.Context(), conn, msg)

		case protocol.MsgTypeStateTransition:
			var msg protocol.StateTransitionMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				conn.SendJSON(protocol.WSErrorMessage{Type: protocol.MsgTypeWSError, Code: "INVALID_FRAME", Message: "invalid state_transition payload"})
				continue
			}
			h.mgr.handleStateTransition(r.Context(), conn, msg)

		case protocol.MsgTypeClientTerminating:
			var msg protocol.ClientTerminatingMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				conn.SendJSON(protocol.WSErrorMessage{Type: protocol.MsgTypeWSError, Code: "INVALID_FRAME", Message: "invalid client_terminating payload"})
				continue
			}
			h.mgr.handleClientTerminating(r.Context(), conn, msg)
			return

		case protocol.MsgTypePolicyAck:
			var msg protocol.PolicyAckMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				conn.SendJSON(protocol.WSErrorMessage{Type: protocol.MsgTypeWSError, Code: "INVALID_FRAME", Message: "invalid policy_ack payload"})
				continue
			}
			h.mgr.handlePolicyAck(r.Context(), conn, msg)

		default:
			h.mgr.logger.Warn("unknown device ws frame type", "device_id", conn.deviceID, "type", frame.Type)
			conn.SendJSON(protocol.WSErrorMessage{
				Type:    protocol.MsgTypeWSError,
				Code:    "UNKNOWN_FRAME_TYPE",
				Message: "unsupported frame type",
			})
		}
	}
}

func hasHelloTimezoneOffset(raw []byte) bool {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return false
	}
	v, ok := fields["timezone_offset_min"]
	if !ok {
		return false
	}
	trimmed := bytes.TrimSpace(v)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func (h *Handlers) handlePause(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	if _, err := h.mw.AuthorizeDeviceGuardian(r.Context(), p, deviceID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		DurationSec int    `json:"duration_sec"`
		Reason      string `json:"reason"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, true); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	st, resumeAt, err := h.mgr.PauseDevice(r.Context(), deviceID, req.DurationSec, req.Reason)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"presence_state": st,
		"resume_at":      resumeAt,
	})
}

func (h *Handlers) handleResume(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	if _, err := h.mw.AuthorizeDeviceGuardian(r.Context(), p, deviceID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	st, err := h.mgr.ResumeDevice(r.Context(), deviceID)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"presence_state": st,
	})
}

func (h *Handlers) handleUnpair(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	dev, err := h.mw.AuthorizeDeviceGuardianOrSelf(r.Context(), p, deviceID)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	var req struct {
		PIN string `json:"pin"`
	}
	if err := protocol.DecodeJSON(w, r, &req, protocol.DefaultMaxBodyBytes, true); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	reason := "guardian_unpaired"
	if p.Kind == auth.PrincipalDevice {
		reason = "device_unpaired_with_pin"
		if strings.TrimSpace(req.PIN) == "" {
			protocol.WriteError(w, http.StatusForbidden, "PIN_REQUIRED", "Guardian protection PIN is required to unpair from device")
			return
		}
		if h.authSvc == nil {
			protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "PIN verification service unavailable")
			return
		}
		res, err := h.authSvc.VerifyDevicePIN(r.Context(), dev, req.PIN)
		if err != nil {
			protocol.WriteAPIError(w, err)
			return
		}
		if res.Locked {
			protocol.WriteErrorWithExtra(w, http.StatusTooManyRequests, "PIN_LOCKED", "too many failed PIN attempts; verification temporarily locked", map[string]any{
				"retry_after_sec":    res.RetryAfterSec,
				"attempts_remaining": 0,
			})
			return
		}
		if !res.Valid {
			protocol.WriteErrorWithExtra(w, http.StatusUnauthorized, "INVALID_PIN", "invalid Guardian protection PIN", map[string]any{
				"attempts_remaining": res.AttemptsRemaining,
			})
			return
		}
	}

	if err := h.mgr.RevokeDevice(r.Context(), deviceID, reason); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"presence_state": protocol.StateUnpaired,
	})
}

func (h *Handlers) handleInterruptions(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	deviceID := r.PathValue("id")
	if _, err := h.mw.AuthorizeDeviceGuardian(r.Context(), p, deviceID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	limit := 50
	if lStr := strings.TrimSpace(r.URL.Query().Get("limit")); lStr != "" {
		n, err := strconv.Atoi(lStr)
		if err != nil || n < 1 || n > 500 {
			protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "limit must be an integer between 1 and 500")
			return
		}
		limit = n
	}

	rows, err := h.mgr.store.ListDeviceInterruptions(r.Context(), deviceID, limit)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list device interruptions")
		return
	}
	out := make([]protocol.InterruptionLog, 0, len(rows))
	for _, row := range rows {
		out = append(out, protocol.InterruptionLog{
			ID:           row.ID,
			DeviceID:     row.DeviceID,
			Reason:       row.Reason,
			StateEntered: row.StateEntered,
			StartedAt:    row.StartedAt,
			RecoveredAt:  row.RecoveredAt,
			DowntimeMs:   row.DowntimeMs,
			LastExitInfo: row.LastExitInfo,
			Details:      row.Details,
		})
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"interruptions": out,
	})
}
