package realtime

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/protocol"
)

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool {
		// Auth uses explicit Bearer/query tokens, never ambient browser cookies.
		return true
	},
}

// Handlers mounts WS /api/v1/ws/guardian, SSE /api/v1/stream/guardian, and WS /api/v1/ws/admin.
type Handlers struct {
	hub *Hub
	mw  *auth.Middleware
}

// NewHandlers constructs realtime HTTP/WS/SSE handlers.
func NewHandlers(hub *Hub, mw *auth.Middleware) *Handlers {
	return &Handlers{hub: hub, mw: mw}
}

// RegisterRoutes mounts the 3 realtime stream routes onto apiMux.
func (h *Handlers) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/ws/guardian", h.handleGuardianWS)
	mux.HandleFunc("GET /api/v1/stream/guardian", h.handleGuardianSSE)
	mux.HandleFunc("GET /api/v1/ws/admin", h.handleAdminWS)
}

func (h *Handlers) authenticateGuardianStream(r *http.Request) (auth.Principal, string, error) {
	p, err := h.mw.AuthenticateRequest(r, true)
	if err != nil {
		return auth.Principal{}, "", err
	}
	if p.Kind != auth.PrincipalUser {
		return auth.Principal{}, "", protocol.NewAPIError(http.StatusForbidden, "FORBIDDEN", "guardian credentials required")
	}
	targetGroupID := strings.TrimSpace(r.URL.Query().Get("group_id"))
	if targetGroupID == "" {
		targetGroupID = p.GroupID
	}
	if targetGroupID == "" {
		return auth.Principal{}, "", protocol.NewAPIError(http.StatusForbidden, "FORBIDDEN", "no guard group associated with user")
	}
	if _, err := h.mw.AuthorizeGroupMember(r.Context(), p, targetGroupID); err != nil {
		return auth.Principal{}, "", err
	}
	return p, targetGroupID, nil
}

func (h *Handlers) handleGuardianWS(w http.ResponseWriter, r *http.Request) {
	_, groupID, err := h.authenticateGuardianStream(r)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	// Register BEFORE loading snapshot so no concurrent event is lost between snapshot and subscribe.
	sub := h.hub.registerGroupSub(subGuardianWS, groupID)
	defer func() {
		h.hub.unregister(sub)
		_ = conn.Close()
	}()

	snap := protocol.SnapshotPayload{Devices: []protocol.DeviceSummary{}}
	if sp := h.hub.snapshotProvider(); sp != nil {
		if loaded, err := sp.GetGroupSnapshot(r.Context(), groupID); err == nil {
			if loaded.Devices == nil {
				loaded.Devices = []protocol.DeviceSummary{}
			}
			snap = loaded
		}
	}
	snapEv := protocol.RealtimeEvent{
		Type:      protocol.EventSnapshot,
		GroupID:   groupID,
		Timestamp: h.hub.clock().UTC(),
		Payload:   snap,
	}
	snapBytes, err := json.Marshal(snapEv)
	if err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, snapBytes); err != nil {
		return
	}

	h.serveWSConnection(conn, sub)
}

func (h *Handlers) handleAdminWS(w http.ResponseWriter, r *http.Request) {
	p, err := h.mw.AuthenticateRequest(r, true)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}
	if p.Kind != auth.PrincipalUser || !p.IsAdmin {
		protocol.WriteError(w, http.StatusForbidden, "FORBIDDEN", "admin privileges required")
		return
	}

	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	sub := h.hub.registerAdminSub()
	defer func() {
		h.hub.unregister(sub)
		_ = conn.Close()
	}()

	snap := protocol.SnapshotPayload{Devices: []protocol.DeviceSummary{}}
	if sp := h.hub.snapshotProvider(); sp != nil {
		if loaded, err := sp.GetAdminSnapshot(r.Context()); err == nil {
			if loaded.Devices == nil {
				loaded.Devices = []protocol.DeviceSummary{}
			}
			snap = loaded
		}
	}
	snapEv := protocol.RealtimeEvent{
		Type:      protocol.EventSnapshot,
		Timestamp: h.hub.clock().UTC(),
		Payload:   snap,
	}
	snapBytes, err := json.Marshal(snapEv)
	if err != nil {
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, snapBytes); err != nil {
		return
	}

	h.serveWSConnection(conn, sub)
}

func (h *Handlers) serveWSConnection(conn *websocket.Conn, sub *subscriber) {
	readDone := make(chan struct{})
	pongWait := h.hub.wsPingPeriod + 15*time.Second
	conn.SetReadLimit(64 << 10)
	_ = conn.SetReadDeadline(time.Now().Add(pongWait))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(pongWait))
	})

	go func() {
		defer close(readDone)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(pongWait))
		}
	}()

	pingTicker := time.NewTicker(h.hub.wsPingPeriod)
	defer pingTicker.Stop()

	for {
		select {
		case <-readDone:
			return
		case <-sub.closed:
			_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseGoingAway, "stream closed"))
			return
		case msg := <-sub.ch:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := conn.WriteMessage(websocket.TextMessage, msg.jsonBytes); err != nil {
				return
			}
		case <-pingTicker.C:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

func (h *Handlers) handleGuardianSSE(w http.ResponseWriter, r *http.Request) {
	_, groupID, err := h.authenticateGuardianStream(r)
	if err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	// Register BEFORE loading snapshot so live events are never missed.
	sub := h.hub.registerGroupSub(subGuardianSSE, groupID)
	defer h.hub.unregister(sub)

	snap := protocol.SnapshotPayload{Devices: []protocol.DeviceSummary{}}
	if sp := h.hub.snapshotProvider(); sp != nil {
		if loaded, err := sp.GetGroupSnapshot(r.Context(), groupID); err == nil {
			if loaded.Devices == nil {
				loaded.Devices = []protocol.DeviceSummary{}
			}
			snap = loaded
		}
	}
	snapEv := protocol.RealtimeEvent{
		Type:      protocol.EventSnapshot,
		GroupID:   groupID,
		Timestamp: h.hub.clock().UTC(),
		Payload:   snap,
	}
	snapBytes, err := json.Marshal(snapEv)
	if err != nil {
		return
	}
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", protocol.EventSnapshot, snapBytes); err != nil {
		return
	}
	if err := rc.Flush(); err != nil {
		return
	}

	keepalive := time.NewTicker(h.hub.sseKeepalive)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-sub.closed:
			return
		case msg := <-sub.ch:
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", msg.eventType, msg.jsonBytes); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	}
}
