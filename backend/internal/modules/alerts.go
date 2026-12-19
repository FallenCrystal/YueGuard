package modules

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/fallencrystal/yueguard/internal/auth"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

// AlertDispatcher persists alerts synchronously and fans them out to real-time streams and optional webhooks.
type AlertDispatcher interface {
	Dispatch(ctx context.Context, alert protocol.AlertEnvelope) (protocol.AlertEnvelope, error)
}

// CompositeAlertDispatcher implements AlertDispatcher with:
//   1. Synchronous SQLite persistence (immediate read-after-write visibility)
//   2. Non-blocking real-time WS/SSE fan-out to owning group + Admin stream
//   3. Asynchronous bounded-queue webhook delivery with strict timeout (never blocks core persistence/WS)
type CompositeAlertDispatcher struct {
	store      store.Store
	realtime   RealtimeBroadcaster
	webhookURL string
	httpClient *http.Client
	logger     *slog.Logger
	clock      func() time.Time

	webhookCh     chan protocol.AlertEnvelope
	retryBackoffs []time.Duration
	ctx           context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	closeOnce     sync.Once
}

// NewCompositeAlertDispatcher creates and starts a CompositeAlertDispatcher.
// If webhookURL is non-empty (even if unreachable), webhook delivery runs asynchronously on a bounded worker pool.
func NewCompositeAlertDispatcher(st store.Store, rt RealtimeBroadcaster, webhookURL string, logger *slog.Logger, clock func() time.Time) *CompositeAlertDispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &CompositeAlertDispatcher{
		store:         st,
		realtime:      rt,
		webhookURL:    strings.TrimSpace(webhookURL),
		httpClient:    &http.Client{Timeout: 3 * time.Second},
		logger:        logger,
		clock:         clock,
		webhookCh:     make(chan protocol.AlertEnvelope, 128),
		retryBackoffs: []time.Duration{150 * time.Millisecond, 450 * time.Millisecond},
		ctx:           ctx,
		cancel:        cancel,
	}
	if d.webhookURL != "" {
		const workers = 4
		for i := 0; i < workers; i++ {
			d.wg.Add(1)
			go d.webhookWorker()
		}
	}
	return d
}

// Close cancels pending webhook retries and waits for background workers to exit cleanly.
func (d *CompositeAlertDispatcher) Close() {
	d.closeOnce.Do(func() {
		d.cancel()
		d.wg.Wait()
	})
}

func (d *CompositeAlertDispatcher) webhookWorker() {
	defer d.wg.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case alert := <-d.webhookCh:
			d.sendWebhook(alert)
		}
	}
}

func (d *CompositeAlertDispatcher) sendWebhook(alert protocol.AlertEnvelope) {
	u, err := url.Parse(d.webhookURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		d.logger.Warn("skipping invalid webhook url", "url", d.webhookURL, "alert_id", alert.AlertID)
		return
	}
	body, err := json.Marshal(alert)
	if err != nil {
		return
	}

	const maxDrainBytes = 4096
	maxAttempts := 1 + len(d.retryBackoffs)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if d.ctx.Err() != nil {
			return
		}
		reqCtx, cancel := context.WithTimeout(d.ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, d.webhookURL, bytes.NewReader(body))
		if err != nil {
			cancel()
			d.logger.Warn("failed to construct webhook request", "err", err)
			return
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("X-YueGuard-Event", protocol.EventAlertCreated)

		resp, err := d.httpClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBytes))
			_ = resp.Body.Close()
			cancel()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return
			}
			retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
			if !retryable || attempt == maxAttempts-1 {
				d.logger.Warn("webhook returned error status", "alert_id", alert.AlertID, "status", resp.StatusCode, "attempt", attempt+1)
				return
			}
		} else {
			cancel()
			if d.ctx.Err() != nil {
				return
			}
			if attempt == maxAttempts-1 {
				d.logger.Warn("webhook delivery failed", "alert_id", alert.AlertID, "attempt", attempt+1, "err", err)
				return
			}
		}

		backoff := d.retryBackoffs[attempt]
		timer := time.NewTimer(backoff)
		select {
		case <-d.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// Dispatch persists alert synchronously, broadcasts to Guardian & Admin streams, and enqueues webhook delivery.
func (d *CompositeAlertDispatcher) Dispatch(ctx context.Context, alert protocol.AlertEnvelope) (protocol.AlertEnvelope, error) {
	id := alert.AlertID
	if id == "" {
		id = alert.ID
	}
	if id == "" {
		id = "alt_" + uuid.NewString()
	}
	alert.ID = id
	alert.AlertID = id

	if alert.ModuleID == "" {
		alert.ModuleID = "core"
	}
	if !alert.Severity.IsValid() {
		alert.Severity = protocol.SeverityInfo
	}
	if alert.OccurredAt.IsZero() {
		alert.OccurredAt = d.clock().UTC()
	} else {
		alert.OccurredAt = alert.OccurredAt.UTC()
	}
	if len(alert.Payload) == 0 {
		alert.Payload = json.RawMessage("{}")
	}

	if d.store != nil {
		if err := d.store.CreateAlert(ctx, alert); err != nil {
			return protocol.AlertEnvelope{}, err
		}
	}

	if d.realtime != nil {
		d.realtime.BroadcastGroupAndAdmin(alert.GroupID, protocol.EventAlertCreated, alert)
	}

	if d.webhookURL != "" {
		select {
		case d.webhookCh <- alert:
		default:
			d.logger.Warn("webhook queue full; dropping alert notification", "alert_id", alert.AlertID)
		}
	}

	return alert, nil
}

// AlertHandlers mounts the Guardian alert REST endpoints.
type AlertHandlers struct {
	store    store.Store
	mw       *auth.Middleware
	realtime RealtimeBroadcaster
	clock    func() time.Time
}

// NewAlertHandlers constructs AlertHandlers.
func NewAlertHandlers(st store.Store, mw *auth.Middleware, rt RealtimeBroadcaster, clock func() time.Time) *AlertHandlers {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &AlertHandlers{
		store:    st,
		mw:       mw,
		realtime: rt,
		clock:    clock,
	}
}

// RegisterRoutes mounts alert listing and acknowledgement endpoints.
func (h *AlertHandlers) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/groups/{gid}/alerts", h.mw.RequireGuardian(h.handleListGroupAlerts))
	mux.HandleFunc("POST /api/v1/alerts/{alert_id}/ack", h.mw.RequireGuardian(h.handleAckAlert))
	mux.HandleFunc("POST /api/v1/groups/{gid}/alerts/ack-all", h.mw.RequireGuardian(h.handleAckAllGroupAlerts))
	mux.HandleFunc("DELETE /api/v1/groups/{gid}/alerts", h.mw.RequireGuardian(h.handleClearGroupAlerts))
}

func (h *AlertHandlers) handleListGroupAlerts(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	gid := r.PathValue("gid")
	if _, err := h.mw.AuthorizeGroupMember(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	q := r.URL.Query()
	filter := store.AlertFilter{
		GroupID:  gid,
		DeviceID: strings.TrimSpace(q.Get("device_id")),
		ModuleID: strings.TrimSpace(q.Get("module_id")),
		Limit:    50,
	}
	if sev := strings.TrimSpace(q.Get("severity")); sev != "" {
		if !protocol.AlertSeverity(sev).IsValid() {
			protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "severity must be info, warning, or critical")
			return
		}
		filter.Severity = sev
	}
	if ackStr := strings.TrimSpace(q.Get("acknowledged")); ackStr != "" {
		b, err := strconv.ParseBool(ackStr)
		if err != nil {
			protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "acknowledged must be true or false")
			return
		}
		filter.Acknowledged = &b
	}
	if limitStr := strings.TrimSpace(q.Get("limit")); limitStr != "" {
		n, err := strconv.Atoi(limitStr)
		if err != nil || n < 1 || n > 500 {
			protocol.WriteError(w, http.StatusBadRequest, "INVALID_REQUEST", "limit must be an integer between 1 and 500")
			return
		}
		filter.Limit = n
	}

	alerts, unackCount, err := h.store.ListGroupAlerts(r.Context(), filter)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to list alerts")
		return
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"alerts":               alerts,
		"unacknowledged_count": unackCount,
	})
}

func (h *AlertHandlers) handleAckAlert(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	alertID := r.PathValue("alert_id")
	existing, err := h.store.GetAlertByID(r.Context(), alertID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			protocol.WriteError(w, http.StatusNotFound, "NOT_FOUND", "alert not found")
			return
		}
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to load alert")
		return
	}
	if _, err := h.mw.AuthorizeGroupMember(r.Context(), p, existing.GroupID); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	wasUnacked := existing.AcknowledgedAt == nil
	now := h.clock().UTC()
	acked, err := h.store.AckAlert(r.Context(), alertID, p.UserID, now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			protocol.WriteError(w, http.StatusNotFound, "NOT_FOUND", "alert not found")
			return
		}
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to acknowledge alert")
		return
	}
	if wasUnacked && h.realtime != nil {
		h.realtime.BroadcastGroupAndAdmin(acked.GroupID, protocol.EventAlertAcknowledged, protocol.AlertAcknowledgedPayload{
			AlertID:        acked.AlertID,
			GroupID:        acked.GroupID,
			AcknowledgedAt: now,
			AcknowledgedBy: p.UserID,
			Count:          1,
		})
	}
	protocol.WriteJSON(w, http.StatusOK, acked)
}

func (h *AlertHandlers) handleAckAllGroupAlerts(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	gid := r.PathValue("gid")
	if _, err := h.mw.AuthorizeGroupMember(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	now := h.clock().UTC()
	count, err := h.store.AckAllGroupAlerts(r.Context(), gid, p.UserID, now)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to acknowledge alerts")
		return
	}
	if count > 0 && h.realtime != nil {
		h.realtime.BroadcastGroupAndAdmin(gid, protocol.EventAlertAcknowledged, protocol.AlertAcknowledgedPayload{
			GroupID:         gid,
			AcknowledgedAt:  now,
			AcknowledgedBy:  p.UserID,
			AcknowledgedAll: true,
			AckAll:          true,
			Count:           count,
		})
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"acknowledged": count,
	})
}

func (h *AlertHandlers) handleClearGroupAlerts(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	gid := r.PathValue("gid")
	if _, err := h.mw.AuthorizeGroupMember(r.Context(), p, gid); err != nil {
		protocol.WriteAPIError(w, err)
		return
	}

	deleted, err := h.store.ClearGroupAlerts(r.Context(), gid)
	if err != nil {
		protocol.WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to clear alerts")
		return
	}
	if deleted > 0 && h.realtime != nil {
		h.realtime.BroadcastGroupAndAdmin(gid, protocol.EventAlertCleared, protocol.AlertClearedPayload{
			GroupID:   gid,
			ClearedAt: h.clock().UTC(),
			ClearedBy: p.UserID,
			Deleted:   deleted,
		})
	}
	protocol.WriteJSON(w, http.StatusOK, map[string]any{
		"deleted": deleted,
	})
}
