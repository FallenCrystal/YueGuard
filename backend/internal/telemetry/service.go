package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/fallencrystal/yueguard/internal/config"
	"github.com/fallencrystal/yueguard/internal/modules"
	"github.com/fallencrystal/yueguard/internal/protocol"
	"github.com/fallencrystal/yueguard/internal/store"
)

const MaxBatchSize = 500

// Metrics records telemetry ingestion counters.
type Metrics interface {
	IncTelemetryBatches()
	AddEventsIngested(n int64)
	AddEventsDeduplicated(n int64)
}

// BatchRequest represents an incoming telemetry batch from HTTP or WebSocket.
type BatchRequest struct {
	BatchID        string                       `json:"batch_id"`
	DeviceWallTime *time.Time                   `json:"device_wall_time,omitempty"`
	Events         []protocol.TelemetryEnvelope `json:"events"`
}

// BatchResult is returned in HTTP 200 and WS telemetry_ack responses.
type BatchResult struct {
	BatchID      string `json:"batch_id"`
	Accepted     int    `json:"accepted"`
	Deduplicated int    `json:"deduplicated"`
}

// Service implements idempotent telemetry ingestion, module routing, and clock-skew detection.
type Service struct {
	cfg      config.Config
	store    store.Store
	registry *modules.Registry
	alerts   modules.AlertDispatcher
	realtime modules.RealtimeBroadcaster
	metrics  Metrics
	logger   *slog.Logger
	clock    func() time.Time
}

// NewService constructs a telemetry.Service.
func NewService(cfg config.Config, st store.Store, reg *modules.Registry, alerts modules.AlertDispatcher, metrics Metrics, logger *slog.Logger, clock func() time.Time) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Service{
		cfg:      cfg,
		store:    st,
		registry: reg,
		alerts:   alerts,
		metrics:  metrics,
		logger:   logger,
		clock:    clock,
	}
}

// SetRealtime wires the real-time hub so offline-buffered dynamic extension events
// broadcast protocol.EventExtensionEvent upon telemetry flush.
func (s *Service) SetRealtime(rt modules.RealtimeBroadcaster) {
	s.realtime = rt
}

// CheckClockSkew returns (true, roundedSkewSec) if |skew| rounded to nearest second exceeds thresholdSec.
// Jitter-safe: exact ±60s (±50ms network jitter) rounds to 60s and does NOT falsely alert; ±61s triggers reliably.
func CheckClockSkew(skew time.Duration, thresholdSec int) (exceeded bool, roundedSkewSec int64) {
	if thresholdSec <= 0 {
		return false, 0
	}
	absSkew := skew
	if absSkew < 0 {
		absSkew = -absSkew
	}
	threshold := time.Duration(thresholdSec) * time.Second
	if absSkew.Round(time.Second) > threshold {
		return true, int64(skew.Round(time.Second) / time.Second)
	}
	return false, int64(skew.Round(time.Second) / time.Second)
}

// IngestBatch validates, atomically deduplicates, routes to registered GuardModules,
// checks for wall-clock skew tamper, and updates telemetry counters.
func (s *Service) IngestBatch(ctx context.Context, deviceID, groupID string, req BatchRequest) (BatchResult, error) {
	batchID := strings.TrimSpace(req.BatchID)
	if batchID == "" || len(batchID) > 128 {
		return BatchResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "batch_id is required (1..128 chars)")
	}
	if len(req.Events) > MaxBatchSize {
		return BatchResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("events batch exceeds maximum size of %d", MaxBatchSize))
	}
	serverNow := s.clock().UTC()
	if len(req.Events) == 0 {
		if req.DeviceWallTime != nil && !req.DeviceWallTime.IsZero() {
			skew := req.DeviceWallTime.UTC().Sub(serverNow)
			if exceeded, skewSec := CheckClockSkew(skew, s.cfg.ClockSkewThresholdSec); exceeded && s.alerts != nil {
				s.emitClockSkewAlert(ctx, deviceID, groupID, batchID, "", skewSec, serverNow)
			}
		}
		if s.metrics != nil {
			s.metrics.IncTelemetryBatches()
		}
		return BatchResult{BatchID: batchID, Accepted: 0, Deduplicated: 0}, nil
	}

	// Pre-validate every event in the batch before mutating telemetry_dedup_log.
	for i := range req.Events {
		ev := &req.Events[i]
		ev.EventID = strings.TrimSpace(ev.EventID)
		ev.ModuleID = strings.TrimSpace(ev.ModuleID)
		ev.EventType = strings.TrimSpace(ev.EventType)
		if ev.EventID == "" || len(ev.EventID) > 128 {
			return BatchResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("events[%d].event_id is required (1..128 chars)", i))
		}
		if ev.ModuleID == "" || len(ev.ModuleID) > 64 {
			return BatchResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("events[%d].module_id is required (1..64 chars)", i))
		}
		if ev.EventType == "" || len(ev.EventType) > 128 {
			return BatchResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("events[%d].event_type is required (1..128 chars)", i))
		}
		if ev.MonotonicMs < 0 {
			return BatchResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("events[%d].monotonic_ms must be >= 0", i))
		}
		if ev.DeviceID != "" && ev.DeviceID != deviceID {
			return BatchResult{}, protocol.NewAPIError(http.StatusForbidden, "FORBIDDEN", fmt.Sprintf("events[%d].device_id does not match authenticated device", i))
		}
		trimmedPayload := bytes.TrimSpace(ev.Payload)
		if len(trimmedPayload) == 0 {
			ev.Payload = json.RawMessage("{}")
		} else if !json.Valid(trimmedPayload) {
			return BatchResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("events[%d].payload is not valid JSON", i))
		} else {
			ev.Payload = trimmedPayload
		}

		// Optional pre-validation hook for compile-time GuardModules.
		if s.registry != nil {
			if mod, ok := s.registry.Get(ev.ModuleID); ok {
				if tv, ok := mod.(modules.TelemetryValidator); ok {
					if err := tv.ValidateTelemetry(*ev); err != nil {
						var apiErr *protocol.APIError
						if errors.As(err, &apiErr) {
							return BatchResult{}, apiErr
						}
						return BatchResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", err.Error())
					}
				}
			}
		}

		// Defensive core validation for usage_session_recorded payloads (positive duration_ms).
		if ev.EventType == "usage_session_recorded" {
			if err := validateUsageSessionDuration(ev.Payload); err != nil {
				return BatchResult{}, protocol.NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", fmt.Sprintf("events[%d]: %s", i, err.Error()))
			}
		}
	}

	var (
		accepted     int
		deduplicated int
		maxAbsSkew   time.Duration
		maxSigned    time.Duration
		skewEventID  string
	)

	considerSkew := func(clientTime time.Time, evID string) {
		skew := clientTime.UTC().Sub(serverNow)
		abs := skew
		if abs < 0 {
			abs = -abs
		}
		if abs > maxAbsSkew {
			maxAbsSkew = abs
			maxSigned = skew
			skewEventID = evID
		}
	}
	hasDeviceWallTime := req.DeviceWallTime != nil && !req.DeviceWallTime.IsZero()

	for i := range req.Events {
		ev := req.Events[i]
		ev.DeviceID = deviceID
		hasOccurredAt := !ev.OccurredAt.IsZero()
		if hasOccurredAt {
			ev.OccurredAt = ev.OccurredAt.UTC()
		} else {
			ev.OccurredAt = serverNow
		}

		inserted, err := s.store.TryRecordTelemetryEvent(ctx, deviceID, ev.EventID, batchID, ev.ModuleID, ev.EventType, serverNow)
		if err != nil {
			return BatchResult{}, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "failed to deduplicate telemetry event")
		}
		if !inserted {
			deduplicated++
			continue
		}

		if s.registry != nil {
			if mod, ok := s.registry.Get(ev.ModuleID); ok {
				returnedAlerts, err := mod.HandleTelemetry(ctx, deviceID, ev)
				if err != nil {
					_ = s.store.DeleteTelemetryDedup(ctx, deviceID, ev.EventID)
					var apiErr *protocol.APIError
					if errors.As(err, &apiErr) {
						return BatchResult{}, apiErr
					}
					return BatchResult{}, protocol.NewAPIError(http.StatusInternalServerError, "INTERNAL_ERROR", "module failed to process telemetry event")
				}
				for _, al := range returnedAlerts {
					if al.GroupID == "" {
						al.GroupID = groupID
					}
					if al.DeviceID == "" {
						al.DeviceID = deviceID
					}
					if al.ModuleID == "" {
						al.ModuleID = ev.ModuleID
					}
					if s.alerts != nil {
						if _, err := s.alerts.Dispatch(ctx, al); err != nil {
							s.logger.Warn("failed to dispatch module telemetry alert", "module_id", ev.ModuleID, "err", err)
						}
					}
				}
			} else {
				// Check runtime dynamic extension module descriptors so offline-buffered
				// dynamic extension events reconcile into alerts + realtime broadcasts on flush.
				desc, exists, err := s.registry.GetDescriptor(ctx, ev.ModuleID)
				if err != nil {
					s.logger.Warn("failed to look up dynamic module descriptor during telemetry ingest",
						"device_id", deviceID, "module_id", ev.ModuleID, "err", err)
				} else if exists && !desc.Builtin {
					if desc.Enabled {
						s.dispatchDynamicExtensionEvent(ctx, deviceID, groupID, desc, ev)
					} else {
						s.logger.Debug("telemetry event for disabled dynamic module ignored gracefully",
							"device_id", deviceID, "module_id", ev.ModuleID, "event_type", ev.EventType)
					}
				} else {
					// Graceful handling of unknown/future module IDs.
					s.logger.Debug("telemetry event for unregistered module accepted gracefully",
						"device_id", deviceID, "module_id", ev.ModuleID, "event_type", ev.EventType)
				}
			}
		}
		accepted++

		if hasOccurredAt {
			if !hasDeviceWallTime {
				// Fallback when caller omits device_wall_time (e.g. raw HTTP telemetry):
				// evaluate newly inserted event timestamps only so duplicate replays emit 0 alerts.
				considerSkew(ev.OccurredAt, ev.EventID)
			} else if ev.OccurredAt.After(serverNow) {
				// With authoritative device_wall_time, never flag legitimate past buffered/offline events,
				// but still detect future-dated newly inserted events exceeding the skew threshold.
				considerSkew(ev.OccurredAt, ev.EventID)
			}
		}
	}

	// Authoritative device_wall_time check when at least one event was newly accepted
	// (replayed duplicate batches where accepted == 0 emit 0 additional clock-skew alerts).
	if hasDeviceWallTime && accepted > 0 {
		considerSkew(*req.DeviceWallTime, "")
	}

	// Wall-clock skew tamper detection (at most 1 alert per batch).
	if exceeded, skewSec := CheckClockSkew(maxSigned, s.cfg.ClockSkewThresholdSec); exceeded && s.alerts != nil {
		s.emitClockSkewAlert(ctx, deviceID, groupID, batchID, skewEventID, skewSec, serverNow)
	}

	if s.metrics != nil {
		s.metrics.IncTelemetryBatches()
		if accepted > 0 {
			s.metrics.AddEventsIngested(int64(accepted))
		}
		if deduplicated > 0 {
			s.metrics.AddEventsDeduplicated(int64(deduplicated))
		}
	}

	return BatchResult{
		BatchID:      batchID,
		Accepted:     accepted,
		Deduplicated: deduplicated,
	}, nil
}

func validateUsageSessionDuration(payload json.RawMessage) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(payload, &m); err != nil || m == nil {
		return nil
	}
	rawDur, exists := m["duration_ms"]
	if !exists {
		return nil
	}
	var dur float64
	if err := json.Unmarshal(rawDur, &dur); err != nil {
		return errors.New("duration_ms must be a positive number")
	}
	if dur <= 0 {
		return errors.New("duration_ms must be > 0")
	}
	return nil
}

func (s *Service) emitClockSkewAlert(ctx context.Context, deviceID, groupID, batchID, eventID string, skewSec int64, serverNow time.Time) {
	payloadBytes, _ := json.Marshal(map[string]any{
		"skew_sec":      skewSec,
		"threshold_sec": s.cfg.ClockSkewThresholdSec,
		"source":        "telemetry",
		"event_id":      eventID,
		"batch_id":      batchID,
	})
	_, _ = s.alerts.Dispatch(ctx, protocol.AlertEnvelope{
		GroupID:    groupID,
		DeviceID:   deviceID,
		ModuleID:   "core",
		AlertType:  "tamper.clock_skew",
		Severity:   protocol.SeverityWarning,
		Title:      "Device clock skew detected",
		Message:    fmt.Sprintf("Device wall clock differs from server UTC by %ds (threshold %ds)", skewSec, s.cfg.ClockSkewThresholdSec),
		OccurredAt: serverNow,
		Payload:    payloadBytes,
	})
}

func (s *Service) dispatchDynamicExtensionEvent(ctx context.Context, deviceID, groupID string, desc protocol.ModuleDescriptor, ev protocol.TelemetryEnvelope) {
	sev := protocol.AlertSeverity(strings.ToLower(strings.TrimSpace(string(ev.Severity))))
	if !sev.IsValid() {
		sev = protocol.SeverityInfo
	}
	title := strings.TrimSpace(ev.Title)
	if title == "" {
		title = fmt.Sprintf("%s: %s", desc.Name, ev.EventType)
	}
	msg := strings.TrimSpace(ev.Message)
	if msg == "" {
		devLabel := deviceID
		if s.store != nil {
			if dev, err := s.store.GetDeviceByID(ctx, deviceID); err == nil && dev != nil && strings.TrimSpace(dev.Name) != "" {
				devLabel = dev.Name
			}
		}
		msg = fmt.Sprintf("Extension module %q emitted event %q on device %q", ev.ModuleID, ev.EventType, devLabel)
	}
	if s.alerts != nil {
		if _, err := s.alerts.Dispatch(ctx, protocol.AlertEnvelope{
			GroupID:    groupID,
			DeviceID:   deviceID,
			ModuleID:   ev.ModuleID,
			AlertType:  ev.ModuleID + "." + ev.EventType,
			Severity:   sev,
			Title:      title,
			Message:    msg,
			OccurredAt: ev.OccurredAt,
			Payload:    ev.Payload,
		}); err != nil {
			s.logger.Warn("failed to dispatch dynamic extension telemetry alert", "module_id", ev.ModuleID, "err", err)
		}
	}
	if s.realtime != nil {
		s.realtime.BroadcastGroupAndAdmin(groupID, protocol.EventExtensionEvent, protocol.ExtensionEventPayload{
			EventID:    ev.EventID,
			DeviceID:   deviceID,
			ModuleID:   ev.ModuleID,
			EventType:  ev.EventType,
			Severity:   sev,
			Title:      title,
			OccurredAt: ev.OccurredAt,
			Payload:    ev.Payload,
		})
	}
}
