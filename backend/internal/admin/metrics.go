package admin

import "sync/atomic"

// MetricsSnapshot is the exact JSON payload for GET /api/v1/admin/metrics (PROJECT.md §2.7).
type MetricsSnapshot struct {
	ActiveWSDevices         int64   `json:"active_ws_devices"`
	ActiveWSGuardians       int64   `json:"active_ws_guardians"`
	ActiveWSAdmins          int64   `json:"active_ws_admins"`
	TotalTelemetryBatches   int64   `json:"total_telemetry_batches"`
	TotalEventsIngested     int64   `json:"total_events_ingested"`
	TotalEventsDeduplicated int64   `json:"total_events_deduplicated"`
	StandbyTransitions      int64   `json:"standby_transitions"`
	KillDetections          int64   `json:"kill_detections"`
	AvgKillDetectionMs      float64 `json:"avg_kill_detection_ms"`
	Policy304Hits           int64   `json:"policy_304_hits"`
}

// Metrics holds all 10 lock-free atomic platform observability counters.
// Satisfies presence.Metrics, realtime.Metrics, policy.Metrics, telemetry.Metrics, and modules.ModuleMetrics.
type Metrics struct {
	activeWSDevices         atomic.Int64
	activeWSGuardians       atomic.Int64
	activeWSAdmins          atomic.Int64
	totalTelemetryBatches   atomic.Int64
	totalEventsIngested     atomic.Int64
	totalEventsDeduplicated atomic.Int64
	standbyTransitions      atomic.Int64
	killDetections          atomic.Int64
	totalKillDetectionMs    atomic.Int64
	policy304Hits           atomic.Int64
}

// NewMetrics creates a zeroed Metrics tracker.
func NewMetrics() *Metrics {
	return &Metrics{}
}

func (m *Metrics) IncActiveWSDevices()             { m.activeWSDevices.Add(1) }
func (m *Metrics) DecActiveWSDevices()             { m.activeWSDevices.Add(-1) }
func (m *Metrics) IncActiveWSGuardians()           { m.activeWSGuardians.Add(1) }
func (m *Metrics) DecActiveWSGuardians()           { m.activeWSGuardians.Add(-1) }
func (m *Metrics) IncActiveWSAdmins()              { m.activeWSAdmins.Add(1) }
func (m *Metrics) DecActiveWSAdmins()              { m.activeWSAdmins.Add(-1) }
func (m *Metrics) IncTelemetryBatches()            { m.totalTelemetryBatches.Add(1) }
func (m *Metrics) AddEventsIngested(n int64)       { m.totalEventsIngested.Add(n) }
func (m *Metrics) AddEventsDeduplicated(n int64)   { m.totalEventsDeduplicated.Add(n) }
func (m *Metrics) IncStandbyTransitions()          { m.standbyTransitions.Add(1) }
func (m *Metrics) IncPolicy304Hits()               { m.policy304Hits.Add(1) }

func (m *Metrics) RecordKillDetection(latencyMs int64) {
	if latencyMs < 0 {
		latencyMs = 0
	}
	m.killDetections.Add(1)
	m.totalKillDetectionMs.Add(latencyMs)
}

// Snapshot returns a consistent atomic view of all 10 metrics.
func (m *Metrics) Snapshot() MetricsSnapshot {
	kills := m.killDetections.Load()
	totalMs := m.totalKillDetectionMs.Load()
	var avg float64
	if kills > 0 {
		avg = float64(totalMs) / float64(kills)
	}
	return MetricsSnapshot{
		ActiveWSDevices:         m.activeWSDevices.Load(),
		ActiveWSGuardians:       m.activeWSGuardians.Load(),
		ActiveWSAdmins:          m.activeWSAdmins.Load(),
		TotalTelemetryBatches:   m.totalTelemetryBatches.Load(),
		TotalEventsIngested:     m.totalEventsIngested.Load(),
		TotalEventsDeduplicated: m.totalEventsDeduplicated.Load(),
		StandbyTransitions:      m.standbyTransitions.Load(),
		KillDetections:          kills,
		AvgKillDetectionMs:      avg,
		Policy304Hits:           m.policy304Hits.Load(),
	}
}
