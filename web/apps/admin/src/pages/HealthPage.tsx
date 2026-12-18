import React, { useCallback, useEffect, useState } from 'react';
import type { AdminMetricsResponse, HealthResponse } from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Chip,
  M3CircularProgress,
  M3Divider,
  M3StatusPill,
  M3Switch,
  M3ThemeControls,
  useM3Theme,
} from '@yueguard/m3';
import { useAdminAuth } from '../context/AdminAuthContext.tsx';
import { extractErrorMessage, formatUptime } from '../utils/format.ts';

const TOKEN_SHOWCASE_ROLES = [
  { label: 'Primary', bgVar: '--md-sys-color-primary', fgVar: '--md-sys-color-on-primary' },
  {
    label: 'Primary Container',
    bgVar: '--md-sys-color-primary-container',
    fgVar: '--md-sys-color-on-primary-container',
  },
  {
    label: 'Secondary Container',
    bgVar: '--md-sys-color-secondary-container',
    fgVar: '--md-sys-color-on-secondary-container',
  },
  {
    label: 'Tertiary Container',
    bgVar: '--md-sys-color-tertiary-container',
    fgVar: '--md-sys-color-on-tertiary-container',
  },
  {
    label: 'Error Container',
    bgVar: '--md-sys-color-error-container',
    fgVar: '--md-sys-color-on-error-container',
  },
] as const;

const SURFACE_LADDER_ROLES = [
  { label: 'Lowest', token: '--md-sys-color-surface-container-lowest' },
  { label: 'Low', token: '--md-sys-color-surface-container-low' },
  { label: 'Default', token: '--md-sys-color-surface-container' },
  { label: 'High', token: '--md-sys-color-surface-container-high' },
  { label: 'Highest', token: '--md-sys-color-surface-container-highest' },
] as const;

export function HealthPage(): React.JSX.Element {
  const { client } = useAdminAuth();
  const { resolvedMode, seed, tokens } = useM3Theme();

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [metrics, setMetrics] = useState<AdminMetricsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(false);

  const loadData = useCallback(async () => {
    try {
      setErrorMsg(null);
      const [h, m] = await Promise.all([
        client.getHealth(),
        client.getAdminMetrics(),
      ]);
      setHealth(h);
      setMetrics(m);
    } catch (err) {
      setErrorMsg(extractErrorMessage(err, 'Failed to load health and metrics'));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (!autoRefresh) return undefined;
    const timer = setInterval(() => {
      void loadData();
    }, 5000);
    return () => clearInterval(timer);
  }, [autoRefresh, loadData]);

  const totalEventsSeen =
    (metrics?.total_events_ingested ?? 0) + (metrics?.total_events_deduplicated ?? 0);
  const dedupEfficiencyPct =
    totalEventsSeen > 0
      ? `${(((metrics?.total_events_deduplicated ?? 0) / totalEventsSeen) * 100).toFixed(1)}%`
      : '0.0%';

  if (loading && !health && !metrics) {
    return (
      <div className="admin-center-loader">
        <M3CircularProgress ariaLabel="Loading system health" />
      </div>
    );
  }

  return (
    <div className="admin-page">
      <div className="admin-page-header">
        <div>
          <h2 className="m3-type-title-large">System Health, Low-Power Metrics &amp; M3 Studio</h2>
          <p className="m3-type-body-small">
            Monitor WebSocket concurrency, standby zero-traffic efficiency, ETag 304 savings, and
            live HCT dynamic theme tokens.
          </p>
        </div>
        <div className="admin-header-actions">
          <M3Switch
            label="Auto-refresh (5s)"
            checked={autoRefresh}
            onChange={setAutoRefresh}
          />
          <M3Button variant="tonal" leadingIcon="refresh" onClick={() => void loadData()}>
            Refresh
          </M3Button>
        </div>
      </div>

      {errorMsg && <M3Banner tone="error" message={errorMsg} />}

      {/* Section A: Service Health */}
      {health && (
        <M3Card variant="elevated" padding="md" className="admin-health-banner">
          <div className="admin-health-banner__top">
            <div className="admin-health-banner__status">
              <M3StatusPill
                tone={health.status === 'ok' ? 'active' : 'interrupted'}
                icon={health.status === 'ok' ? 'verified_user' : 'error'}
                label={`Service: ${health.status.toUpperCase()}`}
              />
              <M3StatusPill
                size="sm"
                tone={health.db === 'ok' ? 'active' : 'interrupted'}
                label={`SQLite WAL: ${health.db.toUpperCase()}`}
              />
              <code className="admin-mono-pill">v{health.version}</code>
              <span className="m3-type-body-medium">
                Uptime: <strong>{formatUptime(health.uptime_sec)}</strong>
              </span>
            </div>
          </div>

          <div className="admin-health-banner__modules">
            <span className="m3-type-label-medium admin-muted">Active Server Modules:</span>
            <div className="admin-chip-row">
              {health.registered_modules.length === 0 ? (
                <span className="m3-type-body-small">Core kernel only (0 extension modules)</span>
              ) : (
                health.registered_modules.map((mod) => (
                  <M3Chip key={mod} variant="assist" leadingIcon="extension" label={mod} />
                ))
              )}
            </div>
          </div>
        </M3Card>
      )}

      {/* Section B: Low-Power & Protocol Metrics */}
      {metrics && (
        <section aria-label="Low-power and protocol metrics" className="admin-metrics-section">
          <h3 className="m3-type-title-medium">Low-Power &amp; Protocol Metrics</h3>
          <div className="admin-metrics-grid">
            <M3Card variant="outlined" padding="md" className="admin-metric-card">
              <div className="admin-metric-card__label">Active WS Devices</div>
              <div className="admin-metric-card__val">{metrics.active_ws_devices}</div>
              <div className="m3-type-body-small">Live guarded sockets</div>
            </M3Card>
            <M3Card variant="outlined" padding="md" className="admin-metric-card">
              <div className="admin-metric-card__label">Active WS Guardians</div>
              <div className="admin-metric-card__val">{metrics.active_ws_guardians}</div>
              <div className="m3-type-body-small">Connected guardian streams</div>
            </M3Card>
            <M3Card variant="outlined" padding="md" className="admin-metric-card">
              <div className="admin-metric-card__label">Active WS Admins</div>
              <div className="admin-metric-card__val">{metrics.active_ws_admins}</div>
              <div className="m3-type-body-small">Operator console sockets</div>
            </M3Card>
            <M3Card variant="filled" padding="md" className="admin-metric-card">
              <div className="admin-metric-card__label">Standby Transitions</div>
              <div className="admin-metric-card__val">{metrics.standby_transitions}</div>
              <div className="m3-type-body-small">Zero-network quiesce entries</div>
            </M3Card>
            <M3Card variant="filled" padding="md" className="admin-metric-card">
              <div className="admin-metric-card__label">Policy 304 ETag Hits</div>
              <div className="admin-metric-card__val">{metrics.policy_304_hits}</div>
              <div className="m3-type-body-small">0-byte conditional sync saves</div>
            </M3Card>
            <M3Card variant="outlined" padding="md" className="admin-metric-card">
              <div className="admin-metric-card__label">Kill Detections</div>
              <div className="admin-metric-card__val">{metrics.kill_detections}</div>
              <div className="m3-type-body-small">Abrupt terminations alerted</div>
            </M3Card>
            <M3Card variant="outlined" padding="md" className="admin-metric-card">
              <div className="admin-metric-card__label">Avg Kill Detection</div>
              <div className="admin-metric-card__val">
                {metrics.avg_kill_detection_ms.toFixed(1)} ms
              </div>
              <div className="m3-type-body-small">Mean detection latency</div>
            </M3Card>
            <M3Card variant="outlined" padding="md" className="admin-metric-card">
              <div className="admin-metric-card__label">Telemetry Batches</div>
              <div className="admin-metric-card__val">{metrics.total_telemetry_batches}</div>
              <div className="m3-type-body-small">Coalesced uploads processed</div>
            </M3Card>
            <M3Card variant="outlined" padding="md" className="admin-metric-card">
              <div className="admin-metric-card__label">Events Ingested</div>
              <div className="admin-metric-card__val">{metrics.total_events_ingested}</div>
              <div className="m3-type-body-small">Unique telemetry events</div>
            </M3Card>
            <M3Card variant="outlined" padding="md" className="admin-metric-card">
              <div className="admin-metric-card__label">Events Deduplicated</div>
              <div className="admin-metric-card__val">{metrics.total_events_deduplicated}</div>
              <div className="m3-type-body-small">Idempotent retries absorbed</div>
            </M3Card>
            <M3Card variant="filled" padding="md" className="admin-metric-card">
              <div className="admin-metric-card__label">Dedup Efficiency</div>
              <div className="admin-metric-card__val">{dedupEfficiencyPct}</div>
              <div className="m3-type-body-small">Duplicate ratio prevented</div>
            </M3Card>
          </div>
        </section>
      )}

      {/* Section C: Interactive M3 Theme & Dynamic Seed Color Studio */}
      <M3Card variant="elevated" padding="lg" className="admin-theme-studio">
        <div className="admin-panel__header">
          <div>
            <h3 className="m3-type-title-large">M3 Theme &amp; Dynamic Seed Color Studio</h3>
            <p className="m3-type-body-small">
              Powered live by Google <code>@material/material-color-utilities</code> HCT tonal
              palettes — persisted across reloads in <code>localStorage</code>.
            </p>
          </div>
          <M3Chip
            variant="assist"
            leadingIcon="palette"
            label={`${resolvedMode.toUpperCase()} · ${seed}`}
          />
        </div>

        <M3ThemeControls showSeeds showSystemOption />

        <M3Divider />

        <div className="admin-token-preview">
          <div className="m3-type-title-small">Computed HCT Color Roles</div>
          <div className="admin-token-strip">
            {TOKEN_SHOWCASE_ROLES.map((item) => (
              <div
                key={item.bgVar}
                className="admin-token-tile"
                style={{
                  backgroundColor: `var(${item.bgVar})`,
                  color: `var(${item.fgVar})`,
                }}
              >
                <span className="admin-token-tile__name">{item.label}</span>
                <code className="admin-token-tile__hex">{tokens[item.bgVar] ?? '—'}</code>
              </div>
            ))}
          </div>

          <div className="m3-type-title-small">5-Step Tonal Surface Container Ladder</div>
          <div className="admin-surface-ladder">
            {SURFACE_LADDER_ROLES.map((step) => (
              <div
                key={step.token}
                className="admin-surface-step"
                style={{ backgroundColor: `var(${step.token})` }}
              >
                <span className="m3-type-label-medium">{step.label}</span>
                <code className="admin-mono-sub">{tokens[step.token] ?? '—'}</code>
              </div>
            ))}
          </div>
        </div>
      </M3Card>
    </div>
  );
}
