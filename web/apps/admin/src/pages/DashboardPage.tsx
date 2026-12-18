import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ALL_PRESENCE_STATES,
  type AdminOverviewResponse,
  type AlertEnvelope,
  type PresenceState,
} from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Chip,
  M3CircularProgress,
  M3Icon,
  M3LinearProgress,
  M3List,
  M3ListItem,
  M3StatusPill,
} from '@yueguard/m3';
import { useAdminAuth } from '../context/AdminAuthContext.tsx';
import { useAdminRealtime } from '../context/AdminRealtimeContext.tsx';
import {
  extractErrorMessage,
  formatRelativeTime,
  formatUptime,
} from '../utils/format.ts';

function progressToneForState(
  state: PresenceState,
): 'primary' | 'active' | 'warning' | 'error' {
  switch (state) {
    case 'ACTIVE':
      return 'active';
    case 'DISCONNECT_GRACE':
    case 'PERMISSION_REVOKED':
      return 'warning';
    case 'INTERRUPTED_KILLED':
    case 'OFFLINE_TIMEOUT':
      return 'error';
    default:
      return 'primary';
  }
}

export function DashboardPage(): React.JSX.Element {
  const { client } = useAdminAuth();
  const { subscribe } = useAdminRealtime();
  const navigate = useNavigate();

  const [overview, setOverview] = useState<AdminOverviewResponse | null>(null);
  const [recentAlerts, setRecentAlerts] = useState<AlertEnvelope[]>([]);
  const [liveUptimeSec, setLiveUptimeSec] = useState<number>(0);
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadData = useCallback(async () => {
    try {
      setErrorMsg(null);
      const [ov, critAudit] = await Promise.all([
        client.getAdminOverview(),
        client.getAdminAudit({ severity: 'critical', limit: 10 }),
      ]);
      setOverview(ov);
      setLiveUptimeSec(ov.uptime_sec);

      const fetchedAlerts =
        critAudit.events.length > 0
          ? critAudit.events
          : (await client.getAdminAudit({ limit: 8 })).events;
      setRecentAlerts((prev) => {
        const byKey = new Map<string, AlertEnvelope>();
        for (const a of fetchedAlerts) {
          byKey.set(a.alert_id || a.id, a);
        }
        for (const a of prev) {
          const k = a.alert_id || a.id;
          if (!byKey.has(k)) {
            byKey.set(k, a);
          }
        }
        return Array.from(byKey.values())
          .sort(
            (a, b) =>
              new Date(b.occurred_at).getTime() - new Date(a.occurred_at).getTime(),
          )
          .slice(0, 10);
      });
    } catch (err) {
      setErrorMsg(extractErrorMessage(err, 'Failed to load dashboard overview'));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const hasOverview = overview !== null;

  // Smooth 1-second server uptime ticker synced with server response
  useEffect(() => {
    if (!hasOverview) return undefined;
    const timer = setInterval(() => {
      setLiveUptimeSec((prev) => prev + 1);
    }, 1000);
    return () => clearInterval(timer);
  }, [hasOverview]);

  // Live WS updates
  useEffect(() => {
    return subscribe((event) => {
      if (event.type === 'device.presence_changed') {
        const { from_state, to_state } = event.payload;
        setOverview((prev) => {
          if (!prev) return prev;
          const nextByState = { ...prev.by_state };
          if (from_state && typeof nextByState[from_state] === 'number') {
            nextByState[from_state] = Math.max(0, nextByState[from_state] - 1);
          }
          if (to_state && typeof nextByState[to_state] === 'number') {
            nextByState[to_state] = nextByState[to_state] + 1;
          }
          return { ...prev, by_state: nextByState };
        });

        if (debounceRef.current) clearTimeout(debounceRef.current);
        debounceRef.current = setTimeout(() => {
          void client
            .getAdminOverview()
            .then((fresh) => {
              setOverview(fresh);
              setLiveUptimeSec(fresh.uptime_sec);
            })
            .catch(() => {
              // Keep optimistic state on transient refresh failure
            });
        }, 300);
      } else if (event.type === 'alert.created') {
        const incoming = event.payload;
        const incomingKey = incoming.alert_id || incoming.id;
        setOverview((prev) =>
          prev
            ? { ...prev, unacknowledged_alerts: prev.unacknowledged_alerts + 1 }
            : prev,
        );
        setRecentAlerts((prev) => {
          const filtered = prev.filter((a) => (a.alert_id || a.id) !== incomingKey);
          return [incoming, ...filtered].slice(0, 10);
        });
      } else if (event.type === 'alert.acknowledged') {
        const { alert_id, group_id, acknowledged_at, acknowledged_by, acknowledged_all, ack_all, count } =
          event.payload;
        const decrement = count ?? 1;
        setOverview((prev) =>
          prev
            ? {
                ...prev,
                unacknowledged_alerts: Math.max(0, prev.unacknowledged_alerts - decrement),
              }
            : prev,
        );
        setRecentAlerts((prev) =>
          prev.map((a) => {
            const key = a.alert_id || a.id;
            if ((acknowledged_all || ack_all) && a.group_id === group_id && !a.acknowledged_at) {
              return { ...a, acknowledged_at, acknowledged_by };
            }
            if (alert_id && key === alert_id) {
              return { ...a, acknowledged_at, acknowledged_by };
            }
            return a;
          }),
        );
      } else if (event.type === 'unlock_request.created') {
        setOverview((prev) =>
          prev
            ? { ...prev, pending_unlock_requests: prev.pending_unlock_requests + 1 }
            : prev,
        );
      } else if (event.type === 'unlock_request.resolved') {
        setOverview((prev) =>
          prev
            ? {
                ...prev,
                pending_unlock_requests: Math.max(0, prev.pending_unlock_requests - 1),
              }
            : prev,
        );
      }
    });
  }, [subscribe, client]);

  useEffect(() => {
    return () => {
      if (debounceRef.current) clearTimeout(debounceRef.current);
    };
  }, []);

  if (loading && !overview) {
    return (
      <div className="admin-center-loader">
        <M3CircularProgress ariaLabel="Loading dashboard" />
      </div>
    );
  }

  const totalDevices = overview?.total_devices ?? 0;

  return (
    <div className="admin-page">
      <div className="admin-page-header">
        <div>
          <h2 className="m3-type-title-large">Fleet Overview</h2>
          <p className="m3-type-body-small">
            Real-time snapshot of all paired devices, presence states, and guard alerts.
          </p>
        </div>
        <M3Button
          variant="tonal"
          leadingIcon="refresh"
          onClick={() => void loadData()}
        >
          Refresh
        </M3Button>
      </div>

      {errorMsg && <M3Banner tone="error" message={errorMsg} />}

      {/* KPI Strip */}
      <section aria-label="System KPIs" className="admin-kpi-grid">
        <M3Card variant="elevated" padding="md" className="admin-kpi-card">
          <div className="admin-kpi-card__top">
            <span className="admin-kpi-card__label">Total Devices</span>
            <M3Icon name="devices" size={20} />
          </div>
          <div className="admin-kpi-card__value">{totalDevices}</div>
          <div className="admin-kpi-card__sub">
            {overview?.by_state.ACTIVE ?? 0} Active · {overview?.by_state.STANDBY ?? 0} Standby
          </div>
        </M3Card>

        <M3Card
          variant={overview && overview.unacknowledged_alerts > 0 ? 'filled' : 'elevated'}
          padding="md"
          className={[
            'admin-kpi-card',
            overview && overview.unacknowledged_alerts > 0 ? 'admin-kpi-card--alert' : '',
          ]
            .filter(Boolean)
            .join(' ')}
        >
          <div className="admin-kpi-card__top">
            <span className="admin-kpi-card__label">Unacknowledged Alerts</span>
            <M3Icon name="notifications_active" size={20} />
          </div>
          <div className="admin-kpi-card__value">{overview?.unacknowledged_alerts ?? 0}</div>
          <div className="admin-kpi-card__sub">Across all guard groups</div>
        </M3Card>

        <M3Card variant="elevated" padding="md" className="admin-kpi-card">
          <div className="admin-kpi-card__top">
            <span className="admin-kpi-card__label">Pending Unlocks</span>
            <M3Icon name="lock_open" size={20} />
          </div>
          <div className="admin-kpi-card__value">{overview?.pending_unlock_requests ?? 0}</div>
          <div className="admin-kpi-card__sub">Extra-time requests awaiting review</div>
        </M3Card>

        <M3Card variant="elevated" padding="md" className="admin-kpi-card">
          <div className="admin-kpi-card__top">
            <span className="admin-kpi-card__label">Registered Modules</span>
            <M3Icon name="extension" size={20} />
          </div>
          <div className="admin-kpi-card__value">{overview?.registered_modules ?? 0}</div>
          <div className="admin-kpi-card__sub">Built-in &amp; dynamic extensions</div>
        </M3Card>

        <M3Card variant="elevated" padding="md" className="admin-kpi-card">
          <div className="admin-kpi-card__top">
            <span className="admin-kpi-card__label">Server Uptime</span>
            <M3Icon name="monitor_heart" size={20} />
          </div>
          <div className="admin-kpi-card__value admin-kpi-card__value--sm">
            {formatUptime(liveUptimeSec)}
          </div>
          <div className="admin-kpi-card__sub">Continuous runtime</div>
        </M3Card>
      </section>

      <div className="admin-two-col">
        {/* 8-State Presence Breakdown */}
        <M3Card variant="filled" padding="md" className="admin-panel">
          <div className="admin-panel__header">
            <div>
              <h3 className="m3-type-title-medium">8-State Presence Breakdown</h3>
              <p className="m3-type-body-small">Click any presence state to filter the Fleet Inspector.</p>
            </div>
            <M3Button
              variant="text"
              size="sm"
              trailingIcon="arrow_forward"
              onClick={() => navigate('/fleet')}
            >
              View Fleet
            </M3Button>
          </div>

          <div className="admin-presence-list">
            {ALL_PRESENCE_STATES.map((state) => {
              const count = overview?.by_state[state] ?? 0;
              const pct = totalDevices > 0 ? Math.round((count / totalDevices) * 100) : 0;
              return (
                <button
                  key={state}
                  type="button"
                  className="admin-presence-row m3-state-layer"
                  onClick={() => navigate(`/fleet?state=${encodeURIComponent(state)}`)}
                >
                  <div className="admin-presence-row__top">
                    <M3StatusPill state={state} size="sm" />
                    <span className="admin-presence-row__count">
                      <strong>{count}</strong>
                      <span className="admin-muted"> ({pct}%)</span>
                    </span>
                  </div>
                  <M3LinearProgress
                    value={count}
                    max={Math.max(1, totalDevices)}
                    tone={progressToneForState(state)}
                    ariaLabel={`${state} device share`}
                  />
                </button>
              );
            })}
          </div>
        </M3Card>

        {/* Recent Critical Alerts Feed */}
        <M3Card variant="outlined" padding="md" className="admin-panel">
          <div className="admin-panel__header">
            <div>
              <h3 className="m3-type-title-medium">Recent Critical Alerts</h3>
              <p className="m3-type-body-small">Live updates pushed via Admin WebSocket.</p>
            </div>
            <M3Button
              variant="text"
              size="sm"
              trailingIcon="arrow_forward"
              onClick={() => navigate('/audit')}
            >
              Open Live Audit
            </M3Button>
          </div>

          {recentAlerts.length === 0 ? (
            <div className="admin-empty-box">
              <M3Icon name="verified_user" size={32} />
              <div className="m3-type-title-small">All Quiet</div>
              <div className="m3-type-body-small">No alerts have been recorded yet.</div>
            </div>
          ) : (
            <M3List divided ariaLabel="Recent alerts">
              {recentAlerts.map((alert) => {
                const key = alert.alert_id || alert.id;
                const sevTone =
                  alert.severity === 'critical'
                    ? 'interrupted'
                    : alert.severity === 'warning'
                      ? 'warning'
                      : 'primary';
                return (
                  <M3ListItem
                    key={key}
                    headline={alert.title}
                    supportingText={alert.message}
                    overline={`${alert.alert_type} · ${formatRelativeTime(alert.occurred_at)}`}
                    leading={
                      <M3StatusPill
                        size="sm"
                        tone={sevTone}
                        label={alert.severity.toUpperCase()}
                      />
                    }
                    trailing={
                      <div className="admin-alert-item-trailing">
                        <M3Chip variant="assist" label={alert.module_id} />
                      </div>
                    }
                    onClick={() => navigate('/audit')}
                  />
                );
              })}
            </M3List>
          )}
        </M3Card>
      </div>
    </div>
  );
}
