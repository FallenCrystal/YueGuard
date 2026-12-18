import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  isYueGuardApiError,
  type AlertEnvelope,
  type AlertSeverity,
  type FleetDeviceInspectorItem,
  type ModuleDescriptor,
} from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Chip,
  M3CircularProgress,
  M3Icon,
  M3Select,
  M3StatusPill,
  M3TextField,
  useM3Snackbar,
} from '@yueguard/m3';
import { useAdminAuth } from '../context/AdminAuthContext.tsx';
import { useAdminRealtime } from '../context/AdminRealtimeContext.tsx';
import {
  extractErrorMessage,
  formatRelativeTime,
  formatTimestamp,
} from '../utils/format.ts';

const MAX_AUDIT_ROWS = 500;

function getAlertKey(a: AlertEnvelope): string {
  return a.alert_id || a.id;
}

export function AuditPage(): React.JSX.Element {
  const { client, group } = useAdminAuth();
  const { status: wsStatus, subscribe } = useAdminRealtime();
  const { showSnackbar } = useM3Snackbar();

  const [events, setEvents] = useState<AlertEnvelope[]>([]);
  const [modules, setModules] = useState<ModuleDescriptor[]>([]);
  const [deviceNameMap, setDeviceNameMap] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [severityFilter, setSeverityFilter] = useState<AlertSeverity | 'ALL'>('ALL');
  const [moduleFilter, setModuleFilter] = useState<string>('ALL');
  const [deviceQuery, setDeviceQuery] = useState('');
  const [unackedOnly, setUnackedOnly] = useState(false);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [ackingIds, setAckingIds] = useState<Record<string, boolean>>({});

  const loadAudit = useCallback(async () => {
    try {
      setErrorMsg(null);
      const [auditRes, modRes, fleetRes] = await Promise.all([
        client.getAdminAudit({ limit: 100 }),
        client.listModules().catch(() => ({ modules: [] as ModuleDescriptor[] })),
        client.getAdminFleet().catch(() => ({ devices: [] as FleetDeviceInspectorItem[] })),
      ]);

      setEvents((prev) => {
        const byKey = new Map<string, AlertEnvelope>();
        for (const ev of auditRes.events) {
          byKey.set(getAlertKey(ev), ev);
        }
        for (const ev of prev) {
          const k = getAlertKey(ev);
          if (!byKey.has(k)) {
            byKey.set(k, ev);
          }
        }
        return Array.from(byKey.values())
          .sort(
            (a, b) =>
              new Date(b.occurred_at).getTime() - new Date(a.occurred_at).getTime(),
          )
          .slice(0, MAX_AUDIT_ROWS);
      });
      setModules(modRes.modules);
      const map: Record<string, string> = {};
      for (const dev of fleetRes.devices) {
        map[dev.id] = dev.device_name || dev.name;
      }
      setDeviceNameMap(map);
    } catch (err) {
      setErrorMsg(extractErrorMessage(err, 'Failed to load audit stream'));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadAudit();
  }, [loadAudit]);

  // Live WS subscription — strictly deduplicated by alert_id || id (no duplicate rows from extension.event)
  useEffect(() => {
    return subscribe((event) => {
      if (event.type === 'alert.created') {
        const incoming = event.payload;
        const incomingKey = getAlertKey(incoming);
        setEvents((prev) => {
          const withoutDup = prev.filter((a) => getAlertKey(a) !== incomingKey);
          return [incoming, ...withoutDup].slice(0, MAX_AUDIT_ROWS);
        });
      } else if (event.type === 'alert.acknowledged') {
        const { alert_id, group_id, acknowledged_at, acknowledged_by, acknowledged_all, ack_all } =
          event.payload;
        setEvents((prev) =>
          prev.map((a) => {
            const key = getAlertKey(a);
            if ((acknowledged_all || ack_all) && a.group_id === group_id && !a.acknowledged_at) {
              return { ...a, acknowledged_at, acknowledged_by };
            }
            if (alert_id && key === alert_id) {
              return { ...a, acknowledged_at, acknowledged_by };
            }
            return a;
          }),
        );
      }
    });
  }, [subscribe]);

  const moduleOptions = useMemo(() => {
    const ids = new Set<string>(['core']);
    for (const m of modules) ids.add(m.id);
    for (const ev of events) {
      if (ev.module_id) ids.add(ev.module_id);
    }
    return [
      { value: 'ALL', label: 'All Modules' },
      ...Array.from(ids)
        .sort()
        .map((id) => ({ value: id, label: id })),
    ];
  }, [modules, events]);

  const filteredEvents = useMemo(() => {
    const q = deviceQuery.trim().toLowerCase();
    return events.filter((ev) => {
      if (severityFilter !== 'ALL' && ev.severity !== severityFilter) {
        return false;
      }
      if (moduleFilter !== 'ALL' && ev.module_id !== moduleFilter) {
        return false;
      }
      if (unackedOnly && Boolean(ev.acknowledged_at)) {
        return false;
      }
      if (q) {
        const devId = (ev.device_id ?? '').toLowerCase();
        const devName = (ev.device_id ? (deviceNameMap[ev.device_id] ?? '') : '').toLowerCase();
        const text = `${devId} ${devName} ${ev.title} ${ev.message} ${ev.alert_type}`.toLowerCase();
        if (!text.includes(q)) return false;
      }
      return true;
    });
  }, [events, severityFilter, moduleFilter, unackedOnly, deviceQuery, deviceNameMap]);

  const handleAcknowledge = async (alert: AlertEnvelope): Promise<void> => {
    const key = getAlertKey(alert);
    setAckingIds((prev) => ({ ...prev, [key]: true }));
    try {
      const updated = await client.ackAlert(key);
      setEvents((prev) =>
        prev.map((item) => (getAlertKey(item) === key ? { ...item, ...updated } : item)),
      );
      showSnackbar({ message: 'Alert acknowledged', tone: 'default' });
    } catch (err) {
      if (isYueGuardApiError(err) && err.status === 403) {
        showSnackbar({
          message: 'Only members of this alert’s guard group can acknowledge it (403 FORBIDDEN).',
          tone: 'warning',
        });
      } else {
        showSnackbar({
          message: extractErrorMessage(err, 'Failed to acknowledge alert'),
          tone: 'error',
        });
      }
    } finally {
      setAckingIds((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
    }
  };

  const toggleExpand = (key: string): void => {
    setExpandedIds((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <div className="admin-page">
      <div className="admin-page-header">
        <div>
          <h2 className="m3-type-title-large">Global Alerts &amp; Audit Stream</h2>
          <p className="m3-type-body-small">
            Real-time alert log updated instantaneously via WebSocket without page reload.
          </p>
        </div>
        <div className="admin-header-actions">
          <M3StatusPill
            size="sm"
            tone={
              wsStatus === 'open'
                ? 'active'
                : wsStatus === 'connecting' || wsStatus === 'reconnecting'
                  ? 'warning'
                  : 'interrupted'
            }
            pulse={wsStatus === 'open'}
            label={
              wsStatus === 'open'
                ? 'Live Stream Active'
                : wsStatus === 'connecting'
                  ? 'Connecting…'
                  : wsStatus === 'reconnecting'
                    ? 'Reconnecting…'
                    : 'Stream Offline'
            }
          />
          <M3Button variant="tonal" leadingIcon="refresh" onClick={() => void loadAudit()}>
            Refresh
          </M3Button>
        </div>
      </div>

      {errorMsg && <M3Banner tone="error" message={errorMsg} />}

      {/* Filter Bar */}
      <M3Card variant="outlined" padding="md" className="admin-filter-card">
        <div className="admin-chip-row" role="group" aria-label="Filter by severity">
          {(['ALL', 'critical', 'warning', 'info'] as const).map((sev) => (
            <M3Chip
              key={sev}
              variant="filter"
              selected={severityFilter === sev}
              label={sev === 'ALL' ? `All (${events.length})` : sev.toUpperCase()}
              onClick={() => setSeverityFilter(sev)}
            />
          ))}
          <M3Chip
            variant="filter"
            selected={unackedOnly}
            label="Unacknowledged Only"
            onClick={() => setUnackedOnly((prev) => !prev)}
          />
        </div>

        <div className="admin-audit-filter-inputs">
          <M3Select
            label="Module"
            value={moduleFilter}
            onChange={setModuleFilter}
            options={moduleOptions}
          />
          <M3TextField
            label="Filter by device, type, or keyword"
            type="search"
            leadingIcon="search"
            value={deviceQuery}
            onChange={setDeviceQuery}
          />
        </div>
      </M3Card>

      {loading && events.length === 0 ? (
        <div className="admin-center-loader">
          <M3CircularProgress ariaLabel="Loading audit events" />
        </div>
      ) : filteredEvents.length === 0 ? (
        <M3Card variant="filled" padding="lg">
          <div className="admin-empty-box">
            <M3Icon name="notifications" size={32} />
            <div className="m3-type-title-medium">No matching audit events</div>
            <div className="m3-type-body-small">
              New real-time alerts from guarded devices will stream in automatically.
            </div>
          </div>
        </M3Card>
      ) : (
        <div className="admin-audit-list" role="feed" aria-label="Global audit alerts">
          {filteredEvents.map((alert) => {
            const key = getAlertKey(alert);
            const sevTone =
              alert.severity === 'critical'
                ? 'interrupted'
                : alert.severity === 'warning'
                  ? 'warning'
                  : 'primary';
            const deviceLabel = alert.device_id
              ? deviceNameMap[alert.device_id]
                ? `${deviceNameMap[alert.device_id]} (${alert.device_id})`
                : alert.device_id
              : 'System';
            const canAckOwnGroup = Boolean(
              !alert.acknowledged_at && group && alert.group_id === group.id,
            );
            const hasPayload =
              alert.payload && Object.keys(alert.payload).length > 0;
            const isExpanded = Boolean(expandedIds[key]);

            return (
              <M3Card key={key} variant="elevated" padding="md" className="admin-audit-row">
                <div className="admin-audit-row__top">
                  <div className="admin-audit-row__badges">
                    <M3StatusPill
                      size="sm"
                      tone={sevTone}
                      icon={
                        alert.severity === 'critical'
                          ? 'error'
                          : alert.severity === 'warning'
                            ? 'warning'
                            : 'info'
                      }
                      label={alert.severity.toUpperCase()}
                    />
                    <M3Chip variant="assist" label={alert.module_id} />
                    <code className="admin-mono-pill">{alert.alert_type}</code>
                  </div>
                  <time
                    className="admin-audit-row__time"
                    title={formatTimestamp(alert.occurred_at)}
                  >
                    {formatTimestamp(alert.occurred_at)} ({formatRelativeTime(alert.occurred_at)})
                  </time>
                </div>

                <div className="admin-audit-row__body">
                  <div className="m3-type-title-medium">{alert.title}</div>
                  {alert.message && (
                    <div className="m3-type-body-medium admin-audit-row__msg">
                      {alert.message}
                    </div>
                  )}
                </div>

                <div className="admin-audit-row__footer">
                  <div className="admin-audit-row__meta">
                    <span className="m3-type-body-small">
                      <strong>Device:</strong> {deviceLabel}
                    </span>
                    <span className="m3-type-body-small">
                      <strong>Group:</strong> <code className="admin-mono-sub">{alert.group_id}</code>
                    </span>
                  </div>

                  <div className="admin-audit-row__actions">
                    {hasPayload && (
                      <M3Button
                        variant="text"
                        size="sm"
                        leadingIcon="code"
                        onClick={() => toggleExpand(key)}
                      >
                        {isExpanded ? 'Hide Payload' : 'Payload'}
                      </M3Button>
                    )}

                    {alert.acknowledged_at ? (
                      <M3StatusPill
                        size="sm"
                        tone="active"
                        icon="check_circle"
                        label={`Acknowledged ${formatRelativeTime(alert.acknowledged_at)}`}
                      />
                    ) : canAckOwnGroup ? (
                      <M3Button
                        variant="tonal"
                        size="sm"
                        leadingIcon="check"
                        loading={Boolean(ackingIds[key])}
                        onClick={() => void handleAcknowledge(alert)}
                      >
                        Acknowledge
                      </M3Button>
                    ) : (
                      <M3Chip
                        variant="assist"
                        label="Other group"
                        title="Only members of this guard group can acknowledge alerts"
                      />
                    )}
                  </div>
                </div>

                {hasPayload && isExpanded && (
                  <pre className="admin-code-block">
                    {JSON.stringify(alert.payload, null, 2)}
                  </pre>
                )}
              </M3Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
