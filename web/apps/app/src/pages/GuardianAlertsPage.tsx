import { useMemo, useState } from 'react';
import type { AlertEnvelope, UnlockRequest } from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Chip,
  M3List,
  M3ListItem,
  M3StatusPill,
  M3TextField,
  useM3Snackbar,
} from '@yueguard/m3';
import { useGuardianRealtime } from '../context/GuardianRealtimeContext.tsx';
import { formatDateTime, formatDurationSec } from '../utils/format.ts';

type AlertFilter = 'all' | 'unread' | 'critical' | 'interruption' | 'unlock' | 'extension';

export function GuardianAlertsPage() {
  const {
    alerts,
    unlockRequests,
    unacknowledgedCount,
    devices,
    acknowledgeAlert,
    acknowledgeAllAlerts,
    decideUnlockRequest,
    refreshAlerts,
    refreshUnlockRequests,
  } = useGuardianRealtime();
  const { showSnackbar } = useM3Snackbar();

  const [filter, setFilter] = useState<AlertFilter>('all');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [ackAllBusy, setAckAllBusy] = useState(false);
  const [grantMinutesByReq, setGrantMinutesByReq] = useState<Record<string, string>>({});

  const deviceNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const d of devices) {
      map.set(d.id, d.device_name || d.name || d.id);
    }
    return map;
  }, [devices]);

  const pendingUnlocks = useMemo(
    () => unlockRequests.filter((r) => r.status === 'pending'),
    [unlockRequests],
  );

  const filteredAlerts = useMemo(() => {
    return alerts.filter((a: AlertEnvelope) => {
      switch (filter) {
        case 'unread':
          return !a.acknowledged_at;
        case 'critical':
          return a.severity === 'critical';
        case 'interruption':
          return (
            a.alert_type.includes('interrupted') ||
            a.alert_type.includes('offline') ||
            a.alert_type.includes('permission') ||
            a.alert_type.includes('tamper')
          );
        case 'unlock':
          return (
            a.alert_type.includes('unlock') || a.alert_type.includes('soft_block_bypassed')
          );
        case 'extension':
          return a.module_id !== 'core' && a.module_id !== 'app_usage';
        default:
          return true;
      }
    });
  }, [alerts, filter]);

  const handleAck = async (alertId: string) => {
    setBusyId(alertId);
    try {
      await acknowledgeAlert(alertId);
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to acknowledge alert.',
        tone: 'error',
      });
    } finally {
      setBusyId(null);
    }
  };

  const handleAckAll = async () => {
    setAckAllBusy(true);
    try {
      await acknowledgeAllAlerts();
      showSnackbar({ message: 'All alerts acknowledged.' });
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to acknowledge all alerts.',
        tone: 'error',
      });
    } finally {
      setAckAllBusy(false);
    }
  };

  const handleDecision = async (req: UnlockRequest, decision: 'approve' | 'deny') => {
    setBusyId(req.id);
    try {
      const minsStr = grantMinutesByReq[req.id] ?? String(Math.max(1, Math.round(req.requested_sec / 60)));
      const grantedSec = Math.max(60, Math.round((Number(minsStr) || 15) * 60));
      await decideUnlockRequest(req.id, decision, grantedSec, undefined, true);
      showSnackbar({
        message:
          decision === 'approve'
            ? `Approved ${Math.round(grantedSec / 60)}m extra time for ${req.package_id}.`
            : `Denied extra-time request for ${req.package_id}.`,
      });
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to process unlock request.',
        tone: 'error',
      });
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="yg-stack-md">
      {/* Live Extra-Time Unlock Requests */}
      <M3Card variant="elevated" padding="md" className="yg-stack-sm">
        <div className="yg-row-between yg-wrap-gap">
          <div>
            <h2 className="m3-type-title-medium">
              Pending Extra-Time Unlock Requests ({pendingUnlocks.length})
            </h2>
            <p className="m3-type-body-small yg-muted">
              Approving creates a live TemporaryGrant and pushes a policy update to active devices immediately.
            </p>
          </div>
          <M3Button
            variant="text"
            size="sm"
            leadingIcon="refresh"
            onClick={() => void refreshUnlockRequests()}
          >
            Refresh
          </M3Button>
        </div>

        {pendingUnlocks.length === 0 ? (
          <p className="m3-type-body-small yg-muted">No pending extra-time requests.</p>
        ) : (
          <div className="yg-stack-sm">
            {pendingUnlocks.map((req) => {
              const defaultMin = String(Math.max(1, Math.round(req.requested_sec / 60)));
              const minutesVal = grantMinutesByReq[req.id] ?? defaultMin;
              return (
                <M3Card key={req.id} variant="filled" padding="md" className="yg-stack-sm">
                  <div className="yg-row-between yg-wrap-gap">
                    <div className="yg-minw0">
                      <div className="m3-type-title-small yg-break">
                        {req.display_name || req.package_id}
                      </div>
                      <div className="m3-type-body-small yg-muted yg-break">
                        Device: {deviceNameById.get(req.device_id) ?? req.device_id} · Requested{' '}
                        {formatDurationSec(req.requested_sec)} · {formatDateTime(req.created_at)}
                      </div>
                      {req.reason && (
                        <div className="m3-type-body-medium yg-break">
                          &ldquo;{req.reason}&rdquo;
                        </div>
                      )}
                    </div>
                    <M3StatusPill tone="warning" label="Pending" size="sm" />
                  </div>

                  <div className="yg-unlock-decision-row">
                    <div className="yg-unlock-minutes-input">
                      <M3TextField
                        label="Grant Minutes"
                        type="number"
                        min={1}
                        max={240}
                        value={minutesVal}
                        onChange={(v) =>
                          setGrantMinutesByReq((prev) => ({ ...prev, [req.id]: v }))
                        }
                      />
                    </div>
                    <div className="yg-row-gap yg-wrap-gap">
                      <M3Button
                        variant="filled"
                        size="sm"
                        leadingIcon="check"
                        loading={busyId === req.id}
                        onClick={() => void handleDecision(req, 'approve')}
                      >
                        Approve
                      </M3Button>
                      <M3Button
                        variant="outlined"
                        tone="error"
                        size="sm"
                        leadingIcon="cancel"
                        loading={busyId === req.id}
                        onClick={() => void handleDecision(req, 'deny')}
                      >
                        Deny
                      </M3Button>
                    </div>
                  </div>
                </M3Card>
              );
            })}
          </div>
        )}
      </M3Card>

      {/* Alert Inbox */}
      <M3Card variant="outlined" padding="md" className="yg-stack-sm">
        <div className="yg-row-between yg-wrap-gap">
          <div>
            <h2 className="m3-type-title-medium">
              Real-Time Alert Inbox ({unacknowledgedCount} unread)
            </h2>
          </div>
          <div className="yg-row-gap yg-wrap-gap">
            <M3Button
              variant="text"
              size="sm"
              leadingIcon="refresh"
              onClick={() => void refreshAlerts()}
            >
              Refresh
            </M3Button>
            <M3Button
              variant="tonal"
              size="sm"
              leadingIcon="check_circle"
              disabled={unacknowledgedCount === 0}
              loading={ackAllBusy}
              onClick={() => void handleAckAll()}
            >
              Ack All
            </M3Button>
          </div>
        </div>

        <div className="yg-chip-wrap" role="group" aria-label="Filter alerts">
          {(
            [
              ['all', 'All'],
              ['unread', 'Unread'],
              ['critical', 'Critical'],
              ['interruption', 'Interruption'],
              ['unlock', 'Unlock'],
              ['extension', 'Extension'],
            ] as const
          ).map(([key, label]) => (
            <M3Chip
              key={key}
              variant="filter"
              label={label}
              selected={filter === key}
              onClick={() => setFilter(key)}
            />
          ))}
        </div>

        {filteredAlerts.length === 0 ? (
          <M3Banner tone="info" message="No alerts match the selected filter." />
        ) : (
          <M3List divided ariaLabel="Guardian alert inbox">
            {filteredAlerts.map((alert) => {
              const aid = alert.alert_id || alert.id;
              const sevTone =
                alert.severity === 'critical'
                  ? 'interrupted'
                  : alert.severity === 'warning'
                    ? 'warning'
                    : 'neutral';
              return (
                <M3ListItem
                  key={aid}
                  overline={`${alert.module_id.toUpperCase()} · ${alert.alert_type} · ${formatDateTime(alert.occurred_at)}`}
                  headline={<span className="yg-break">{alert.title}</span>}
                  supportingText={
                    <span className="yg-break">
                      {alert.message}
                      {alert.device_id
                        ? ` · Device: ${deviceNameById.get(alert.device_id) ?? alert.device_id}`
                        : ''}
                    </span>
                  }
                  trailing={
                    <div className="yg-row-gap yg-wrap-gap">
                      <M3StatusPill tone={sevTone} label={alert.severity} size="sm" />
                      {alert.acknowledged_at ? (
                        <M3Chip label="Acked" variant="assist" leadingIcon="check" />
                      ) : (
                        <M3Button
                          variant="tonal"
                          size="sm"
                          loading={busyId === aid}
                          onClick={() => void handleAck(aid)}
                        >
                          Acknowledge
                        </M3Button>
                      )}
                    </div>
                  }
                />
              );
            })}
          </M3List>
        )}
      </M3Card>
    </div>
  );
}
