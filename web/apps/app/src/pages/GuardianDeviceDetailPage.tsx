import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import type {
  DeviceDetail,
  InterruptionLog,
  ModuleDescriptor,
  PolicyBundle,
} from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3CircularProgress,
  M3DataTable,
  M3Dialog,
  M3PresenceTimeline,
  M3StatusPill,
  M3Tabs,
  useM3Snackbar,
  type M3Column,
  type M3TimelineEntry,
} from '@yueguard/m3';
import { useAppAuth } from '../context/AppAuthContext.tsx';
import { useGuardianRealtime } from '../context/GuardianRealtimeContext.tsx';
import {
  GenericSchemaModulePanel,
  type ClientModuleRegistry,
} from '../modules/registry.tsx';
import { formatDateTime, formatDurationMs } from '../utils/format.ts';

type DetailTab = 'analytics' | 'rules' | 'presence' | 'extensions';

export interface GuardianDeviceDetailPageProps {
  registry: ClientModuleRegistry;
}

export function GuardianDeviceDetailPage({ registry }: GuardianDeviceDetailPageProps) {
  const { id } = useParams<{ id: string }>();
  const deviceId = id ?? '';
  const navigate = useNavigate();
  const { client, group } = useAppAuth();
  const { devices, lastUsageUpdate, refreshFleet } = useGuardianRealtime();
  const { showSnackbar } = useM3Snackbar();

  const [activeTab, setActiveTab] = useState<DetailTab>('analytics');
  const [detail, setDetail] = useState<DeviceDetail | null>(null);
  const [policyBundle, setPolicyBundle] = useState<PolicyBundle | null>(null);
  const [policyEtag, setPolicyEtag] = useState('');
  const [interruptions, setInterruptions] = useState<InterruptionLog[]>([]);
  const [modules, setModules] = useState<ModuleDescriptor[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorText, setErrorText] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState(false);
  const [unpairConfirmOpen, setUnpairConfirmOpen] = useState(false);

  // Race fence for rapid device switching
  const selectedDeviceIdRef = useRef(deviceId);
  selectedDeviceIdRef.current = deviceId;

  const liveDeviceSummary = useMemo(
    () => devices.find((d) => d.id === deviceId) ?? null,
    [deviceId, devices],
  );

  const loadAll = useCallback(async () => {
    if (!deviceId) return;
    const targetId = deviceId;
    setLoading(true);
    setErrorText(null);
    try {
      const [devRes, polRes, intRes, modRes] = await Promise.all([
        client.getDevice(targetId),
        client.getPolicy(targetId),
        client.listDeviceInterruptions(targetId, 100),
        client.listModules(),
      ]);
      if (selectedDeviceIdRef.current !== targetId) return;
      setDetail(devRes);
      if (!polRes.notModified) {
        setPolicyBundle(polRes.bundle);
        setPolicyEtag(polRes.etag || polRes.bundle.policy_hash);
      }
      setInterruptions(intRes.interruptions ?? []);
      setModules(modRes.modules ?? []);
    } catch (err) {
      if (selectedDeviceIdRef.current !== targetId) return;
      setErrorText(err instanceof Error ? err.message : 'Failed to load device details.');
    } finally {
      if (selectedDeviceIdRef.current === targetId) setLoading(false);
    }
  }, [client, deviceId]);

  useEffect(() => {
    setDetail(null);
    setPolicyBundle(null);
    setPolicyEtag('');
    setInterruptions([]);
    void loadAll();
  }, [loadAll]);

  const reloadPolicy = useCallback(async () => {
    const targetId = deviceId;
    const polRes = await client.getPolicy(targetId);
    if (selectedDeviceIdRef.current !== targetId) return;
    if (!polRes.notModified) {
      setPolicyBundle(polRes.bundle);
      setPolicyEtag(polRes.etag || polRes.bundle.policy_hash);
    }
    const devRes = await client.getDevice(targetId);
    if (selectedDeviceIdRef.current === targetId) {
      setDetail(devRes);
    }
  }, [client, deviceId]);

  const effectivePresence =
    liveDeviceSummary?.presence_state ?? detail?.presence_state ?? 'UNPAIRED';

  const handlePauseResume = async () => {
    if (!deviceId) return;
    setActionBusy(true);
    try {
      if (effectivePresence === 'PAUSED') {
        await client.resumeDevice(deviceId);
        showSnackbar({ message: 'Monitoring resumed.' });
      } else {
        await client.pauseDevice(deviceId, { duration_sec: 1800, reason: 'Guardian pause' });
        showSnackbar({ message: 'Monitoring paused for 30 minutes.' });
      }
      await Promise.all([loadAll(), refreshFleet()]);
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to update monitoring state.',
        tone: 'error',
      });
    } finally {
      setActionBusy(false);
    }
  };

  const handleUnpair = async () => {
    if (!deviceId) return;
    setActionBusy(true);
    try {
      await client.unpairDevice(deviceId);
      setUnpairConfirmOpen(false);
      showSnackbar({ message: 'Device unpaired and device token revoked.' });
      await refreshFleet();
      navigate('/guardian/devices', { replace: true });
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to unpair device.',
        tone: 'error',
      });
    } finally {
      setActionBusy(false);
    }
  };

  const timelineEntries = useMemo<M3TimelineEntry[]>(
    () =>
      interruptions.map((item) => ({
        id: item.id,
        timestamp: formatDateTime(item.started_at),
        state: item.state_entered,
        title: item.reason.replace(/_/g, ' '),
        detail: item.recovered_at
          ? `Recovered at ${formatDateTime(item.recovered_at)}`
          : 'Unrecovered / active interruption',
        downtimeMs: item.downtime_ms,
        exitReason: item.last_exit_info?.reason ?? null,
      })),
    [interruptions],
  );

  const interruptionColumns = useMemo<M3Column<InterruptionLog>[]>(
    () => [
      {
        key: 'state',
        header: 'State',
        render: (row) => <M3StatusPill state={row.state_entered} size="sm" />,
      },
      {
        key: 'reason',
        header: 'Reason',
        render: (row) => <span className="yg-break">{row.reason}</span>,
      },
      {
        key: 'started_at',
        header: 'Started',
        sortable: true,
        sortValue: (row) => Date.parse(row.started_at) || 0,
        render: (row) => formatDateTime(row.started_at),
      },
      {
        key: 'recovered_at',
        header: 'Recovered',
        render: (row) => formatDateTime(row.recovered_at),
      },
      {
        key: 'downtime_ms',
        header: 'Downtime',
        sortable: true,
        sortValue: (row) => row.downtime_ms ?? -1,
        render: (row) => (row.downtime_ms != null ? formatDurationMs(row.downtime_ms) : '—'),
      },
      {
        key: 'exit',
        header: 'Exit Info',
        render: (row) => <span className="yg-break">{row.last_exit_info?.reason ?? '—'}</span>,
      },
    ],
    [],
  );

  const appUsagePlugin = registry.get('app_usage');
  const appUsageDescriptor = modules.find((m) => m.id === 'app_usage') ?? {
    id: 'app_usage',
    name: 'App Usage Control',
    version: '1.0.0',
    enabled: true,
    builtin: true,
    capabilities: [],
    event_types: [],
  };

  if (loading && !detail) {
    return (
      <div className="yg-center-pad">
        <M3CircularProgress ariaLabel="Loading device details" />
      </div>
    );
  }

  return (
    <div className="yg-stack-md">
      <div className="yg-row-between yg-wrap-gap">
        <div className="yg-row-gap yg-minw0">
          <M3Button
            variant="text"
            size="sm"
            leadingIcon="arrow_back"
            className="yg-shrink-0"
            onClick={() => navigate('/guardian/devices')}
          >
            Fleet
          </M3Button>
          <div className="yg-minw0 yg-flex-1">
            <h2 className="m3-type-title-large yg-break">
              {detail?.device_name || detail?.name || deviceId}
            </h2>
            <p className="m3-type-body-small yg-muted yg-break">
              {detail?.platform ?? 'device'} · Policy v{policyBundle?.policy_version ?? detail?.policy_version ?? 0} · Last seen{' '}
              {formatDateTime(liveDeviceSummary?.last_seen_at ?? detail?.last_seen_at)}
            </p>
          </div>
        </div>
        <div className="yg-row-gap yg-wrap-gap">
          <M3StatusPill state={effectivePresence} />
          {effectivePresence !== 'UNPAIRED' && (
            <>
              <M3Button
                variant="tonal"
                size="sm"
                leadingIcon={effectivePresence === 'PAUSED' ? 'play_circle' : 'pause_circle'}
                loading={actionBusy}
                onClick={() => void handlePauseResume()}
              >
                {effectivePresence === 'PAUSED' ? 'Resume' : 'Pause'}
              </M3Button>
              <M3Button
                variant="outlined"
                tone="error"
                size="sm"
                leadingIcon="link_off"
                onClick={() => setUnpairConfirmOpen(true)}
              >
                Unpair
              </M3Button>
            </>
          )}
        </div>
      </div>

      {errorText && <M3Banner tone="error" message={errorText} />}

      <M3Tabs
        ariaLabel="Device detail tabs"
        activeKey={activeTab}
        onChange={(k) => setActiveTab(k as DetailTab)}
        tabs={[
          { key: 'analytics', label: 'Usage Analytics', icon: 'bar_chart' },
          { key: 'rules', label: 'App Limits & Schedules', icon: 'schedule' },
          {
            key: 'presence',
            label: 'Presence & Interruptions',
            icon: 'history',
            badge: interruptions.length > 0 ? interruptions.length : undefined,
          },
          {
            key: 'extensions',
            label: 'Extension Modules',
            icon: 'extension',
            badge: modules.length > 0 ? modules.length : undefined,
          },
        ]}
      />

      {activeTab === 'analytics' && appUsagePlugin?.renderAnalyticsPanel && (
        appUsagePlugin.renderAnalyticsPanel({
          client,
          deviceId,
          groupId: group?.id ?? detail?.group_id ?? '',
          lastUsageUpdatedAt:
            lastUsageUpdate?.device_id === deviceId
              ? `${lastUsageUpdate.date}:${lastUsageUpdate.total_usage_sec}`
              : null,
        })
      )}

      {activeTab === 'rules' && policyBundle && appUsagePlugin?.renderPolicyPanel && (
        appUsagePlugin.renderPolicyPanel({
          client,
          deviceId,
          groupId: group?.id ?? detail?.group_id ?? '',
          descriptor: appUsageDescriptor,
          policyBundle,
          policyEtag,
          onPolicyMutated: reloadPolicy,
        })
      )}

      {activeTab === 'presence' && (
        <div className="yg-stack-md">
          <M3Card variant="outlined" padding="md" className="yg-stack-sm">
            <div className="yg-row-between yg-wrap-gap">
              <h3 className="m3-type-title-medium">Interruption &amp; Kill Timeline</h3>
              <M3Button
                variant="text"
                size="sm"
                leadingIcon="refresh"
                onClick={() => void loadAll()}
              >
                Refresh
              </M3Button>
            </div>
            <M3PresenceTimeline
              entries={timelineEntries}
              emptyText="No interruptions, unexpected kills, or timeouts recorded for this device."
            />
          </M3Card>

          <M3Card variant="outlined" padding="md" className="yg-stack-sm">
            <h3 className="m3-type-title-medium">Interruption Audit Log</h3>
            <M3DataTable
              ariaLabel="Device interruptions table"
              columns={interruptionColumns}
              rows={interruptions}
              getRowKey={(row) => row.id}
              emptyTitle="Zero interruptions"
              emptyDescription="Standby quiesce never creates false interruption logs."
            />
          </M3Card>
        </div>
      )}

      {activeTab === 'extensions' && policyBundle && (
        <div className="yg-stack-md">
          {modules.length === 0 ? (
            <M3Banner
              tone="info"
              message="No extension modules returned by server."
            />
          ) : (
            modules.map((mod) => {
              const plugin = registry.get(mod.id);
              const panelProps = {
                client,
                deviceId,
                groupId: group?.id ?? detail?.group_id ?? '',
                descriptor: mod,
                policyBundle,
                policyEtag,
                onPolicyMutated: reloadPolicy,
              };
              if (plugin?.renderConfigPanel) {
                return <div key={mod.id}>{plugin.renderConfigPanel(panelProps)}</div>;
              }
              return <GenericSchemaModulePanel key={mod.id} {...panelProps} />;
            })
          )}
        </div>
      )}

      <M3Dialog
        open={unpairConfirmOpen}
        onClose={() => setUnpairConfirmOpen(false)}
        title="Unpair This Device?"
        description="Unpairing revokes the device token immediately and closes its active WebSocket session (code 4003)."
        icon="link_off"
        size="sm"
        actions={
          <>
            <M3Button variant="text" onClick={() => setUnpairConfirmOpen(false)}>
              Cancel
            </M3Button>
            <M3Button
              variant="filled"
              tone="error"
              loading={actionBusy}
              onClick={() => void handleUnpair()}
            >
              Unpair Device
            </M3Button>
          </>
        }
      />
    </div>
  );
}
