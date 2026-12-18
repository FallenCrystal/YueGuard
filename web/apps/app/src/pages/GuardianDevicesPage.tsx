import { useMemo, useState } from 'react';
import { useNavigate, useOutletContext } from 'react-router-dom';
import type { DeviceSummary } from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3CircularProgress,
  M3Icon,
  M3StatusPill,
  useM3Snackbar,
} from '@yueguard/m3';
import { useAppAuth } from '../context/AppAuthContext.tsx';
import { useGuardianRealtime } from '../context/GuardianRealtimeContext.tsx';
import { formatDateTime } from '../utils/format.ts';

interface GuardianOutletContext {
  openPairDialog: () => void;
}

export function GuardianDevicesPage() {
  const navigate = useNavigate();
  const outletCtx = useOutletContext<GuardianOutletContext | null>();
  const { client } = useAppAuth();
  const {
    devices,
    unacknowledgedCount,
    pendingUnlockCount,
    loadingInitial,
    refreshFleet,
  } = useGuardianRealtime();
  const { showSnackbar } = useM3Snackbar();
  const [busyDeviceId, setBusyDeviceId] = useState<string | null>(null);

  const stats = useMemo(() => {
    let active = 0;
    let standby = 0;
    let attention = 0;
    for (const d of devices) {
      if (d.presence_state === 'ACTIVE') active++;
      else if (d.presence_state === 'STANDBY') standby++;
      else if (
        d.presence_state === 'INTERRUPTED_KILLED' ||
        d.presence_state === 'OFFLINE_TIMEOUT' ||
        d.presence_state === 'PERMISSION_REVOKED' ||
        d.presence_state === 'DISCONNECT_GRACE'
      ) {
        attention++;
      }
    }
    return { total: devices.length, active, standby, attention };
  }, [devices]);

  const handleTogglePause = async (device: DeviceSummary) => {
    setBusyDeviceId(device.id);
    try {
      if (device.presence_state === 'PAUSED') {
        await client.resumeDevice(device.id);
        showSnackbar({ message: `Resumed monitoring for ${device.device_name || device.name}.` });
      } else {
        await client.pauseDevice(device.id, { duration_sec: 1800, reason: 'Guardian quick pause' });
        showSnackbar({ message: `Paused monitoring for ${device.device_name || device.name} (30m).` });
      }
      await refreshFleet();
    } catch (err) {
      showSnackbar({
        message: err instanceof Error ? err.message : 'Failed to update device state.',
        tone: 'error',
      });
    } finally {
      setBusyDeviceId(null);
    }
  };

  return (
    <div className="yg-stack-md">
      {/* KPI Strip */}
      <div className="yg-kpi-grid">
        <M3Card variant="filled" padding="md">
          <div className="m3-type-label-medium yg-muted">Total Devices</div>
          <div className="m3-type-headline-medium yg-kpi-value">{stats.total}</div>
        </M3Card>
        <M3Card variant="filled" padding="md">
          <div className="m3-type-label-medium yg-muted">Active Online</div>
          <div className="m3-type-headline-medium yg-kpi-value">{stats.active}</div>
        </M3Card>
        <M3Card variant="filled" padding="md">
          <div className="m3-type-label-medium yg-muted">Standby Silent</div>
          <div className="m3-type-headline-medium yg-kpi-value">{stats.standby}</div>
        </M3Card>
        <M3Card variant="filled" padding="md">
          <div className="m3-type-label-medium yg-muted">Attention / Alerts</div>
          <div className="m3-type-headline-medium yg-kpi-value">
            {stats.attention} / {unacknowledgedCount}
          </div>
        </M3Card>
      </div>

      {pendingUnlockCount > 0 && (
        <M3Banner
          tone="warning"
          title={`${pendingUnlockCount} Pending Extra-Time Request${pendingUnlockCount === 1 ? '' : 's'}`}
          message="A guarded device requested additional screen time."
          actions={
            <M3Button
              variant="tonal"
              size="sm"
              onClick={() => navigate('/guardian/alerts')}
            >
              Review Now
            </M3Button>
          }
        />
      )}

      <div className="yg-row-between yg-wrap-gap">
        <h2 className="m3-type-title-large">Paired Devices</h2>
        <div className="yg-row-gap yg-wrap-gap">
          <M3Button
            variant="outlined"
            size="sm"
            leadingIcon="refresh"
            onClick={() => void refreshFleet()}
          >
            Refresh
          </M3Button>
          <M3Button
            variant="filled"
            size="sm"
            leadingIcon="qr_code_2"
            onClick={() => outletCtx?.openPairDialog()}
          >
            Pair Device
          </M3Button>
        </div>
      </div>

      {loadingInitial && devices.length === 0 ? (
        <div className="yg-center-pad">
          <M3CircularProgress ariaLabel="Loading paired devices" />
        </div>
      ) : devices.length === 0 ? (
        <M3Card variant="outlined" padding="lg" className="yg-stack-sm yg-text-center">
          <div className="yg-row-center">
            <M3Icon name="devices" size={36} />
          </div>
          <h3 className="m3-type-title-medium">No Devices Paired Yet</h3>
          <p className="m3-type-body-medium yg-muted">
            Generate a single-use pairing code and QR code to enroll a Guarded device.
          </p>
          <div className="yg-row-center">
            <M3Button
              variant="filled"
              leadingIcon="add"
              onClick={() => outletCtx?.openPairDialog()}
            >
              Pair Your First Device
            </M3Button>
          </div>
        </M3Card>
      ) : (
        <div className="yg-device-grid">
          {devices.map((device) => {
            const label = device.device_name || device.name || device.id;
            const isPaused = device.presence_state === 'PAUSED';
            const isUnpaired = device.presence_state === 'UNPAIRED';
            return (
              <M3Card key={device.id} variant="elevated" padding="md" className="yg-stack-sm yg-device-card">
                <div className="yg-row-between yg-wrap-gap">
                  <div className="yg-minw0">
                    <h3 className="m3-type-title-medium yg-break">{label}</h3>
                    <div className="m3-type-body-small yg-muted yg-break">
                      {device.platform} · Policy v{device.policy_version} · {device.id}
                    </div>
                  </div>
                  <M3StatusPill state={device.presence_state} size="sm" />
                </div>

                <div className="m3-type-body-small yg-muted yg-break">
                  {device.presence_state === 'STANDBY' && device.standby_since
                    ? `Standby since ${formatDateTime(device.standby_since)} (0 network traffic)`
                    : `Last seen ${formatDateTime(device.last_seen_at)}`}
                </div>

                <div className="yg-row-between yg-wrap-gap">
                  <M3Button
                    variant="tonal"
                    size="sm"
                    leadingIcon="tune"
                    onClick={() => navigate(`/guardian/devices/${encodeURIComponent(device.id)}`)}
                  >
                    Manage
                  </M3Button>
                  {!isUnpaired && (
                    <M3Button
                      variant="outlined"
                      size="sm"
                      leadingIcon={isPaused ? 'play_circle' : 'pause_circle'}
                      loading={busyDeviceId === device.id}
                      onClick={() => void handleTogglePause(device)}
                    >
                      {isPaused ? 'Resume' : 'Pause'}
                    </M3Button>
                  )}
                </div>
              </M3Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
