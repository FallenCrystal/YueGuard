import { useState } from 'react';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Chip,
  M3Icon,
  M3LinearProgress,
  M3Select,
  M3StatusPill,
  M3Switch,
  M3TextField,
  useM3Snackbar,
} from '@yueguard/m3';
import { isStandbyNetworkBlockedError } from '../api/clients.ts';
import { useGuardedRuntime } from '../context/GuardedRuntimeContext.tsx';
import type { ClientModuleRegistry } from '../modules/registry.tsx';
import { formatDurationSec } from '../utils/format.ts';

export interface GuardedStatusPageProps {
  registry: ClientModuleRegistry;
}

export function GuardedStatusPage({ registry }: GuardedStatusPageProps) {
  const {
    state,
    presenceState,
    networkGateState,
    wsStatus,
    standbyBlockedAttempts,
    networkRequestsSent,
    wsFramesSent,
    activeAppPkg,
    activeSessionSec,
    lastDecision,
    standbyTransitioning,
    enterStandby,
    wakeFromStandby,
    selectApp,
    tickUsage,
    stopActiveApp,
    togglePermission,
    flushOutboxNow,
    openBlockShieldForActiveApp,
    simulateTerminate,
  } = useGuardedRuntime();
  const { showSnackbar } = useM3Snackbar();

  const [selectedPkg, setSelectedPkg] = useState(
    activeAppPkg ?? state.installedApps[0]?.package_id ?? 'com.demo.game',
  );
  const [customSec, setCustomSec] = useState('60');
  const [standbyTestMsg, setStandbyTestMsg] = useState<string | null>(null);

  const isStandby = networkGateState === 'STANDBY_SILENT';
  const appUsageWidget = registry.get('app_usage')?.renderGuardedWidget;

  const handleStandbyToggle = async () => {
    setStandbyTestMsg(null);
    if (isStandby) {
      wakeFromStandby();
      showSnackbar({ message: 'Woke from Standby — reconnecting and syncing queued policy.' });
    } else {
      const res = await enterStandby('screen_off');
      showSnackbar({
        message: res.standbyAckReceived
          ? 'Entered Standby Silent (standby_ack received, 0 network traffic).'
          : 'Entered Standby Silent (WS quiesced 4001, 0 network traffic).',
      });
    }
  };

  const handleTestFlush = async () => {
    setStandbyTestMsg(null);
    try {
      await flushOutboxNow();
      setStandbyTestMsg('Flush completed while ACTIVE_ONLINE.');
    } catch (err) {
      if (isStandbyNetworkBlockedError(err)) {
        setStandbyTestMsg(
          'STANDBY_NETWORK_BLOCKED: NetworkGate synchronously blocked outbound traffic (0 requests sent).',
        );
      } else {
        setStandbyTestMsg(err instanceof Error ? err.message : 'Flush failed.');
      }
    }
  };

  const activeAppInfo = state.installedApps.find((a) => a.package_id === activeAppPkg);
  const usedTodayActiveSec = activeAppPkg ? state.dailyUsedByAppSec[activeAppPkg] ?? 0 : 0;

  return (
    <div className="yg-stack-md">
      {/* Shield Hero Card */}
      <M3Card variant="elevated" padding="lg" className="yg-stack-md">
        <div className="yg-row-between yg-wrap-gap">
          <div className="yg-row-gap yg-minw0">
            <M3Icon name={isStandby ? 'bedtime' : 'verified_user'} size={32} />
            <div className="yg-minw0">
              <h2 className="m3-type-headline-small yg-break">
                {state.deviceName || 'Guarded Device'}
              </h2>
              <p className="m3-type-body-small yg-muted yg-break">
                ID: {state.deviceId} · Policy v{state.policyBundle?.policy_version ?? 0}
              </p>
            </div>
          </div>
          <M3StatusPill state={isStandby ? 'STANDBY' : presenceState} />
        </div>

        <div className="yg-row-gap yg-wrap-gap">
          <M3Button
            variant={isStandby ? 'filled' : 'tonal'}
            leadingIcon={isStandby ? 'bolt' : 'bedtime'}
            loading={standbyTransitioning}
            onClick={() => void handleStandbyToggle()}
          >
            {isStandby ? 'Wake From Standby' : 'Enter Standby (0-Network)'}
          </M3Button>
          <M3Button
            variant="outlined"
            leadingIcon="shield"
            onClick={openBlockShieldForActiveApp}
          >
            Open Unlock Shield
          </M3Button>
        </div>
      </M3Card>

      {/* Low-Power & NetworkGate Telemetry Card */}
      <M3Card variant="outlined" padding="md" className="yg-stack-sm">
        <div className="yg-row-between yg-wrap-gap">
          <div className="yg-row-gap">
            <M3Icon name="battery_saver" size={22} />
            <h3 className="m3-type-title-medium">Low-Power NetworkGate Telemetry</h3>
          </div>
          <M3Chip
            label={networkGateState}
            variant="assist"
            leadingIcon={isStandby ? 'wifi_off' : 'bolt'}
          />
        </div>

        <div className="yg-kpi-grid">
          <M3Card variant="filled" padding="sm">
            <div className="m3-type-label-small yg-muted">Gate State</div>
            <div className="m3-type-title-medium yg-break" data-testid="network-gate-state">
              {networkGateState}
            </div>
          </M3Card>
          <M3Card variant="filled" padding="sm">
            <div className="m3-type-label-small yg-muted">Standby Blocked Calls</div>
            <div className="m3-type-title-medium" data-testid="standby-blocked-count">
              {standbyBlockedAttempts}
            </div>
          </M3Card>
          <M3Card variant="filled" padding="sm">
            <div className="m3-type-label-small yg-muted">WS / Outbox</div>
            <div className="m3-type-title-medium">
              {wsStatus} · {state.outbox.length} queued
            </div>
          </M3Card>
          <M3Card variant="filled" padding="sm">
            <div className="m3-type-label-small yg-muted">HTTP / WS Sent</div>
            <div className="m3-type-title-medium">
              {networkRequestsSent} / {wsFramesSent}
            </div>
          </M3Card>
        </div>

        {standbyTestMsg && (
          <M3Banner
            tone={isStandby ? 'success' : 'info'}
            message={standbyTestMsg}
            onDismiss={() => setStandbyTestMsg(null)}
          />
        )}

        <div className="yg-row-gap yg-wrap-gap">
          <M3Button
            variant="outlined"
            size="sm"
            leadingIcon="send"
            onClick={() => void handleTestFlush()}
          >
            {isStandby ? 'Verify Standby 0-Net Block' : 'Flush Outbox Now'}
          </M3Button>
          {!isStandby && (
            <M3Button
              variant="text"
              tone="error"
              size="sm"
              leadingIcon="gpp_bad"
              onClick={() => simulateTerminate('task_removed')}
            >
              Simulate Kill (client_terminating)
            </M3Button>
          )}
        </div>
      </M3Card>

      {/* Foreground App Activity Simulator & Live 9-Tier Evaluator */}
      <M3Card variant="outlined" padding="md" className="yg-stack-md">
        <div className="yg-stack-xs">
          <h3 className="m3-type-title-medium">Foreground App Simulator (Local 9-Tier Evaluator)</h3>
          <p className="m3-type-body-small yg-muted">
            Runs 100% locally offline and during Standby. Select an app and advance usage to test warnings, soft/hard blocks, and offline 8-digit unlock.
          </p>
        </div>

        <div className="yg-form-grid-2">
          <M3Select
            label="App to Launch"
            value={selectedPkg}
            onChange={setSelectedPkg}
            options={state.installedApps.map((a) => ({
              value: a.package_id,
              label: `${a.display_name} (${a.category})`,
            }))}
          />
          <div className="yg-row-gap yg-align-end yg-wrap-gap">
            <M3Button
              variant="filled"
              leadingIcon="play_circle"
              onClick={() => selectApp(selectedPkg)}
            >
              Launch / Switch App
            </M3Button>
            {activeAppPkg && (
              <M3Button
                variant="outlined"
                leadingIcon="close"
                onClick={() => stopActiveApp('app_switched')}
              >
                Stop App
              </M3Button>
            )}
          </div>
        </div>

        {activeAppPkg && (
          <M3Card variant="filled" padding="md" className="yg-stack-sm">
            <div className="yg-row-between yg-wrap-gap">
              <div className="yg-minw0">
                <div className="m3-type-title-small yg-break">
                  Foreground: {activeAppInfo?.display_name ?? activeAppPkg}
                </div>
                <div className="m3-type-body-small yg-muted yg-break">
                  Session {formatDurationSec(activeSessionSec)} · Today {formatDurationSec(usedTodayActiveSec)}
                  {lastDecision
                    ? ` · Decision: ${lastDecision.decision} (Tier ${lastDecision.tier}: ${lastDecision.reason})`
                    : ''}
                </div>
              </div>
              {lastDecision && (
                <M3Chip
                  label={
                    lastDecision.remainingSec >= 0
                      ? `${formatDurationSec(lastDecision.remainingSec)} left`
                      : lastDecision.decision
                  }
                  variant="assist"
                />
              )}
            </div>

            {lastDecision && lastDecision.remainingSec >= 0 && (
              <M3LinearProgress
                value={usedTodayActiveSec}
                max={Math.max(1, usedTodayActiveSec + lastDecision.remainingSec)}
                tone={
                  lastDecision.decision === 'HARD_BLOCK' || lastDecision.decision === 'SOFT_BLOCK'
                    ? 'error'
                    : lastDecision.decision === 'WARN'
                      ? 'warning'
                      : 'active'
                }
                ariaLabel="Active app remaining quota"
              />
            )}

            <div className="yg-row-gap yg-wrap-gap">
              <M3Button variant="tonal" size="sm" leadingIcon="timer" onClick={() => tickUsage(60)}>
                +1m
              </M3Button>
              <M3Button variant="tonal" size="sm" leadingIcon="timer" onClick={() => tickUsage(300)}>
                +5m
              </M3Button>
              <M3Button variant="tonal" size="sm" leadingIcon="timer" onClick={() => tickUsage(900)}>
                +15m
              </M3Button>
              <div className="yg-inline-sec-input">
                <M3TextField
                  label="Custom sec"
                  type="number"
                  min={1}
                  max={86400}
                  value={customSec}
                  onChange={setCustomSec}
                />
              </div>
              <M3Button
                variant="outlined"
                size="sm"
                onClick={() => {
                  const sec = Math.max(1, Number(customSec) || 60);
                  tickUsage(sec);
                }}
              >
                Tick
              </M3Button>
            </div>
          </M3Card>
        )}
      </M3Card>

      {/* Built-in Module Guarded Widget */}
      {appUsageWidget?.({
        policyBundle: state.policyBundle,
        dailyUsedByAppSec: state.dailyUsedByAppSec,
      })}

      {/* OS Guard Permission Toggles */}
      <M3Card variant="outlined" padding="md" className="yg-stack-sm">
        <h3 className="m3-type-title-medium">Guard Permissions</h3>
        <p className="m3-type-body-small yg-muted">
          Revoking a required permission while active notifies Guardians immediately (`PERMISSION_REVOKED`).
        </p>
        <div className="yg-stack-xs">
          <M3Switch
            checked={state.permissions.usage_stats}
            onChange={(v) => togglePermission('usage_stats', v)}
            label="Usage Stats Access"
            supportingText="Records per-app foreground duration"
          />
          <M3Switch
            checked={state.permissions.overlay}
            onChange={(v) => togglePermission('overlay', v)}
            label="Block Shield Overlay"
            supportingText="Displays limit-reached enforcement overlay"
          />
          <M3Switch
            checked={state.permissions.accessibility}
            onChange={(v) => togglePermission('accessibility', v)}
            label="Foreground Event Accessibility"
            supportingText="Event-driven app transition detection (low power)"
          />
        </div>
      </M3Card>
    </div>
  );
}
