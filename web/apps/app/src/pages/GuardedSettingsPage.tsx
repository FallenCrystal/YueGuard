import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Divider,
  M3ThemeControls,
  useM3Snackbar,
} from '@yueguard/m3';
import { isStandbyNetworkBlockedError } from '../api/clients.ts';
import { PinVerifyDialog } from '../components/PinVerifyDialog.tsx';
import { useAppAuth } from '../context/AppAuthContext.tsx';
import { useGuardedRuntime } from '../context/GuardedRuntimeContext.tsx';

type ProtectedAction = 'switch_role' | 'unpair' | null;

export function GuardedSettingsPage() {
  const navigate = useNavigate();
  const { setActiveRole } = useAppAuth();
  const {
    state,
    networkGateState,
    serverSkewMs,
    standbyBlockedAttempts,
    refreshPolicyConditional,
    verifyGuardianPin,
    unpairWithPin,
    enterStandby,
    wakeFromStandby,
  } = useGuardedRuntime();
  const { showSnackbar } = useM3Snackbar();

  const [pendingAction, setPendingAction] = useState<ProtectedAction>(null);
  const [syncStatusMsg, setSyncStatusMsg] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);

  const handleSyncPolicy = async () => {
    setSyncStatusMsg(null);
    setSyncing(true);
    try {
      const res = await refreshPolicyConditional();
      setSyncStatusMsg(
        res.notModified
          ? `Policy v${res.version} up to date (304 Not Modified, 0 body bytes).`
          : `Synced latest policy v${res.version}.`,
      );
    } catch (err) {
      if (isStandbyNetworkBlockedError(err)) {
        setSyncStatusMsg('Blocked by NetworkGate during Standby Silent (0 network requests).');
      } else {
        setSyncStatusMsg(err instanceof Error ? err.message : 'Policy sync failed.');
      }
    } finally {
      setSyncing(false);
    }
  };

  const handlePinSuccess = async (pin: string) => {
    if (pendingAction === 'switch_role') {
      await verifyGuardianPin(pin);
      if (networkGateState !== 'STANDBY_SILENT') {
        await enterStandby('role_switch');
      }
      setPendingAction(null);
      setActiveRole(null);
      showSnackbar({ message: 'Guardian PIN verified. Switching role.' });
      navigate('/auth', { replace: true });
    } else if (pendingAction === 'unpair') {
      await unpairWithPin(pin);
      setPendingAction(null);
      setActiveRole(null);
      showSnackbar({ message: 'Device unpaired cleanly.' });
      navigate('/auth', { replace: true });
    }
  };

  return (
    <div className="yg-stack-md">
      {/* M3 Theme Studio */}
      <M3Card variant="outlined" padding="md" className="yg-stack-md">
        <h2 className="m3-type-title-medium">Material Design 3 Appearance</h2>
        <M3ThemeControls showSeeds showSystemOption />
      </M3Card>

      {/* Sync Diagnostics */}
      <M3Card variant="outlined" padding="md" className="yg-stack-sm">
        <h2 className="m3-type-title-medium">Sync &amp; Low-Power Diagnostics</h2>
        <div className="yg-diag-grid m3-type-body-small">
          <div>
            <span className="m3-type-label-medium yg-label-strong">Device ID:</span>{' '}
            <span className="yg-break">{state.deviceId}</span>
          </div>
          <div>
            <span className="m3-type-label-medium yg-label-strong">Policy Version:</span> v
            {state.policyBundle?.policy_version ?? 0}
          </div>
          <div>
            <span className="m3-type-label-medium yg-label-strong">Policy ETag:</span>{' '}
            <span className="yg-break">{state.policyEtag || '—'}</span>
          </div>
          <div>
            <span className="m3-type-label-medium yg-label-strong">Clock Skew:</span>{' '}
            {serverSkewMs} ms
          </div>
          <div>
            <span className="m3-type-label-medium yg-label-strong">Buffered Outbox:</span>{' '}
            {state.outbox.length} event(s)
          </div>
          <div>
            <span className="m3-type-label-medium yg-label-strong">Standby Blocked Calls:</span>{' '}
            {standbyBlockedAttempts}
          </div>
        </div>

        {syncStatusMsg && (
          <M3Banner tone="info" message={syncStatusMsg} onDismiss={() => setSyncStatusMsg(null)} />
        )}

        <div>
          <M3Button
            variant="tonal"
            size="sm"
            leadingIcon="refresh"
            loading={syncing}
            onClick={() => void handleSyncPolicy()}
          >
            Check Policy (Conditional ETag / 304)
          </M3Button>
        </div>
      </M3Card>

      {/* Guardian PIN Protected Mode Switch & Unbind */}
      <M3Card variant="outlined" padding="md" className="yg-stack-md">
        <div className="yg-stack-xs">
          <h2 className="m3-type-title-medium">Guardian-Protected Controls</h2>
          <p className="m3-type-body-small yg-muted">
            Switching back to Guardian Mode or unpairing this device requires verifying the Guardian Protection PIN.
          </p>
        </div>

        <M3Divider />

        <div className="yg-row-gap yg-wrap-gap">
          <M3Button
            variant="tonal"
            leadingIcon="swap_horiz"
            onClick={() => setPendingAction('switch_role')}
          >
            Switch to Guardian Mode
          </M3Button>
          <M3Button
            variant="outlined"
            tone="error"
            leadingIcon="link_off"
            onClick={() => setPendingAction('unpair')}
          >
            Unpair Device
          </M3Button>
        </div>
      </M3Card>

      <PinVerifyDialog
        open={pendingAction !== null}
        onClose={() => setPendingAction(null)}
        title={
          pendingAction === 'unpair'
            ? 'Verify Guardian PIN to Unpair'
            : 'Verify Guardian PIN to Switch Mode'
        }
        description={
          pendingAction === 'unpair'
            ? 'Enter the Guardian Protection PIN to unbind this device and revoke its device token.'
            : 'Enter the Guardian Protection PIN to leave Guarded Mode and sign in as Guardian.'
        }
        confirmLabel={pendingAction === 'unpair' ? 'Verify & Unpair' : 'Verify & Switch'}
        networkGateState={networkGateState}
        allowOfflineInStandby={pendingAction === 'switch_role'}
        initialLockoutSec={
          state.pinLockedUntilMs && state.pinLockedUntilMs > Date.now()
            ? Math.max(1, Math.ceil((state.pinLockedUntilMs - Date.now()) / 1000))
            : 0
        }
        onWakeFromStandby={wakeFromStandby}
        onSubmitPin={handlePinSuccess}
      />
    </div>
  );
}
