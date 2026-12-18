import React, { useState } from 'react';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Dialog,
  M3Divider,
  M3Icon,
  M3SegmentedButton,
  M3TextField,
} from '@yueguard/m3';
import { isStandbyNetworkBlockedError } from '../api/clients.ts';
import { useGuardedRuntime, type BlockShieldState } from '../context/GuardedRuntimeContext.tsx';
import { useIsCompactViewport } from '../hooks/useIsCompactViewport.ts';

export interface BlockShieldContentProps {
  shield: BlockShieldState;
  onReturnHome: () => void;
}

export function BlockShieldContent({ shield, onReturnHome }: BlockShieldContentProps) {
  const {
    networkGateState,
    requestExtraTime,
    redeemOfflineCode,
    bypassSoftBlock,
  } = useGuardedRuntime();

  const [requestedMin, setRequestedMin] = useState<'15' | '30'>('15');
  const [reason, setReason] = useState('');
  const [requesting, setRequesting] = useState(false);
  const [requestSent, setRequestSent] = useState(false);
  const [requestError, setRequestError] = useState<string | null>(null);

  const [offlineCode, setOfflineCode] = useState('');
  const [redeeming, setRedeeming] = useState(false);
  const [offlineError, setOfflineError] = useState<string | null>(null);

  const isStandby = networkGateState === 'STANDBY_SILENT';

  const handleRequestExtraTime = async (e: React.FormEvent) => {
    e.preventDefault();
    setRequestError(null);
    setRequesting(true);
    try {
      await requestExtraTime(shield.packageId, Number(requestedMin) * 60, reason);
      setRequestSent(true);
    } catch (err) {
      if (isStandbyNetworkBlockedError(err)) {
        setRequestError(
          'Device is in Standby Silent mode (0 network requests). Use an 8-digit offline unlock code or wake first.',
        );
      } else {
        setRequestError(err instanceof Error ? err.message : 'Unable to send extra-time request.');
      }
    } finally {
      setRequesting(false);
    }
  };

  const handleRedeemOffline = async (e: React.FormEvent) => {
    e.preventDefault();
    setOfflineError(null);
    setRedeeming(true);
    try {
      const res = await redeemOfflineCode(offlineCode, shield.packageId);
      if (!res.ok) {
        setOfflineError(res.message);
      } else {
        setOfflineCode('');
      }
    } finally {
      setRedeeming(false);
    }
  };

  return (
    <div className="yg-stack-md">
      <M3Card variant="filled" padding="md" className="yg-stack-xs">
        <div className="yg-row-gap yg-minw0">
          <M3Icon name="block" size={28} className="yg-shrink-0" />
          <div className="yg-minw0">
            <div className="m3-type-title-medium yg-break">{shield.displayName}</div>
            <div className="m3-type-body-small yg-muted yg-break">
              {shield.packageId} · {shield.decision} ({shield.ruleType.replace('_', ' ')})
            </div>
          </div>
        </div>
        <div className="m3-type-body-medium yg-break">Reason: {shield.reason}</div>
      </M3Card>

      {/* Option 1: Request Extra Time */}
      <form className="yg-stack-sm" onSubmit={handleRequestExtraTime}>
        <div className="m3-type-title-small">Request Extra Time From Guardian</div>
        {requestSent && (
          <M3Banner
            tone="success"
            message="Request sent! This shield will unlock automatically as soon as your Guardian approves."
          />
        )}
        {requestError && <M3Banner tone="error" message={requestError} />}
        <M3SegmentedButton<'15' | '30'>
          ariaLabel="Extra time duration"
          value={requestedMin}
          onChange={setRequestedMin}
          options={[
            { value: '15', label: '+15 min' },
            { value: '30', label: '+30 min' },
          ]}
        />
        <M3TextField
          label="Reason (optional)"
          value={reason}
          onChange={setReason}
          placeholder="Finishing homework or level"
        />
        <M3Button
          type="submit"
          variant="tonal"
          leadingIcon="send"
          loading={requesting}
          fullWidth
        >
          {isStandby ? 'Request Extra Time (Blocked in Standby)' : 'Request Extra Time'}
        </M3Button>
      </form>

      <M3Divider />

      {/* Option 2: Offline 8-Digit HMAC Unlock Code (0 network calls!) */}
      <form className="yg-stack-sm" onSubmit={handleRedeemOffline}>
        <div className="m3-type-title-small">Enter 8-Digit Offline Unlock Code</div>
        <p className="m3-type-body-small yg-muted">
          Verified locally via HMAC-SHA256 with zero network calls — works offline and during Standby.
        </p>
        {offlineError && <M3Banner tone="error" message={offlineError} />}
        <M3TextField
          label="8-Digit Offline Code"
          value={offlineCode}
          onChange={(v) => setOfflineCode(v.replace(/\D/g, '').slice(0, 8))}
          placeholder="12345678"
          leadingIcon="key"
        />
        <M3Button
          type="submit"
          variant="filled"
          leadingIcon="lock_open"
          loading={redeeming}
          disabled={offlineCode.length !== 8}
          fullWidth
        >
          Unlock Offline
        </M3Button>
      </form>

      <M3Divider />

      {/* Option 3: Return Home & Optional Soft-Block Bypass */}
      <div className="yg-stack-sm">
        {shield.decision === 'SOFT_BLOCK' && (
          <M3Button
            variant="outlined"
            tone="error"
            leadingIcon="warning"
            fullWidth
            onClick={() => void bypassSoftBlock(shield.packageId)}
          >
            Continue Anyway (Notifies Guardian)
          </M3Button>
        )}
        <M3Button
          variant="text"
          leadingIcon="home"
          fullWidth
          onClick={onReturnHome}
        >
          Return Home
        </M3Button>
      </div>
    </div>
  );
}

export function BlockShieldModal() {
  const isCompact = useIsCompactViewport();
  const { blockShield, stopActiveApp, dismissBlockShield } = useGuardedRuntime();

  if (!blockShield) return null;

  return (
    <M3Dialog
      open={Boolean(blockShield)}
      onClose={dismissBlockShield}
      title="Time Limit Reached"
      icon="shield"
      size={isCompact ? 'fullscreen' : 'md'}
      closeOnBackdrop={false}
      closeOnEscape={false}
    >
      <BlockShieldContent
        shield={blockShield}
        onReturnHome={() => stopActiveApp('policy_blocked')}
      />
    </M3Dialog>
  );
}
