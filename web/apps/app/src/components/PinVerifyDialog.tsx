import React, { useEffect, useState } from 'react';
import { isYueGuardApiError } from '@yueguard/api-client';
import { M3Banner, M3Button, M3Dialog, M3TextField } from '@yueguard/m3';
import { isStandbyNetworkBlockedError, type NetworkGateState } from '../api/clients.ts';

export interface PinVerifyDialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  description: string;
  confirmLabel: string;
  networkGateState: NetworkGateState;
  allowOfflineInStandby?: boolean;
  initialLockoutSec?: number;
  onWakeFromStandby?: () => void;
  onSubmitPin: (pin: string) => Promise<void>;
}

export function PinVerifyDialog({
  open,
  onClose,
  title,
  description,
  confirmLabel,
  networkGateState,
  allowOfflineInStandby = false,
  initialLockoutSec = 0,
  onWakeFromStandby,
  onSubmitPin,
}: PinVerifyDialogProps) {
  const [pin, setPin] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);
  const [attemptsRemaining, setAttemptsRemaining] = useState<number | null>(null);
  const [lockoutSec, setLockoutSec] = useState<number>(0);

  useEffect(() => {
    if (!open) {
      setPin('');
      setErrorText(null);
      setAttemptsRemaining(null);
      setLockoutSec(0);
    } else if (initialLockoutSec > 0) {
      setLockoutSec(initialLockoutSec);
      setAttemptsRemaining(0);
    }
  }, [initialLockoutSec, open]);

  useEffect(() => {
    if (lockoutSec <= 0) return;
    const t = setInterval(() => {
      setLockoutSec((prev) => (prev > 1 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(t);
  }, [lockoutSec]);

  const isStandby = networkGateState === 'STANDBY_SILENT';
  const standbyBlocksAction = isStandby && !allowOfflineInStandby;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (standbyBlocksAction || lockoutSec > 0) return;
    const clean = pin.trim();
    if (clean.length < 4 || clean.length > 12) {
      setErrorText('Enter a 4–12 character Guardian Protection PIN.');
      return;
    }
    setSubmitting(true);
    setErrorText(null);
    try {
      await onSubmitPin(clean);
      setPin('');
      setAttemptsRemaining(null);
      setLockoutSec(0);
    } catch (err) {
      if (isStandbyNetworkBlockedError(err)) {
        setErrorText('Standby is active (0 network requests allowed). Wake device first.');
      } else if (isYueGuardApiError(err)) {
        if (err.code === 'PIN_LOCKED' || err.status === 429) {
          const sec = err.retryAfterSec ?? 30;
          setLockoutSec(sec);
          setAttemptsRemaining(0);
          setErrorText(
            `Too many failed PIN attempts. Locked for ${sec}s — Guardian tamper alert sent.`,
          );
        } else if (err.code === 'INVALID_PIN' || err.status === 401) {
          const rem = typeof err.attemptsRemaining === 'number' ? err.attemptsRemaining : null;
          setAttemptsRemaining(rem);
          setErrorText(
            rem !== null
              ? `Invalid Guardian PIN. ${rem} attempt${rem === 1 ? '' : 's'} remaining before tamper lockout.`
              : 'Invalid Guardian PIN.',
          );
        } else if (err.code === 'PIN_NOT_CONFIGURED') {
          setErrorText(
            'No Guardian Protection PIN is configured for this Guard Group yet. Set one in Guardian Settings.',
          );
        } else {
          setErrorText(err.message);
        }
      } else {
        setErrorText(err instanceof Error ? err.message : 'PIN verification failed.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <M3Dialog
      open={open}
      onClose={onClose}
      title={title}
      description={description}
      icon="lock"
      size="sm"
    >
      <form className="yg-stack-md" onSubmit={handleSubmit}>
        {standbyBlocksAction && (
          <M3Banner
            tone="warning"
            title="Standby Silent Active"
            message="Zero network calls are allowed during Standby. Wake this device before performing this online action."
            actions={
              onWakeFromStandby ? (
                <M3Button variant="tonal" size="sm" onClick={onWakeFromStandby}>
                  Wake Now
                </M3Button>
              ) : undefined
            }
          />
        )}

        {isStandby && allowOfflineInStandby && (
          <M3Banner
            tone="info"
            title="Offline PIN Verification (Standby Silent)"
            message="Verified locally against the cached Argon2id PIN hash with zero network requests."
          />
        )}

        {lockoutSec > 0 && (
          <M3Banner
            tone="error"
            title="PIN Verification Locked"
            message={`Try again in ${lockoutSec}s. Repeated failures alert the Guardian immediately.`}
          />
        )}

        {errorText && lockoutSec <= 0 && (
          <M3Banner tone="error" message={errorText} />
        )}

        <M3TextField
          label="Guardian Protection PIN"
          type="password"
          value={pin}
          onChange={(v) => setPin(v.slice(0, 12))}
          placeholder="4–12 digits/chars"
          supportingText={
            attemptsRemaining !== null && lockoutSec <= 0
              ? `Attempts remaining: ${attemptsRemaining}`
              : '3 consecutive wrong attempts trigger lockout and a Guardian critical alert.'
          }
          disabled={standbyBlocksAction || lockoutSec > 0 || submitting}
          required
        />

        <div className="yg-row-end yg-row-gap yg-wrap-gap">
          <M3Button variant="text" onClick={onClose}>
            Cancel
          </M3Button>
          <M3Button
            type="submit"
            variant="filled"
            loading={submitting}
            disabled={standbyBlocksAction || lockoutSec > 0 || pin.trim().length < 4}
          >
            {confirmLabel}
          </M3Button>
        </div>
      </form>
    </M3Dialog>
  );
}
