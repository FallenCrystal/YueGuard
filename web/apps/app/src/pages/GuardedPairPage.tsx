import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { isYueGuardApiError } from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Icon,
  M3TextField,
  M3ThemeControls,
  useM3Snackbar,
} from '@yueguard/m3';
import { useAppAuth } from '../context/AppAuthContext.tsx';
import { useGuardedRuntime } from '../context/GuardedRuntimeContext.tsx';
import { parsePairingInput } from '../utils/qrCode.ts';

export function GuardedPairPage() {
  const navigate = useNavigate();
  const { purgeGuardianAuthForGuardedMode } = useAppAuth();
  const { paired, pairDevice } = useGuardedRuntime();
  const { showSnackbar } = useM3Snackbar();

  const [codeOrUri, setCodeOrUri] = useState('');
  const [deviceName, setDeviceName] = useState('Guarded Web Device');
  const [submitting, setSubmitting] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);

  // Ensure zero Guardian tokens remain whenever landing on Guarded pairing.
  useEffect(() => {
    purgeGuardianAuthForGuardedMode();
  }, [purgeGuardianAuthForGuardedMode]);

  useEffect(() => {
    if (paired) {
      navigate('/guarded/status', { replace: true });
    }
  }, [navigate, paired]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorText(null);
    const parsed = parsePairingInput(codeOrUri);
    if (!parsed.code) {
      setErrorText('Enter a pairing code (e.g. YUE-XXXX-XX) or paste a yueguard://pair?... URI.');
      return;
    }
    if (!deviceName.trim()) {
      setErrorText('Enter a name for this guarded device.');
      return;
    }
    setSubmitting(true);
    try {
      purgeGuardianAuthForGuardedMode();
      await pairDevice(parsed.code, deviceName.trim());
      showSnackbar({ message: 'Device paired in Guarded Mode.' });
      navigate('/guarded/status', { replace: true });
    } catch (err) {
      if (isYueGuardApiError(err)) {
        if (err.code === 'PAIRING_CODE_USED' || err.status === 409) {
          setErrorText('This pairing code has already been used. Ask your Guardian for a new code.');
        } else if (err.code === 'PAIRING_CODE_EXPIRED' || err.status === 410) {
          setErrorText('This pairing code has expired. Ask your Guardian to generate a new one.');
        } else {
          setErrorText(`${err.code}: ${err.message}`);
        }
      } else {
        setErrorText(err instanceof Error ? err.message : 'Device pairing failed.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="yg-auth-shell">
      <div className="yg-auth-topbar">
        <div className="yg-row-gap">
          <M3Icon name="shield" size={28} />
          <span className="m3-type-title-large">YueGuard · Guarded Pairing</span>
        </div>
        <M3ThemeControls compact />
      </div>

      <main className="yg-auth-center">
        <M3Card variant="elevated" padding="lg" className="yg-auth-card yg-stack-md">
          <div className="yg-stack-xs">
            <h1 className="m3-type-headline-small">Pair This Guarded Device</h1>
            <p className="m3-type-body-medium yg-muted">
              Enter the single-use code or paste the QR URI from your Guardian&apos;s device. No Guardian account login is stored here.
            </p>
          </div>

          {errorText && <M3Banner tone="error" message={errorText} />}

          <form className="yg-stack-md" onSubmit={handleSubmit}>
            <M3TextField
              label="Pairing Code or QR URI"
              value={codeOrUri}
              onChange={setCodeOrUri}
              placeholder="YUE-XXXX-XX or yueguard://pair?code=..."
              leadingIcon="qr_code_2"
              required
            />
            <M3TextField
              label="Device Name"
              value={deviceName}
              onChange={setDeviceName}
              placeholder="Kid Tablet"
              leadingIcon="smartphone"
              required
            />
            <M3Button
              type="submit"
              variant="filled"
              size="lg"
              fullWidth
              loading={submitting}
              leadingIcon="link"
            >
              Pair &amp; Activate Guard
            </M3Button>
          </form>

          <div className="yg-row-center">
            <M3Button
              variant="text"
              size="sm"
              leadingIcon="arrow_back"
              onClick={() => navigate('/auth')}
            >
              Back to Sign In
            </M3Button>
          </div>
        </M3Card>
      </main>
    </div>
  );
}
