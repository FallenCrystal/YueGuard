import { useCallback, useEffect, useRef, useState } from 'react';
import type { PairingTokenResponse } from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3CircularProgress,
  M3Dialog,
  M3TextField,
  useM3Snackbar,
} from '@yueguard/m3';
import { useAppAuth } from '../context/AppAuthContext.tsx';
import { formatRelativeCountdown } from '../utils/format.ts';
import { QrCodeSvg } from './QrCodeSvg.tsx';

export interface PairingDialogProps {
  open: boolean;
  onClose: () => void;
}

export function PairingDialog({ open, onClose }: PairingDialogProps) {
  const { client, group } = useAppAuth();
  const { showSnackbar } = useM3Snackbar();
  const [label, setLabel] = useState('');
  const [token, setToken] = useState<PairingTokenResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const hasAutoRequestedRef = useRef(false);
  const labelRef = useRef(label);
  labelRef.current = label;
  const openRef = useRef(open);
  openRef.current = open;
  const requestSeqRef = useRef(0);

  const generateCode = useCallback(async () => {
    if (!group?.id) return;
    const seq = ++requestSeqRef.current;
    setLoading(true);
    setErrorText(null);
    try {
      const res = await client.createPairingToken(group.id, {
        ttl_sec: 600,
        label: labelRef.current.trim() || undefined,
      });
      if (!openRef.current || requestSeqRef.current !== seq) return;
      setToken(res);
      setNowMs(Date.now());
    } catch (err) {
      if (!openRef.current || requestSeqRef.current !== seq) return;
      setErrorText(err instanceof Error ? err.message : 'Failed to generate pairing token.');
    } finally {
      if (requestSeqRef.current === seq) {
        setLoading(false);
      }
    }
  }, [client, group?.id]);

  useEffect(() => {
    if (open) {
      if (!hasAutoRequestedRef.current && group?.id) {
        hasAutoRequestedRef.current = true;
        void generateCode();
      }
    } else {
      hasAutoRequestedRef.current = false;
      requestSeqRef.current += 1;
      setToken(null);
      setErrorText(null);
      setLoading(false);
    }
  }, [generateCode, group?.id, open]);

  useEffect(() => {
    if (!open || !token) return;
    const t = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(t);
  }, [open, token]);

  const copyText = async (text: string, desc: string) => {
    try {
      await navigator.clipboard?.writeText(text);
      showSnackbar({ message: `Copied ${desc} to clipboard.` });
    } catch {
      showSnackbar({ message: `${desc}: ${text}` });
    }
  };

  return (
    <M3Dialog
      open={open}
      onClose={onClose}
      title="Pair a Guarded Device"
      description="Scan this QR code or enter the single-use code on the Guarded device."
      icon="qr_code_2"
      size="sm"
    >
      <div className="yg-stack-md">
        {errorText && <M3Banner tone="error" message={errorText} />}

        {loading && !token ? (
          <div className="yg-center-pad">
            <M3CircularProgress ariaLabel="Generating pairing code" />
          </div>
        ) : token ? (
          <>
            <div className="yg-qr-center">
              <QrCodeSvg value={token.qr_uri} sizePx={204} />
            </div>

            <div className="yg-code-hero">
              <div className="m3-type-label-medium yg-muted">Single-Use Pairing Code</div>
              <div className="yg-mono-code" data-testid="pairing-code-value">
                {token.code}
              </div>
              <div className="m3-type-body-small yg-muted">
                Expires in {formatRelativeCountdown(token.expires_at, nowMs)}
              </div>
            </div>

            <div className="yg-row-gap yg-wrap-gap yg-row-center">
              <M3Button
                variant="tonal"
                size="sm"
                leadingIcon="content_copy"
                onClick={() => void copyText(token.code, 'pairing code')}
              >
                Copy Code
              </M3Button>
              <M3Button
                variant="outlined"
                size="sm"
                leadingIcon="link"
                onClick={() => void copyText(token.qr_uri, 'QR URI')}
              >
                Copy QR URI
              </M3Button>
            </div>
          </>
        ) : null}

        <M3TextField
          label="Optional Device Label"
          value={label}
          onChange={setLabel}
          placeholder="e.g. Kid Tablet"
        />

        <div className="yg-row-between yg-wrap-gap">
          <M3Button
            variant="text"
            leadingIcon="refresh"
            loading={loading}
            onClick={() => void generateCode()}
          >
            Regenerate
          </M3Button>
          <M3Button variant="filled" onClick={onClose}>
            Done
          </M3Button>
        </div>
      </div>
    </M3Dialog>
  );
}
