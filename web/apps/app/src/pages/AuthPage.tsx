import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { isYueGuardApiError } from '@yueguard/api-client';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Divider,
  M3Icon,
  M3SegmentedButton,
  M3TextField,
  M3ThemeControls,
} from '@yueguard/m3';
import { useAppAuth } from '../context/AppAuthContext.tsx';
import { useGuardedRuntime } from '../context/GuardedRuntimeContext.tsx';

type AuthTab = 'login' | 'register';

export function AuthPage() {
  const navigate = useNavigate();
  const {
    client,
    status,
    errorMessage,
    login,
    register,
    retrySession,
    purgeGuardianAuthForGuardedMode,
  } = useAppAuth();
  const { paired } = useGuardedRuntime();

  const [registrationEnabled, setRegistrationEnabled] = useState(false);
  const [tab, setTab] = useState<AuthTab>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [groupName, setGroupName] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    client
      .getHealth()
      .then((h) => {
        if (!cancelled) {
          const allowed = h.registration_enabled === true;
          setRegistrationEnabled(allowed);
          if (!allowed) setTab('login');
        }
      })
      .catch(() => {
        // Default to disabled when health check fails.
      });
    return () => {
      cancelled = true;
    };
  }, [client]);

  useEffect(() => {
    if (status === 'authenticated') {
      navigate('/mode-select', { replace: true });
    }
  }, [navigate, status]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!email.trim() || password.length < 6) {
      setFormError('Enter a valid email and a password of at least 6 characters.');
      return;
    }
    if (tab === 'register' && !displayName.trim()) {
      setFormError('Display name is required.');
      return;
    }
    setSubmitting(true);
    try {
      if (tab === 'login') {
        await login({ email: email.trim(), password });
      } else {
        await register({
          email: email.trim(),
          password,
          display_name: displayName.trim(),
          group_name: groupName.trim() || undefined,
        });
      }
      navigate('/mode-select', { replace: true });
    } catch (err) {
      if (isYueGuardApiError(err)) {
        setFormError(`${err.code}: ${err.message}`);
      } else {
        setFormError(err instanceof Error ? err.message : 'Authentication failed.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleEnterGuardedSetup = () => {
    purgeGuardianAuthForGuardedMode();
    navigate(paired ? '/guarded/status' : '/guarded/pair', { replace: true });
  };

  return (
    <div className="yg-auth-shell">
      <div className="yg-auth-topbar">
        <div className="yg-row-gap">
          <M3Icon name="shield" size={28} />
          <span className="m3-type-title-large">YueGuard · 月宝守护</span>
        </div>
        <M3ThemeControls compact />
      </div>

      <main className="yg-auth-center">
        <M3Card variant="elevated" padding="lg" className="yg-auth-card yg-stack-md">
          <div className="yg-stack-xs">
            <h1 className="m3-type-headline-small">Unified Guardian &amp; Guarded App</h1>
            <p className="m3-type-body-medium yg-muted">
              Sign in as a Guardian to manage devices &amp; limits, or pair this device directly in Guarded Mode.
            </p>
          </div>

          {status === 'error' && errorMessage && (
            <M3Banner
              tone="warning"
              title="Session Check Unavailable"
              message={errorMessage}
              actions={
                <M3Button variant="tonal" size="sm" onClick={() => void retrySession()}>
                  Retry Session
                </M3Button>
              }
            />
          )}

          {formError && <M3Banner tone="error" message={formError} />}

          {registrationEnabled && (
            <M3SegmentedButton<AuthTab>
              ariaLabel="Authentication mode"
              value={tab}
              onChange={(v) => {
                setTab(v);
                setFormError(null);
              }}
              options={[
                { value: 'login', label: 'Sign In', icon: 'login' },
                { value: 'register', label: 'Register', icon: 'person' },
              ]}
            />
          )}

          <form className="yg-stack-md" onSubmit={handleSubmit}>
            <M3TextField
              label="Email"
              type="email"
              value={email}
              onChange={setEmail}
              placeholder="guardian@example.com"
              autoComplete="email"
              required
            />
            <M3TextField
              label="Password"
              type="password"
              value={password}
              onChange={setPassword}
              placeholder="At least 6 characters"
              autoComplete={tab === 'login' ? 'current-password' : 'new-password'}
              required
            />
            {tab === 'register' && (
              <>
                <M3TextField
                  label="Display Name"
                  value={displayName}
                  onChange={setDisplayName}
                  placeholder="Parent Guardian"
                  required
                />
                <M3TextField
                  label="Guard Group Name (optional)"
                  value={groupName}
                  onChange={setGroupName}
                  placeholder="Family Guard"
                />
              </>
            )}
            <M3Button
              type="submit"
              variant="filled"
              size="lg"
              fullWidth
              loading={submitting}
              leadingIcon={tab === 'login' ? 'login' : 'verified_user'}
            >
              {tab === 'login' ? 'Sign In as Guardian' : 'Create Guardian Account'}
            </M3Button>
          </form>

          <M3Divider />

          <div className="yg-stack-sm">
            <div className="m3-type-label-large">Setting up a Guarded device?</div>
            <p className="m3-type-body-small yg-muted">
              No Guardian sign-in is required on the Guarded device — pair directly with a single-use code.
            </p>
            <M3Button
              variant="tonal"
              size="lg"
              fullWidth
              leadingIcon="qr_code_2"
              onClick={handleEnterGuardedSetup}
            >
              Set Up as Guarded Device (Pair Code)
            </M3Button>
          </div>
        </M3Card>
      </main>
    </div>
  );
}
