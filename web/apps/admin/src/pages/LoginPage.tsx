import React, { useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3Icon,
  M3IconButton,
  M3SegmentedButton,
  M3TextField,
  useM3Theme,
} from '@yueguard/m3';
import { useAdminAuth } from '../context/AdminAuthContext.tsx';
import { extractErrorMessage } from '../utils/format.ts';

type LoginMode = 'login' | 'register';

export function LoginPage(): React.JSX.Element {
  const { status, user, sessionError, login, register, logout, refreshSession } = useAdminAuth();
  const { resolvedMode, toggleMode } = useM3Theme();
  const navigate = useNavigate();
  const location = useLocation();

  const [mode, setMode] = useState<LoginMode>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [groupName, setGroupName] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const rawFrom = (location.state as { from?: { pathname?: string } } | null)?.from?.pathname;
  const targetPath = rawFrom && rawFrom !== '/login' ? rawFrom : '/dashboard';

  if (status === 'authenticated') {
    return <Navigate to={targetPath} replace />;
  }

  const handleSubmit = async (ev: React.FormEvent): Promise<void> => {
    ev.preventDefault();
    setErrorMsg(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !trimmedEmail.includes('@')) {
      setErrorMsg('Please enter a valid email address.');
      return;
    }
    if (password.length < 6) {
      setErrorMsg('Password must be at least 6 characters.');
      return;
    }

    if (mode === 'register' && !displayName.trim()) {
      setErrorMsg('Display name is required.');
      return;
    }

    setSubmitting(true);
    try {
      if (mode === 'login') {
        await login({ email: trimmedEmail, password });
      } else {
        await register({
          email: trimmedEmail,
          password,
          display_name: displayName.trim(),
          group_name: groupName.trim() || undefined,
        });
      }
      // Single source of truth: when is_admin === true, status flips to 'authenticated'
      // and the top-level <Navigate to={targetPath} replace /> redirects cleanly without race.
    } catch (err) {
      setErrorMsg(extractErrorMessage(err, 'Authentication failed'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="admin-login-page">
      <div className="admin-login-page__theme-btn">
        <M3IconButton
          icon={resolvedMode === 'dark' ? 'light_mode' : 'dark_mode'}
          ariaLabel="Toggle color theme"
          title={resolvedMode === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          onClick={toggleMode}
        />
      </div>

      <M3Card variant="elevated" padding="lg" className="admin-login-card">
        <div className="admin-login-card__header">
          <div className="admin-brand__mark admin-brand__mark--lg" aria-hidden="true">
            <M3Icon name="shield" size={28} />
          </div>
          <h1 className="m3-type-headline-small">YueGuard Management Console</h1>
          <p className="m3-type-body-medium admin-muted">
            Sign in with an administrator account to inspect fleet presence, live audit alerts, and
            extension modules.
          </p>
        </div>

        <M3SegmentedButton<LoginMode>
          ariaLabel="Authentication mode"
          value={mode}
          onChange={(next) => {
            setMode(next);
            setErrorMsg(null);
          }}
          options={[
            { value: 'login', label: 'Sign In', icon: 'login' },
            { value: 'register', label: 'First-Time Setup', icon: 'person' },
          ]}
        />

        {status === 'forbidden_non_admin' && (
          <M3Banner
            tone="error"
            title="Administrator Access Required"
            message={`Signed in as ${user?.email ?? 'account'}, which does not hold administrator privileges (is_admin: false).`}
            actions={
              <M3Button
                variant="outlined"
                size="sm"
                onClick={() => {
                  void logout();
                  navigate('/login', { replace: true, state: null });
                }}
              >
                Sign Out
              </M3Button>
            }
          />
        )}

        {sessionError && status === 'unauthenticated' && (
          <M3Banner
            tone="warning"
            title="Connection Interrupted"
            message={`Could not verify your saved session (${sessionError}). Your credentials were preserved.`}
            actions={
              <M3Button variant="outlined" size="sm" onClick={() => void refreshSession()}>
                Retry Session
              </M3Button>
            }
          />
        )}

        {mode === 'register' && (
          <M3Banner
            tone="info"
            message="The first account registered on a fresh YueGuard server is automatically granted Administrator privileges (is_admin: true)."
          />
        )}

        {errorMsg && <M3Banner tone="error" message={errorMsg} />}

        <form className="admin-login-form" onSubmit={(ev) => void handleSubmit(ev)} noValidate>
          <M3TextField
            label="Email"
            type="email"
            autoComplete="username"
            required
            leadingIcon="person"
            value={email}
            onChange={setEmail}
          />
          <M3TextField
            label="Password"
            type="password"
            autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
            required
            leadingIcon="lock"
            supportingText={mode === 'register' ? 'Minimum 6 characters' : undefined}
            value={password}
            onChange={setPassword}
          />
          {mode === 'register' && (
            <>
              <M3TextField
                label="Display Name"
                required
                value={displayName}
                onChange={setDisplayName}
              />
              <M3TextField
                label="Guard Group Name (optional)"
                value={groupName}
                onChange={setGroupName}
              />
            </>
          )}

          <M3Button
            type="submit"
            variant="filled"
            size="lg"
            fullWidth
            loading={submitting}
            leadingIcon={mode === 'login' ? 'login' : 'verified_user'}
          >
            {mode === 'login' ? 'Sign In to Console' : 'Create Admin Account'}
          </M3Button>
        </form>
      </M3Card>
    </div>
  );
}
