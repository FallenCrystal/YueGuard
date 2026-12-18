import React from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import {
  M3Banner,
  M3Button,
  M3Card,
  M3CircularProgress,
  M3Icon,
} from '@yueguard/m3';
import { useAdminAuth } from '../context/AdminAuthContext.tsx';

export interface AdminAuthGuardProps {
  children: React.ReactNode;
}

export function AdminAuthGuard({ children }: AdminAuthGuardProps): React.JSX.Element {
  const { status, user, explicitLogout, logout } = useAdminAuth();
  const location = useLocation();
  const navigate = useNavigate();

  const handleSwitchAccount = (): void => {
    void logout();
    navigate('/login', { replace: true, state: null });
  };

  if (status === 'loading') {
    return (
      <div
        className="admin-guard-screen"
        role="status"
        aria-label="Verifying administrator session"
      >
        <M3CircularProgress size={44} ariaLabel="Verifying administrator session" />
        <p className="m3-type-body-medium">Verifying administrator session…</p>
      </div>
    );
  }

  if (status === 'unauthenticated') {
    return (
      <Navigate
        to="/login"
        state={explicitLogout ? null : { from: location }}
        replace
      />
    );
  }

  if (status === 'forbidden_non_admin') {
    return (
      <div className="admin-guard-screen">
        <M3Card variant="elevated" padding="lg" className="admin-guard-card">
          <div className="admin-guard-card__brand">
            <M3Icon name="gpp_bad" size={32} />
            <h1 className="m3-type-headline-small">Administrator Access Required</h1>
          </div>
          <M3Banner
            tone="error"
            title="Insufficient Privileges"
            message={`Signed in as ${user?.email ?? 'current account'}, which does not have administrator privileges (is_admin: false). Only the system administrator account can access the YueGuard Management Console.`}
            actions={
              <>
                <M3Button
                  variant="filled"
                  leadingIcon="logout"
                  onClick={handleSwitchAccount}
                >
                  Sign Out &amp; Switch Account
                </M3Button>
                <a
                  href="/app"
                  className="m3-btn m3-state-layer m3-btn--outlined m3-btn--md admin-link-btn"
                >
                  <M3Icon name="smartphone" size={18} />
                  <span className="m3-btn__label">Open Unified App (/app)</span>
                </a>
              </>
            }
          />
        </M3Card>
      </div>
    );
  }

  return <>{children}</>;
}
