import React, { useMemo, useState } from 'react';
import { Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  M3AppScaffold,
  M3Button,
  M3Icon,
  M3IconButton,
  M3NavigationDrawer,
  M3NavigationRail,
  M3StatusPill,
  M3TopAppBar,
  useM3Theme,
  type M3NavItem,
} from '@yueguard/m3';
import { useAdminAuth } from '../context/AdminAuthContext.tsx';
import { useAdminRealtime } from '../context/AdminRealtimeContext.tsx';

const ROUTE_TITLES: Record<string, { title: string; subtitle: string }> = {
  '/dashboard': {
    title: 'System Dashboard',
    subtitle: 'Real-time fleet presence and critical alert telemetry',
  },
  '/fleet': {
    title: 'Fleet & Presence Inspector',
    subtitle: 'Live device connections, capabilities, and token lifecycle',
  },
  '/audit': {
    title: 'Global Alerts & Audit Stream',
    subtitle: 'Real-time WebSocket event feed across all guard groups',
  },
  '/modules': {
    title: 'Extension Module Registry',
    subtitle: 'Manage built-in and dynamic JSON-schema guard modules',
  },
  '/health': {
    title: 'Health, Metrics & M3 Studio',
    subtitle: 'Low-power protocol efficiency and HCT dynamic theme preview',
  },
};

export function AdminShell(): React.JSX.Element {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, logout } = useAdminAuth();
  const { status: wsStatus, unacknowledgedAlerts } = useAdminRealtime();
  const { resolvedMode, toggleMode } = useM3Theme();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const activeRoute =
    Object.keys(ROUTE_TITLES).find((r) => location.pathname.startsWith(r)) ?? '/dashboard';
  const meta = ROUTE_TITLES[activeRoute] ?? ROUTE_TITLES['/dashboard']!;

  const navItems = useMemo<M3NavItem[]>(
    () => [
      { key: '/dashboard', label: 'Dashboard', icon: 'dashboard' },
      { key: '/fleet', label: 'Fleet Inspector', icon: 'devices' },
      {
        key: '/audit',
        label: 'Live Audit',
        icon: 'notifications_active',
        badge: unacknowledgedAlerts > 0 ? unacknowledgedAlerts : undefined,
      },
      { key: '/modules', label: 'Module Registry', icon: 'extension' },
      { key: '/health', label: 'Health & Theme', icon: 'monitor_heart' },
    ],
    [unacknowledgedAlerts],
  );

  const handleSelectNav = (key: string): void => {
    navigate(key);
    setMobileMenuOpen(false);
  };

  const handleSignOut = (): void => {
    setMobileMenuOpen(false);
    void logout();
    navigate('/login', { replace: true, state: null });
  };

  const wsBadge =
    wsStatus === 'open'
      ? { tone: 'active' as const, label: 'Live', pulse: true }
      : wsStatus === 'connecting'
        ? { tone: 'warning' as const, label: 'Connecting…', pulse: false }
        : wsStatus === 'reconnecting'
          ? { tone: 'warning' as const, label: 'Reconnecting…', pulse: false }
          : { tone: 'interrupted' as const, label: 'Offline', pulse: false };

  const brandHeader = (
    <div className="admin-brand">
      <div className="admin-brand__mark" aria-hidden="true">
        <M3Icon name="shield" size={24} />
      </div>
      <div className="admin-brand__text">
        <div className="admin-brand__name">YueGuard Admin</div>
        <div className="admin-brand__sub">Management Console</div>
      </div>
    </div>
  );

  const drawerFooter = (
    <div className="admin-drawer-footer">
      <div className="admin-drawer-footer__user">
        <M3Icon name="person" size={18} />
        <div className="admin-drawer-footer__identity">
          <div className="admin-drawer-footer__name">{user?.display_name ?? 'Admin'}</div>
          <div className="admin-drawer-footer__email">{user?.email ?? ''}</div>
        </div>
      </div>
      <M3Button
        variant="outlined"
        size="sm"
        leadingIcon="logout"
        fullWidth
        onClick={handleSignOut}
      >
        Sign Out
      </M3Button>
    </div>
  );

  const responsiveNav = (
    <>
      <div className="admin-nav-desktop">
        <M3NavigationDrawer
          variant="standard"
          items={navItems}
          activeKey={activeRoute}
          onSelect={handleSelectNav}
          header={brandHeader}
          footer={drawerFooter}
          ariaLabel="Admin navigation drawer"
        />
      </div>
      <div className="admin-nav-tablet">
        <M3NavigationRail
          items={navItems}
          activeKey={activeRoute}
          onSelect={handleSelectNav}
          header={
            <div className="admin-brand__mark" title="YueGuard Admin">
              <M3Icon name="shield" size={22} />
            </div>
          }
          ariaLabel="Admin navigation rail"
        />
      </div>
      <M3NavigationDrawer
        variant="modal"
        open={mobileMenuOpen}
        onClose={() => setMobileMenuOpen(false)}
        items={navItems}
        activeKey={activeRoute}
        onSelect={handleSelectNav}
        header={brandHeader}
        footer={drawerFooter}
        ariaLabel="Mobile admin navigation"
      />
    </>
  );

  const topBar = (
    <M3TopAppBar
      title={<h1 className="admin-topbar-h1">{meta.title}</h1>}
      subtitle={meta.subtitle}
      navigationIcon={
        <span className="admin-mobile-menu-btn">
          <M3IconButton
            icon="menu"
            ariaLabel="Open navigation menu"
            onClick={() => setMobileMenuOpen(true)}
          />
        </span>
      }
      actions={
        <div className="admin-topbar-actions">
          <span aria-live="polite" className="admin-ws-pill-wrap">
            <M3StatusPill
              size="sm"
              tone={wsBadge.tone}
              label={wsBadge.label}
              pulse={wsBadge.pulse}
            />
          </span>
          <M3IconButton
            icon={resolvedMode === 'dark' ? 'light_mode' : 'dark_mode'}
            ariaLabel="Toggle color theme"
            title={resolvedMode === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            onClick={toggleMode}
          />
          <M3IconButton
            icon="logout"
            ariaLabel="Sign out"
            title="Sign out"
            onClick={handleSignOut}
          />
        </div>
      }
    />
  );

  return (
    <M3AppScaffold navigation={responsiveNav} topBar={topBar}>
      <div className="admin-content-container">
        <Outlet />
      </div>
    </M3AppScaffold>
  );
}
