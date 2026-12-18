import { useMemo, useState } from 'react';
import { Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  M3AppScaffold,
  M3FAB,
  M3NavigationBar,
  M3NavigationRail,
  M3StatusPill,
  M3ThemeControls,
  M3TopAppBar,
  type M3NavItem,
} from '@yueguard/m3';
import { useAppAuth } from '../context/AppAuthContext.tsx';
import { useGuardianRealtime } from '../context/GuardianRealtimeContext.tsx';
import { useIsCompactViewport } from '../hooks/useIsCompactViewport.ts';
import { PairingDialog } from './PairingDialog.tsx';

export function GuardianShell() {
  const isCompact = useIsCompactViewport();
  const location = useLocation();
  const navigate = useNavigate();
  const { group } = useAppAuth();
  const { connectionStatus, transport, unacknowledgedCount, pendingUnlockCount } =
    useGuardianRealtime();
  const [pairOpen, setPairOpen] = useState(false);

  const alertBadgeCount = unacknowledgedCount + pendingUnlockCount;

  const navItems = useMemo<M3NavItem[]>(
    () => [
      { key: '/guardian/devices', label: 'Devices', icon: 'devices' },
      {
        key: '/guardian/alerts',
        label: 'Alerts',
        icon: alertBadgeCount > 0 ? 'notifications_active' : 'notifications',
        badge: alertBadgeCount > 0 ? alertBadgeCount : undefined,
      },
      { key: '/guardian/extensions', label: 'Extensions', icon: 'extension' },
      { key: '/guardian/settings', label: 'Settings', icon: 'settings' },
    ],
    [alertBadgeCount],
  );

  const activeKey = useMemo(() => {
    if (location.pathname.startsWith('/guardian/alerts')) return '/guardian/alerts';
    if (location.pathname.startsWith('/guardian/extensions')) return '/guardian/extensions';
    if (location.pathname.startsWith('/guardian/settings')) return '/guardian/settings';
    return '/guardian/devices';
  }, [location.pathname]);

  const pageTitle = useMemo(() => {
    if (location.pathname.startsWith('/guardian/devices/')) return 'Device Detail';
    if (activeKey === '/guardian/alerts') return 'Alerts & Unlocks';
    if (activeKey === '/guardian/extensions') return 'Extensions & Groups';
    if (activeKey === '/guardian/settings') return 'Guardian Settings';
    return 'Guardian Fleet';
  }, [activeKey, location.pathname]);

  const liveTone =
    connectionStatus === 'open'
      ? 'active'
      : connectionStatus === 'connecting' || connectionStatus === 'reconnecting'
        ? 'warning'
        : 'neutral';

  const liveLabel =
    connectionStatus === 'open'
      ? transport === 'sse'
        ? 'SSE Live'
        : 'WS Live'
      : connectionStatus === 'reconnecting'
        ? 'Reconnecting'
        : 'Connecting';

  return (
    <>
      <M3AppScaffold
        topBar={
          <M3TopAppBar
            title={pageTitle}
            subtitle={group?.name ? `${group.name} · Guardian Mode` : 'Guardian Mode'}
            actions={
              <div className="yg-row-gap yg-nowrap">
                <M3StatusPill
                  tone={liveTone}
                  label={liveLabel}
                  size="sm"
                  pulse={connectionStatus === 'open'}
                />
                <M3ThemeControls compact />
              </div>
            }
          />
        }
        navigation={
          !isCompact ? (
            <M3NavigationRail
              ariaLabel="Guardian navigation"
              items={navItems}
              activeKey={activeKey}
              onSelect={(key) => navigate(key)}
              fab={
                <M3FAB
                  icon="add"
                  ariaLabel="Pair Device"
                  onClick={() => setPairOpen(true)}
                />
              }
            />
          ) : undefined
        }
        bottomBar={
          isCompact ? (
            <M3NavigationBar
              ariaLabel="Guardian navigation"
              items={navItems}
              activeKey={activeKey}
              onSelect={(key) => navigate(key)}
            />
          ) : undefined
        }
      >
        <div className="yg-page-container">
          <Outlet context={{ openPairDialog: () => setPairOpen(true) }} />
        </div>
      </M3AppScaffold>

      {isCompact && activeKey === '/guardian/devices' && (
        <div className="yg-mobile-fab">
          <M3FAB
            icon="add"
            label="Pair Device"
            onClick={() => setPairOpen(true)}
          />
        </div>
      )}

      <PairingDialog open={pairOpen} onClose={() => setPairOpen(false)} />
    </>
  );
}
