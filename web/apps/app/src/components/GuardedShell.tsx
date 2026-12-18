import { useMemo } from 'react';
import { Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  M3AppScaffold,
  M3NavigationBar,
  M3NavigationRail,
  M3StatusPill,
  M3ThemeControls,
  M3TopAppBar,
  type M3NavItem,
} from '@yueguard/m3';
import { useGuardedRuntime } from '../context/GuardedRuntimeContext.tsx';
import { useIsCompactViewport } from '../hooks/useIsCompactViewport.ts';
import { BlockShieldModal } from './BlockShieldModal.tsx';

export function GuardedShell() {
  const isCompact = useIsCompactViewport();
  const location = useLocation();
  const navigate = useNavigate();
  const { state, networkGateState, presenceState } = useGuardedRuntime();

  const navItems = useMemo<M3NavItem[]>(
    () => [
      { key: '/guarded/status', label: 'Status', icon: 'shield' },
      { key: '/guarded/usage', label: 'My Usage', icon: 'bar_chart' },
      { key: '/guarded/settings', label: 'Settings', icon: 'settings' },
    ],
    [],
  );

  const activeKey = useMemo(() => {
    if (location.pathname.startsWith('/guarded/usage')) return '/guarded/usage';
    if (location.pathname.startsWith('/guarded/settings')) return '/guarded/settings';
    return '/guarded/status';
  }, [location.pathname]);

  const pageTitle = useMemo(() => {
    if (location.pathname.startsWith('/guarded/blocked')) return 'Limit Reached';
    if (activeKey === '/guarded/usage') return 'My Usage & Quotas';
    if (activeKey === '/guarded/settings') return 'Guarded Settings';
    return 'Guarded Shield';
  }, [activeKey, location.pathname]);

  return (
    <>
      <M3AppScaffold
        topBar={
          <M3TopAppBar
            title={pageTitle}
            subtitle={state.deviceName ? `${state.deviceName} · Guarded Mode` : 'Guarded Mode'}
            actions={
              <div className="yg-row-gap yg-nowrap">
                <M3StatusPill
                  state={networkGateState === 'STANDBY_SILENT' ? 'STANDBY' : presenceState}
                  size="sm"
                />
                <M3ThemeControls compact />
              </div>
            }
          />
        }
        navigation={
          !isCompact ? (
            <M3NavigationRail
              ariaLabel="Guarded navigation"
              items={navItems}
              activeKey={activeKey}
              onSelect={(key) => navigate(key)}
            />
          ) : undefined
        }
        bottomBar={
          isCompact ? (
            <M3NavigationBar
              ariaLabel="Guarded navigation"
              items={navItems}
              activeKey={activeKey}
              onSelect={(key) => navigate(key)}
            />
          ) : undefined
        }
      >
        <div className="yg-page-container">
          <Outlet />
        </div>
      </M3AppScaffold>

      <BlockShieldModal />
    </>
  );
}
