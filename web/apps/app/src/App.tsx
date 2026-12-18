import { useCallback, useEffect, useMemo, useRef } from 'react';
import { Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom';
import type { YueGuardApiClient } from '@yueguard/api-client';
import { M3Banner, M3Button, M3Card, M3CircularProgress } from '@yueguard/m3';
import {
  NetworkGateController,
  createGuardedApiClient,
  createGuardianApiClient,
  purgeGuardianCredentials,
} from './api/clients.ts';
import { GuardedShell } from './components/GuardedShell.tsx';
import { GuardianShell } from './components/GuardianShell.tsx';
import { AppAuthProvider, useAppAuth } from './context/AppAuthContext.tsx';
import {
  GuardianRealtimeProvider,
  type GuardianStreamFactory,
} from './context/GuardianRealtimeContext.tsx';
import {
  GuardedRuntimeProvider,
  useGuardedRuntime,
  type DeviceWsFactory,
} from './context/GuardedRuntimeContext.tsx';
import { createDefaultClientModuleRegistry } from './modules/defaultRegistry.tsx';
import type { ClientModuleRegistry } from './modules/registry.tsx';
import { AuthPage } from './pages/AuthPage.tsx';
import { GuardedBlockedPage } from './pages/GuardedBlockedPage.tsx';
import { GuardedPairPage } from './pages/GuardedPairPage.tsx';
import { GuardedSettingsPage } from './pages/GuardedSettingsPage.tsx';
import { GuardedStatusPage } from './pages/GuardedStatusPage.tsx';
import { GuardedUsagePage } from './pages/GuardedUsagePage.tsx';
import { GuardianAlertsPage } from './pages/GuardianAlertsPage.tsx';
import { GuardianDeviceDetailPage } from './pages/GuardianDeviceDetailPage.tsx';
import { GuardianDevicesPage } from './pages/GuardianDevicesPage.tsx';
import { GuardianExtensionsPage } from './pages/GuardianExtensionsPage.tsx';
import { GuardianSettingsPage } from './pages/GuardianSettingsPage.tsx';
import { ModeSelectPage } from './pages/ModeSelectPage.tsx';

/**
 * Dynamically resolves BrowserRouter basename so BOTH `GET /` (200 OK)
 * and `GET /app/*` work seamlessly under Go //go:embed and Vite dev/preview.
 */
export function resolveAppBasename(
  pathname: string = typeof window !== 'undefined' ? window.location.pathname : '/',
): string | undefined {
  return pathname === '/app' || pathname.startsWith('/app/') ? '/app' : undefined;
}

function RootDispatcher() {
  const { status, activeRole } = useAppAuth();
  const { paired } = useGuardedRuntime();

  if (status === 'loading') {
    return (
      <div className="yg-center-pad">
        <M3CircularProgress ariaLabel="Loading YueGuard session" />
      </div>
    );
  }
  if (activeRole === 'guarded' && paired) {
    return <Navigate to="/guarded/status" replace />;
  }
  if (status === 'authenticated') {
    if (activeRole === 'guardian') {
      return <Navigate to="/guardian/devices" replace />;
    }
    return <Navigate to="/mode-select" replace />;
  }
  if (paired) {
    return <Navigate to="/guarded/status" replace />;
  }
  return <Navigate to="/auth" replace />;
}

function GuardianRouteGuard({
  createGuardianStream,
}: {
  createGuardianStream?: GuardianStreamFactory;
}) {
  const { status, errorMessage, retrySession, setActiveRole } = useAppAuth();

  useEffect(() => {
    if (status === 'authenticated') {
      setActiveRole('guardian');
    }
  }, [setActiveRole, status]);

  if (status === 'loading') {
    return (
      <div className="yg-center-pad">
        <M3CircularProgress ariaLabel="Checking Guardian session" />
      </div>
    );
  }

  if (status === 'error') {
    return (
      <div className="yg-auth-shell">
        <main className="yg-auth-center">
          <M3Card variant="elevated" padding="lg" className="yg-auth-card yg-stack-md">
            <M3Banner
              tone="warning"
              title="Unable to Verify Session"
              message={errorMessage || 'Backend temporarily unreachable.'}
            />
            <M3Button variant="filled" fullWidth onClick={() => void retrySession()}>
              Retry Session
            </M3Button>
          </M3Card>
        </main>
      </div>
    );
  }

  if (status !== 'authenticated') {
    return <Navigate to="/auth" replace />;
  }

  return (
    <GuardianRealtimeProvider createStream={createGuardianStream}>
      <Outlet />
    </GuardianRealtimeProvider>
  );
}

function GuardedRouteGuard() {
  const { client, purgeGuardianAuthForGuardedMode } = useAppAuth();
  const { paired } = useGuardedRuntime();

  // Synchronously purge ALL same-origin Guardian/Admin token storage keys regardless of
  // /app's current auth status (covers direct mount of /guarded/* when only /admin was signed in).
  purgeGuardianCredentials(client);

  useEffect(() => {
    purgeGuardianAuthForGuardedMode();
  }, [purgeGuardianAuthForGuardedMode]);

  if (!paired) {
    return <Navigate to="/guarded/pair" replace />;
  }

  return <Outlet />;
}

export interface UnifiedAppProps {
  guardianClient?: YueGuardApiClient;
  guardedClient?: YueGuardApiClient;
  networkGate?: NetworkGateController;
  createGuardianStream?: GuardianStreamFactory;
  createDeviceWs?: DeviceWsFactory;
  registry?: ClientModuleRegistry;
}

export function UnifiedApp({
  guardianClient: injectedGuardianClient,
  guardedClient: injectedGuardedClient,
  networkGate: injectedGate,
  createGuardianStream,
  createDeviceWs,
  registry: injectedRegistry,
}: UnifiedAppProps) {
  const deviceTokenRef = useRef<string | null>(null);
  const handleDeviceTokenChange = useCallback((token: string | null) => {
    deviceTokenRef.current = token;
  }, []);

  const networkGate = useMemo(
    () => injectedGate ?? new NetworkGateController(),
    [injectedGate],
  );
  const guardianClient = useMemo(
    () => injectedGuardianClient ?? createGuardianApiClient(),
    [injectedGuardianClient],
  );
  const guardedClient = useMemo(
    () =>
      injectedGuardedClient ??
      createGuardedApiClient(() => deviceTokenRef.current, networkGate),
    [injectedGuardedClient, networkGate],
  );
  const registry = useMemo(
    () => injectedRegistry ?? createDefaultClientModuleRegistry(),
    [injectedRegistry],
  );

  const location = useLocation();
  const isGuardedRouteActive = location.pathname.startsWith('/guarded');

  return (
    <AppAuthProvider client={guardianClient}>
      <GuardedRuntimeProvider
        active={isGuardedRouteActive}
        client={guardedClient}
        networkGate={networkGate}
        onDeviceTokenChange={handleDeviceTokenChange}
        createDeviceWs={createDeviceWs}
      >
        <Routes>
          <Route path="/" element={<RootDispatcher />} />
          <Route path="/auth" element={<AuthPage />} />
          <Route path="/mode-select" element={<ModeSelectPage />} />

          {/* Guardian Mode */}
          <Route
            path="/guardian"
            element={<GuardianRouteGuard createGuardianStream={createGuardianStream} />}
          >
            <Route element={<GuardianShell />}>
              <Route index element={<Navigate to="/guardian/devices" replace />} />
              <Route path="devices" element={<GuardianDevicesPage />} />
              <Route
                path="devices/:id"
                element={<GuardianDeviceDetailPage registry={registry} />}
              />
              <Route path="alerts" element={<GuardianAlertsPage />} />
              <Route path="extensions" element={<GuardianExtensionsPage />} />
              <Route path="settings" element={<GuardianSettingsPage />} />
            </Route>
          </Route>

          {/* Guarded Mode */}
          <Route path="/guarded/pair" element={<GuardedPairPage />} />
          <Route path="/guarded" element={<GuardedRouteGuard />}>
            <Route element={<GuardedShell />}>
              <Route index element={<Navigate to="/guarded/status" replace />} />
              <Route path="status" element={<GuardedStatusPage registry={registry} />} />
              <Route path="usage" element={<GuardedUsagePage />} />
              <Route path="blocked" element={<GuardedBlockedPage />} />
              <Route path="settings" element={<GuardedSettingsPage />} />
            </Route>
          </Route>

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </GuardedRuntimeProvider>
    </AppAuthProvider>
  );
}
