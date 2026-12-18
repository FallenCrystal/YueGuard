import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ADMIN_ME, jsonResponse, renderAdminApp } from '../test/harness.tsx';

afterEach(() => {
  cleanup();
});

describe('AdminAuthGuard & LoginPage', () => {
  it('redirects unauthenticated users to /login and supports First-Time Setup registration', async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/register')) {
        return jsonResponse(
          {
            ...ADMIN_ME,
            access_token: 'new-access',
            refresh_token: 'new-refresh',
          },
          201,
        );
      }
      if (url.endsWith('/api/v1/admin/overview')) {
        return jsonResponse({
          total_devices: 0,
          by_state: {
            ACTIVE: 0,
            STANDBY: 0,
            DISCONNECT_GRACE: 0,
            INTERRUPTED_KILLED: 0,
            OFFLINE_TIMEOUT: 0,
            PERMISSION_REVOKED: 0,
            PAUSED: 0,
            UNPAIRED: 0,
          },
          unacknowledged_alerts: 0,
          pending_unlock_requests: 0,
          registered_modules: 0,
          uptime_sec: 12,
        });
      }
      if (url.includes('/api/v1/admin/audit')) {
        return jsonResponse({ events: [] });
      }
      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'not found' } }, 404);
    });

    const { stream } = renderAdminApp({
      initialRoute: '/dashboard',
      initialTokens: null,
      fetchImpl: fetchMock,
    });

    expect(await screen.findByText('YueGuard Management Console')).toBeInTheDocument();
    expect(stream.connectCalls).toBe(0);

    await user.click(screen.getByRole('button', { name: 'First-Time Setup' }));
    await user.type(screen.getByLabelText(/Email/i), 'admin@yueguard.test');
    await user.type(screen.getByLabelText(/Password/i), 'supersecret1');
    await user.click(screen.getByRole('button', { name: 'Create Admin Account' }));
    expect(await screen.findByText('Display name is required.')).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();

    await user.type(screen.getByLabelText(/Display Name/i), 'System Admin');
    await user.click(screen.getByRole('button', { name: 'Create Admin Account' }));

    expect(await screen.findByText('Fleet Overview')).toBeInTheDocument();
    expect(stream.connectCalls).toBe(1);
  });

  it('blocks authenticated non-admin users with M3Banner WITHOUT calling /api/v1/admin/* or opening WS', async () => {
    const adminApiCalls: string[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/v1/admin/')) {
        adminApiCalls.push(url);
      }
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({
          user: {
            id: 'usr_nonadmin',
            email: 'regular@yueguard.test',
            display_name: 'Regular Guardian',
            role: 'OWNER',
            is_admin: false,
          },
          group: {
            id: 'grp_2',
            name: 'Family 2',
            has_protection_pin: false,
          },
        });
      }
      return jsonResponse({ error: { code: 'FORBIDDEN', message: 'admin required' } }, 403);
    });

    const { stream } = renderAdminApp({
      initialRoute: '/fleet',
      fetchImpl: fetchMock,
    });

    expect(await screen.findByText('Administrator Access Required')).toBeInTheDocument();
    expect(screen.getByText(/regular@yueguard\.test/i)).toBeInTheDocument();

    await waitFor(() => {
      expect(adminApiCalls).toHaveLength(0);
      expect(stream.connectCalls).toBe(0);
    });

    // Verify Open Unified App (/app) is a valid standalone <a> with NO nested <button>
    const appLink = screen.getByRole('link', { name: /Open Unified App/i });
    expect(appLink).toHaveAttribute('href', '/app');
    expect(appLink.querySelector('button')).toBeNull();
  });

  it('redirects to /login when mid-session token refresh fails and fires onSessionExpired', async () => {
    const user = userEvent.setup();
    let expireSession = false;

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse(ADMIN_ME);
      }
      if (url.endsWith('/api/v1/auth/refresh')) {
        return jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'refresh revoked' } }, 401);
      }
      if (url.endsWith('/api/v1/admin/overview')) {
        if (expireSession) {
          return jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'token expired' } }, 401);
        }
        return jsonResponse({
          total_devices: 1,
          by_state: {
            ACTIVE: 1,
            STANDBY: 0,
            DISCONNECT_GRACE: 0,
            INTERRUPTED_KILLED: 0,
            OFFLINE_TIMEOUT: 0,
            PERMISSION_REVOKED: 0,
            PAUSED: 0,
            UNPAIRED: 0,
          },
          unacknowledged_alerts: 0,
          pending_unlock_requests: 0,
          registered_modules: 1,
          uptime_sec: 10,
        });
      }
      if (url.includes('/api/v1/admin/audit')) {
        return jsonResponse({ events: [] });
      }
      return jsonResponse({});
    });

    const { client } = renderAdminApp({
      initialRoute: '/dashboard',
      fetchImpl: fetchMock,
    });

    expect(await screen.findByText('Fleet Overview')).toBeInTheDocument();

    // Simulate mid-session access token expiry + revoked refresh token
    expireSession = true;
    await user.click(screen.getByRole('button', { name: 'Refresh' }));

    // AdminAuthContext onSessionExpired listener transitions to unauthenticated -> /login
    expect(await screen.findByText('YueGuard Management Console')).toBeInTheDocument();
    expect(client.getTokens()).toBeNull();
  });

  it('preserves persisted tokens on transient 503 during initial session hydration', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({ error: { code: 'INTERNAL_ERROR', message: 'service starting' } }, 503);
      }
      return jsonResponse({});
    });

    const { client } = renderAdminApp({
      initialRoute: '/dashboard',
      initialTokens: { accessToken: 'valid-access', refreshToken: 'valid-refresh' },
      fetchImpl: fetchMock,
    });

    expect(await screen.findByText('Connection Interrupted')).toBeInTheDocument();
    // Tokens MUST NOT be wiped on transient 5xx
    expect(client.getTokens()).toEqual({
      accessToken: 'valid-access',
      refreshToken: 'valid-refresh',
    });
  });

  it('clears stale /fleet location state on Sign Out & Switch Account so Admin lands on /dashboard', async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({
          user: {
            id: 'usr_nonadmin',
            email: 'regular@yueguard.test',
            display_name: 'Regular Guardian',
            role: 'OWNER',
            is_admin: false,
          },
          group: { id: 'grp_2', name: 'Family 2', has_protection_pin: false },
        });
      }
      if (url.endsWith('/api/v1/auth/logout')) {
        return new Response(null, { status: 204 });
      }
      if (url.endsWith('/api/v1/auth/login')) {
        return jsonResponse({
          ...ADMIN_ME,
          access_token: 'admin-tok',
          refresh_token: 'admin-ref',
        });
      }
      if (url.endsWith('/api/v1/admin/overview')) {
        return jsonResponse({
          total_devices: 0,
          by_state: {
            ACTIVE: 0,
            STANDBY: 0,
            DISCONNECT_GRACE: 0,
            INTERRUPTED_KILLED: 0,
            OFFLINE_TIMEOUT: 0,
            PERMISSION_REVOKED: 0,
            PAUSED: 0,
            UNPAIRED: 0,
          },
          unacknowledged_alerts: 0,
          pending_unlock_requests: 0,
          registered_modules: 1,
          uptime_sec: 15,
        });
      }
      if (url.includes('/api/v1/admin/audit')) {
        return jsonResponse({ events: [] });
      }
      return jsonResponse({});
    });

    renderAdminApp({
      initialRoute: '/fleet',
      fetchImpl: fetchMock,
    });

    expect(await screen.findByText('Administrator Access Required')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Sign Out & Switch Account/i }));

    expect(await screen.findByText('YueGuard Management Console')).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Email/i), 'admin@yueguard.test');
    await user.type(screen.getByLabelText(/Password/i), 'supersecret1');
    await user.click(screen.getByRole('button', { name: 'Sign In to Console' }));

    // Should land cleanly on Dashboard, NOT the denied non-admin's /fleet route
    expect(await screen.findByText('Fleet Overview')).toBeInTheDocument();
  });

  it('signs out from /health directly to /login with deferred /auth/logout, immediate token clearing, and zero bounce requests to /admin/overview or /admin/audit', async () => {
    const user = userEvent.setup();
    let overviewCalls = 0;
    let auditCalls = 0;
    let logoutAuthHeader: string | null = null;
    let logoutBody: string | null = null;
    let releaseLogout!: () => void;
    const logoutGate = new Promise<void>((resolve) => {
      releaseLogout = resolve;
    });

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse(ADMIN_ME);
      }
      if (url.endsWith('/api/v1/health')) {
        return jsonResponse({
          status: 'ok',
          version: '1.0.0',
          uptime_sec: 120,
          db: 'ok',
          registered_modules: ['app_usage'],
        });
      }
      if (url.endsWith('/api/v1/admin/metrics')) {
        return jsonResponse({
          active_ws_devices: 1,
          active_ws_guardians: 0,
          active_ws_admins: 1,
          total_telemetry_batches: 3,
          total_events_ingested: 10,
          total_events_deduplicated: 2,
          standby_transitions: 1,
          kill_detections: 0,
          avg_kill_detection_ms: 0,
          policy_304_hits: 4,
        });
      }
      if (url.endsWith('/api/v1/admin/overview')) {
        overviewCalls += 1;
        return jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'unexpected bounce' } }, 401);
      }
      if (url.includes('/api/v1/admin/audit')) {
        auditCalls += 1;
        return jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'unexpected bounce' } }, 401);
      }
      if (url.endsWith('/api/v1/auth/logout')) {
        logoutAuthHeader = new Headers(init?.headers).get('Authorization');
        logoutBody = init?.body ? String(init.body) : null;
        await logoutGate;
        return new Response(null, { status: 204 });
      }
      return jsonResponse({});
    });

    const { client, stream } = renderAdminApp({
      initialRoute: '/health',
      fetchImpl: fetchMock,
    });

    expect(
      await screen.findByText('System Health, Low-Power Metrics & M3 Studio'),
    ).toBeInTheDocument();
    expect(stream.connectCalls).toBe(1);

    // Click top-bar Sign out button while POST /api/v1/auth/logout is held in deferred promise
    await user.click(screen.getByRole('button', { name: 'Sign out' }));

    // Immediately transitions to /login with local tokens cleared and ZERO bounce to /dashboard
    expect(await screen.findByText('YueGuard Management Console')).toBeInTheDocument();
    expect(client.getTokens()).toBeNull();
    expect(overviewCalls).toBe(0);
    expect(auditCalls).toBe(0);
    expect(logoutAuthHeader).toBe('Bearer jwt-admin');
    expect(JSON.parse(logoutBody ?? '{}')).toEqual({ refresh_token: 'ref-admin' });
    expect(stream.disconnectCalls).toBeGreaterThanOrEqual(1);

    // Resolving the delayed logout keeps /login clean with zero spurious admin calls
    await act(async () => {
      releaseLogout();
      await Promise.resolve();
    });
    expect(screen.getByText('YueGuard Management Console')).toBeInTheDocument();
    expect(overviewCalls).toBe(0);
    expect(auditCalls).toBe(0);
  });
});
