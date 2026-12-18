import { describe, expect, it, vi } from 'vitest';
import {
  MemoryTokenStorage,
  YueGuardApiClient,
  YueGuardApiError,
  isYueGuardApiError,
} from '../index.ts';

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers },
  });
}

describe('HttpTransport single-flight refresh & error parsing', () => {
  it('coalesces concurrent 401 UNAUTHORIZED requests behind a single refresh rotation call', async () => {
    const storage = new MemoryTokenStorage({
      accessToken: 'expired-access',
      refreshToken: 'refresh-v1',
    });

    let refreshCalls = 0;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const auth = new Headers(init?.headers).get('Authorization');

      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCalls += 1;
        await new Promise((r) => setTimeout(r, 15));
        const body = JSON.parse(String(init?.body)) as { refresh_token: string };
        expect(body.refresh_token).toBe('refresh-v1');
        return jsonResponse({
          access_token: 'fresh-access-v2',
          refresh_token: 'refresh-v2',
        });
      }

      if (auth === 'Bearer expired-access') {
        return jsonResponse(
          { error: { code: 'UNAUTHORIZED', message: 'token expired' } },
          401,
        );
      }

      if (auth === 'Bearer fresh-access-v2') {
        if (url.endsWith('/api/v1/admin/overview')) {
          return jsonResponse({
            total_devices: 2,
            by_state: {
              ACTIVE: 2,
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
            uptime_sec: 42,
          });
        }
        if (url.endsWith('/api/v1/admin/metrics')) {
          return jsonResponse({
            active_ws_devices: 2,
            active_ws_guardians: 1,
            active_ws_admins: 1,
            total_telemetry_batches: 5,
            total_events_ingested: 20,
            total_events_deduplicated: 4,
            standby_transitions: 1,
            kill_detections: 0,
            avg_kill_detection_ms: 0,
            policy_304_hits: 3,
          });
        }
        if (url.endsWith('/api/v1/admin/fleet')) {
          return jsonResponse({ devices: [] });
        }
      }

      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'unknown' } }, 404);
    });

    const tokensChanged = vi.fn();
    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: storage,
      fetchImpl: fetchMock,
      onTokensChanged: tokensChanged,
    });

    const [overview, metrics, fleet] = await Promise.all([
      client.getAdminOverview(),
      client.getAdminMetrics(),
      client.getAdminFleet(),
    ]);

    expect(refreshCalls).toBe(1);
    expect(overview.total_devices).toBe(2);
    expect(metrics.policy_304_hits).toBe(3);
    expect(fleet.devices).toEqual([]);
    expect(storage.getTokens()).toEqual({
      accessToken: 'fresh-access-v2',
      refreshToken: 'refresh-v2',
    });
    expect(tokensChanged).toHaveBeenCalledWith({
      accessToken: 'fresh-access-v2',
      refreshToken: 'refresh-v2',
    });
  });

  it('NEVER retries or refreshes on 401 INVALID_PIN and preserves attemptsRemaining', async () => {
    const storage = new MemoryTokenStorage({
      accessToken: 'valid-access',
      refreshToken: 'refresh-v1',
    });

    let verifyCalls = 0;
    let refreshCalls = 0;
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCalls += 1;
        return jsonResponse({ access_token: 'x', refresh_token: 'y' });
      }
      verifyCalls += 1;
      return jsonResponse(
        {
          error: { code: 'INVALID_PIN', message: 'incorrect protection PIN' },
          attempts_remaining: 2,
        },
        401,
      );
    });

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: storage,
      fetchImpl: fetchMock,
    });

    try {
      await client.verifyDevicePin('dev_1', '000000');
      expect.unreachable('should have thrown YueGuardApiError');
    } catch (err) {
      expect(isYueGuardApiError(err)).toBe(true);
      const apiErr = err as YueGuardApiError;
      expect(apiErr.status).toBe(401);
      expect(apiErr.code).toBe('INVALID_PIN');
      expect(apiErr.attemptsRemaining).toBe(2);
    }

    expect(verifyCalls).toBe(1);
    expect(refreshCalls).toBe(0);
  });

  it('extracts retryAfterSec and attemptsRemaining from 429 PIN_LOCKED', async () => {
    const fetchMock = vi.fn(async () =>
      jsonResponse(
        {
          error: { code: 'PIN_LOCKED', message: 'too many failed PIN attempts' },
          attempts_remaining: 0,
          retry_after_sec: 120,
        },
        429,
      ),
    );

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: new MemoryTokenStorage({ accessToken: 'a', refreshToken: 'r' }),
      fetchImpl: fetchMock,
    });

    await expect(client.verifyDevicePin('dev_1', '111111')).rejects.toMatchObject({
      status: 429,
      code: 'PIN_LOCKED',
      attemptsRemaining: 0,
      retryAfterSec: 120,
    });
  });

  it('does NOT attempt refresh on /auth/login, /auth/register, /auth/logout, or device-token routes', async () => {
    const storage = new MemoryTokenStorage({
      accessToken: 'expired-user',
      refreshToken: 'refresh-v1',
    });
    let refreshCalls = 0;

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCalls += 1;
        return jsonResponse({ access_token: 'x', refresh_token: 'y' });
      }
      return jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'bad token' } }, 401);
    });

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: storage,
      getDeviceToken: () => 'ygd_dev_token',
      fetchImpl: fetchMock,
    });

    await expect(
      client.login({ email: 'a@b.c', password: 'wrong' }),
    ).rejects.toMatchObject({ status: 401, code: 'UNAUTHORIZED' });
    await expect(
      client.transport.requestJson({ method: 'POST', path: '/api/v1/auth/logout', authMode: 'user' }),
    ).rejects.toMatchObject({ status: 401, code: 'UNAUTHORIZED' });
    await expect(
      client.ingestTelemetry('dev_1', { batch_id: 'b1', events: [] }),
    ).rejects.toMatchObject({ status: 401, code: 'UNAUTHORIZED' });
    expect(refreshCalls).toBe(0);
  });

  it('transparently auto-refreshes GET /api/v1/auth/me on 401 UNAUTHORIZED', async () => {
    const storage = new MemoryTokenStorage({
      accessToken: 'expired-me-access',
      refreshToken: 'refresh-me-v1',
    });
    let refreshCalls = 0;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const auth = new Headers(init?.headers).get('Authorization');
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCalls += 1;
        return jsonResponse({
          access_token: 'fresh-me-access',
          refresh_token: 'refresh-me-v2',
        });
      }
      if (url.endsWith('/api/v1/auth/me')) {
        if (auth === 'Bearer expired-me-access') {
          return jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'expired' } }, 401);
        }
        if (auth === 'Bearer fresh-me-access') {
          return jsonResponse({
            user: { id: 'u1', email: 'admin@test', display_name: 'Admin', role: 'OWNER', is_admin: true },
            group: { id: 'g1', name: 'Main', has_protection_pin: false },
          });
        }
      }
      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'unknown' } }, 404);
    });

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: storage,
      fetchImpl: fetchMock,
    });

    const me = await client.getMe();
    expect(refreshCalls).toBe(1);
    expect(me.user.email).toBe('admin@test');
    expect(storage.getTokens()).toEqual({
      accessToken: 'fresh-me-access',
      refreshToken: 'refresh-me-v2',
    });
  });

  it('avoids double refresh rotation when a delayed concurrent 401 arrives after token already advanced', async () => {
    const storage = new MemoryTokenStorage({
      accessToken: 'token-v1',
      refreshToken: 'refresh-v1',
    });
    let refreshCalls = 0;
    let releaseSlow401!: () => void;
    const slow401Gate = new Promise<void>((resolve) => {
      releaseSlow401 = resolve;
    });

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const auth = new Headers(init?.headers).get('Authorization');

      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCalls += 1;
        return jsonResponse({
          access_token: 'token-v2',
          refresh_token: 'refresh-v2',
        });
      }

      if (url.endsWith('/api/v1/admin/fleet') && auth === 'Bearer token-v1') {
        // Delayed response: arrives AFTER fast request already finished rotating token-v1 -> token-v2
        await slow401Gate;
        return jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'stale' } }, 401);
      }

      if (auth === 'Bearer token-v1') {
        return jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'expired' } }, 401);
      }

      if (auth === 'Bearer token-v2') {
        if (url.endsWith('/api/v1/admin/overview')) {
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
        if (url.endsWith('/api/v1/admin/fleet')) {
          return jsonResponse({ devices: [] });
        }
      }
      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'unknown' } }, 404);
    });

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: storage,
      fetchImpl: fetchMock,
    });

    const fastPromise = client.getAdminOverview();
    const slowPromise = client.getAdminFleet();

    const overview = await fastPromise;
    expect(overview.total_devices).toBe(1);
    expect(refreshCalls).toBe(1);

    // Release delayed 401 after refreshInFlight has already cleared
    releaseSlow401();
    const fleet = await slowPromise;
    expect(fleet.devices).toEqual([]);
    expect(refreshCalls).toBe(1);
  });

  it('clears storage and invokes both constructor and subscribed onSessionExpired listeners when refresh fails', async () => {
    const storage = new MemoryTokenStorage({
      accessToken: 'expired-access',
      refreshToken: 'revoked-refresh',
    });
    const ctorListener = vi.fn();
    const subscribedListener = vi.fn();
    const unsubscribedListener = vi.fn();

    const fetchMock = vi.fn(async () =>
      jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'refresh revoked' } }, 401),
    );

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: storage,
      fetchImpl: fetchMock,
      onSessionExpired: ctorListener,
    });

    client.onSessionExpired(subscribedListener);
    const unsub = client.onSessionExpired(unsubscribedListener);
    unsub();

    await expect(client.getAdminOverview()).rejects.toBeInstanceOf(YueGuardApiError);
    expect(storage.getTokens()).toBeNull();
    expect(ctorListener).toHaveBeenCalledTimes(1);
    expect(subscribedListener).toHaveBeenCalledTimes(1);
    expect(unsubscribedListener).not.toHaveBeenCalled();
  });

  it('handles 304 Not Modified on getPolicy and 204 No Content on deleteAppGroup', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/policy')) {
        expect(new Headers(init?.headers).get('If-None-Match')).toBe('"sha256:abc"');
        return new Response(null, {
          status: 304,
          headers: { ETag: '"sha256:abc"' },
        });
      }
      return new Response(null, { status: 204 });
    });

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: new MemoryTokenStorage({ accessToken: 'a', refreshToken: 'r' }),
      fetchImpl: fetchMock,
    });

    const policyRes = await client.getPolicy('dev_1', { ifNoneMatch: '"sha256:abc"' });
    expect(policyRes).toEqual({ notModified: true, etag: '"sha256:abc"' });

    const delRes = await client.deleteAppGroup('grp_1', 'ag_1');
    expect(delRes).toBeUndefined();
  });

  it('parses non-JSON HTTP error bodies safely', async () => {
    const fetchMock = vi.fn(async () =>
      new Response('502 Bad Gateway: upstream unavailable', {
        status: 502,
        statusText: 'Bad Gateway',
        headers: { 'Content-Type': 'text/plain' },
      }),
    );

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: new MemoryTokenStorage(),
      fetchImpl: fetchMock,
    });

    await expect(client.getHealth()).rejects.toMatchObject({
      status: 502,
      code: 'HTTP_ERROR',
      message: '502 Bad Gateway: upstream unavailable',
    });
  });

  it('clears tokenStorage synchronously on logout(), still sends Authorization Bearer + refresh_token, and never wipes a subsequent login()', async () => {
    const storage = new MemoryTokenStorage({
      accessToken: 'old-access-token',
      refreshToken: 'old-refresh-token',
    });

    let capturedAuth: string | null = null;
    let capturedBody: string | null = null;
    let releaseLogout!: () => void;
    const logoutGate = new Promise<void>((resolve) => {
      releaseLogout = resolve;
    });

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/logout')) {
        capturedAuth = new Headers(init?.headers).get('Authorization');
        capturedBody = init?.body ? String(init.body) : null;
        await logoutGate;
        return new Response(null, { status: 204 });
      }
      if (url.endsWith('/api/v1/auth/login')) {
        return jsonResponse({
          user: {
            id: 'usr_next',
            email: 'next@yueguard.test',
            display_name: 'Next Admin',
            role: 'OWNER',
            is_admin: true,
          },
          group: { id: 'grp_next', name: 'Next Group', has_protection_pin: false },
          access_token: 'new-access-token',
          refresh_token: 'new-refresh-token',
        });
      }
      return jsonResponse({ error: { code: 'NOT_FOUND', message: 'unknown' } }, 404);
    });

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: storage,
      fetchImpl: fetchMock,
    });

    // Fire logout without awaiting yet — local tokens MUST be cleared synchronously up front
    const logoutPromise = client.logout();
    expect(storage.getTokens()).toBeNull();
    expect(client.getAccessToken()).toBeNull();

    // Server logout request still carries snapshotted Bearer token & refresh_token
    expect(capturedAuth).toBe('Bearer old-access-token');
    expect(JSON.parse(capturedBody ?? '{}')).toEqual({ refresh_token: 'old-refresh-token' });

    // Rapid subsequent login before the old /auth/logout completes
    await client.login({ email: 'next@yueguard.test', password: 'password123' });
    expect(storage.getTokens()).toEqual({
      accessToken: 'new-access-token',
      refreshToken: 'new-refresh-token',
    });

    // Late /auth/logout completion MUST NOT wipe the newly stored tokens
    releaseLogout();
    await logoutPromise;
    expect(storage.getTokens()).toEqual({
      accessToken: 'new-access-token',
      refreshToken: 'new-refresh-token',
    });
  });

  it('[G2-3] expires session and clears tokens on unrecoverable 401 UNAUTHORIZED when refreshToken is blank', async () => {
    const storage = new MemoryTokenStorage({
      accessToken: 'expired-no-refresh',
      refreshToken: '',
    });
    const expiredListener = vi.fn();
    const fetchMock = vi.fn(async () =>
      jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'invalid or expired access token' } }, 401),
    );

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: storage,
      fetchImpl: fetchMock,
      onSessionExpired: expiredListener,
    });

    await expect(client.getAdminOverview()).rejects.toMatchObject({
      status: 401,
      code: 'UNAUTHORIZED',
    });
    expect(storage.getTokens()).toBeNull();
    expect(expiredListener).toHaveBeenCalledTimes(1);
  });

  it('[G2-3] expires session and clears tokens when retried request still returns 401 UNAUTHORIZED after refresh', async () => {
    const storage = new MemoryTokenStorage({
      accessToken: 'expired-v1',
      refreshToken: 'ref-v1',
    });
    const expiredListener = vi.fn();
    let refreshCalls = 0;

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/refresh')) {
        refreshCalls += 1;
        return jsonResponse({
          access_token: 'still-bad-v2',
          refresh_token: 'ref-v2',
        });
      }
      return jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'user deleted' } }, 401);
    });

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: storage,
      fetchImpl: fetchMock,
      onSessionExpired: expiredListener,
    });

    await expect(client.getAdminOverview()).rejects.toMatchObject({
      status: 401,
      code: 'UNAUTHORIZED',
    });
    expect(refreshCalls).toBe(1);
    expect(storage.getTokens()).toBeNull();
    expect(expiredListener).toHaveBeenCalledTimes(1);
  });

  it('[G2-3] NEVER clears tokens or expires session on 401 INVALID_PIN even when refreshToken is blank', async () => {
    const storage = new MemoryTokenStorage({
      accessToken: 'valid-access-no-refresh',
      refreshToken: '',
    });
    const expiredListener = vi.fn();
    const fetchMock = vi.fn(async () =>
      jsonResponse(
        {
          error: { code: 'INVALID_PIN', message: 'invalid Guardian protection PIN' },
          attempts_remaining: 2,
        },
        401,
      ),
    );

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: storage,
      fetchImpl: fetchMock,
      onSessionExpired: expiredListener,
    });

    await expect(client.verifyDevicePin('dev_1', '000000')).rejects.toMatchObject({
      status: 401,
      code: 'INVALID_PIN',
      attemptsRemaining: 2,
    });
    expect(storage.getTokens()).toEqual({
      accessToken: 'valid-access-no-refresh',
      refreshToken: '',
    });
    expect(expiredListener).not.toHaveBeenCalled();
  });

  it('[G2-3] preserves valid tokens and does NOT expire session when /auth/refresh fails with transient 503', async () => {
    const storage = new MemoryTokenStorage({
      accessToken: 'expired-v1',
      refreshToken: 'valid-refresh-v1',
    });
    const expiredListener = vi.fn();

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/refresh')) {
        return new Response('503 Service Unavailable', {
          status: 503,
          headers: { 'Content-Type': 'text/plain' },
        });
      }
      return jsonResponse({ error: { code: 'UNAUTHORIZED', message: 'access expired' } }, 401);
    });

    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: storage,
      fetchImpl: fetchMock,
      onSessionExpired: expiredListener,
    });

    await expect(client.getAdminOverview()).rejects.toMatchObject({
      status: 503,
    });
    expect(storage.getTokens()).toEqual({
      accessToken: 'expired-v1',
      refreshToken: 'valid-refresh-v1',
    });
    expect(expiredListener).not.toHaveBeenCalled();
  });
});

