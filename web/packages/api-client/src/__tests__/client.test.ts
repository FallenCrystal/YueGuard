import { describe, expect, it, vi } from 'vitest';
import { MemoryTokenStorage, YueGuardApiClient } from '../index.ts';

function jsonRes(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers },
  });
}

describe('YueGuardApiClient endpoint contracts', () => {
  it('routes health, auth, admin, policy concurrency, modules, and app_usage endpoints accurately', async () => {
    const calls: Array<{ url: string; method: string; headers: Record<string, string>; body?: string }> = [];

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const hdrs: Record<string, string> = {};
      new Headers(init?.headers).forEach((v, k) => {
        hdrs[k.toLowerCase()] = v;
      });
      calls.push({ url, method, headers: hdrs, body: init?.body ? String(init.body) : undefined });

      if (url.includes('/export?format=csv')) {
        return new Response('date,package_id,duration_ms\n2026-12-18,com.game,60000\n', {
          status: 200,
          headers: { 'Content-Type': 'text/csv; charset=utf-8' },
        });
      }
      if (url.endsWith('/api/v1/auth/login')) {
        return jsonRes({
          user: { id: 'usr_1', email: 'a@b.c', display_name: 'Admin', role: 'OWNER', is_admin: true },
          group: { id: 'grp_1', name: 'Main', has_protection_pin: false },
          access_token: 'tok-access',
          refresh_token: 'tok-refresh',
        });
      }
      if (url.includes('/policy') && method === 'GET') {
        return jsonRes(
          {
            device_id: 'dev_1',
            policy_version: 3,
            policy_hash: 'sha256:deadbeef',
            updated_at: '2026-12-18T10:00:00Z',
            rules: [],
            active_grants: [],
            extension_configs: {},
          },
          200,
          { ETag: '"sha256:deadbeef"' },
        );
      }
      if (url.endsWith('/api/v1/auth/logout')) {
        return new Response(null, { status: 204 });
      }
      return jsonRes({ ok: true });
    });

    const storage = new MemoryTokenStorage();
    const client = new YueGuardApiClient({
      baseUrl: 'http://localhost:8080/',
      tokenStorage: storage,
      getDeviceToken: () => 'ygd_secret',
      fetchImpl: fetchMock,
    });

    await client.getHealth();
    expect(calls.at(-1)?.url).toBe('http://localhost:8080/api/v1/health');
    expect(calls.at(-1)?.headers['authorization']).toBeUndefined();

    await client.getHealthz();
    expect(calls.at(-1)?.url).toBe('http://localhost:8080/healthz');

    const loginRes = await client.login({ email: 'a@b.c', password: 'password123' });
    expect(loginRes.user.is_admin).toBe(true);
    expect(client.getAccessToken()).toBe('tok-access');

    const policy = await client.getPolicy('dev_1');
    expect(policy.notModified).toBe(false);
    if (!policy.notModified) {
      expect(policy.etag).toBe('"sha256:deadbeef"');
      expect(policy.bundle.policy_version).toBe(3);
    }

    await client.createPolicyRule(
      'dev_1',
      {
        module_id: 'app_usage',
        rule_type: 'daily_quota',
        payload: { package_id: 'com.game', limit_sec: 1800 },
      },
      { ifMatch: '"sha256:deadbeef"', expectedPolicyVersion: 3 },
    );
    expect(calls.at(-1)?.method).toBe('POST');
    expect(calls.at(-1)?.headers['if-match']).toBe('"sha256:deadbeef"');
    expect(JSON.parse(calls.at(-1)?.body ?? '{}')).toMatchObject({
      module_id: 'app_usage',
      expected_policy_version: 3,
    });

    await client.deletePolicyRule('dev_1', 'rul_9', {
      ifMatch: '"3"',
      expectedPolicyVersion: 3,
    });
    expect(calls.at(-1)?.url).toBe(
      'http://localhost:8080/api/v1/devices/dev_1/policy/rules/rul_9?expected_policy_version=3',
    );
    expect(calls.at(-1)?.headers['if-match']).toBe('"3"');

    await client.getAdminAudit({ severity: 'critical', module_id: 'core', limit: 50 });
    expect(calls.at(-1)?.url).toBe(
      'http://localhost:8080/api/v1/admin/audit?severity=critical&module_id=core&limit=50',
    );

    await client.revokeAdminDevice('dev_1');
    expect(calls.at(-1)?.url).toBe('http://localhost:8080/api/v1/admin/devices/dev_1/revoke');
    expect(calls.at(-1)?.method).toBe('POST');

    await client.patchModule('focus_break', { enabled: false });
    expect(calls.at(-1)?.url).toBe('http://localhost:8080/api/v1/modules/focus_break');
    expect(calls.at(-1)?.method).toBe('PATCH');

    await client.syncDeviceApps('dev_1', [
      {
        package_id: 'com.game',
        display_name: 'Game',
        category: 'games',
        is_system_app: false,
        version_name: '1.0',
      },
    ]);
    expect(calls.at(-1)?.headers['authorization']).toBe('Bearer ygd_secret');
    expect(calls.at(-1)?.url).toBe('http://localhost:8080/api/v1/modules/app_usage/devices/dev_1/apps');

    const csvResult = await client.exportAppUsage('dev_1', {
      format: 'csv',
      from: '2026-12-01',
      to: '2026-12-18',
    });
    expect(csvResult.format).toBe('csv');
    if (csvResult.format === 'csv') {
      expect(csvResult.csv).toContain('com.game,60000');
    }

    await client.listGroupUnlockRequests('grp_1', 'pending');
    expect(calls.at(-1)?.url).toBe(
      'http://localhost:8080/api/v1/modules/app_usage/groups/grp_1/unlock-requests?status=pending',
    );

    await client.listGroupUnlockRequests('grp_1', {
      status: 'approved',
      device_id: 'dev_1',
      limit: 25,
    });
    expect(calls.at(-1)?.url).toBe(
      'http://localhost:8080/api/v1/modules/app_usage/groups/grp_1/unlock-requests?status=approved&device_id=dev_1&limit=25',
    );

    await client.logout();
    expect(client.getTokens()).toBeNull();
  });
});
