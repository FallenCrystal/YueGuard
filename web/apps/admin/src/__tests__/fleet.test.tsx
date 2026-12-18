import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ADMIN_ME, jsonResponse, renderAdminApp } from '../test/harness.tsx';

afterEach(() => {
  cleanup();
});

describe('FleetPage (/admin/fleet)', () => {
  it('filters fleet, inspects live device details in SideSheet, renders XSS safely, and revokes token via Dialog', async () => {
    const user = userEvent.setup();
    const xssName = '<img src=x onerror="window.__xss=1">';
    let revokedCalled = false;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) return jsonResponse(ADMIN_ME);
      if (url.endsWith('/api/v1/admin/fleet')) {
        return jsonResponse({
          devices: [
            {
              id: 'dev_1',
              group_id: 'grp_admin',
              group_name: 'Admin Family',
              name: xssName,
              device_name: xssName,
              platform: 'android',
              app_version: '1.0.0',
              presence_state: 'ACTIVE',
              policy_version: 4,
              capabilities: ['app_usage.v1', 'focus_break.v1'],
              permissions: { usage_stats: true, overlay: true, accessibility: false },
              last_seen_at: '2026-12-18T10:15:00Z',
              standby_since: null,
              created_at: '2026-12-18T09:00:00Z',
              active_conn_id: 'conn_abc123',
              ws_connected: true,
              interruption_count: 2,
            },
            {
              id: 'dev_2',
              group_id: 'grp_admin',
              group_name: 'Admin Family',
              name: 'Sleepy Tablet',
              device_name: 'Sleepy Tablet',
              platform: 'linux',
              app_version: '1.0.0',
              presence_state: 'STANDBY',
              policy_version: 2,
              capabilities: [],
              last_seen_at: '2026-12-18T09:30:00Z',
              standby_since: '2026-12-18T09:30:00Z',
              created_at: '2026-12-18T08:00:00Z',
              active_conn_id: '',
              ws_connected: false,
              interruption_count: 0,
            },
          ],
        });
      }
      if (url.endsWith('/api/v1/admin/devices/dev_1/revoke') && init?.method === 'POST') {
        revokedCalled = true;
        return jsonResponse({ presence_state: 'UNPAIRED' });
      }
      return jsonResponse({});
    });

    renderAdminApp({
      initialRoute: '/fleet',
      fetchImpl: fetchMock,
    });

    expect(await screen.findByText(xssName)).toBeInTheDocument();
    expect((window as unknown as Record<string, unknown>)['__xss']).toBeUndefined();
    expect(screen.getByText('Sleepy Tablet')).toBeInTheDocument();

    // Filter by STANDBY
    await user.click(screen.getByRole('button', { name: 'STANDBY (1)' }));
    expect(screen.queryByText(xssName)).not.toBeInTheDocument();
    expect(screen.getByText('Sleepy Tablet')).toBeInTheDocument();

    // Reset filter and open inspector for dev_1
    await user.click(screen.getByRole('button', { name: 'All (2)' }));
    await user.click(screen.getByText(xssName));

    expect(await screen.findByText('conn_abc123')).toBeInTheDocument();
    expect(screen.getByText('app_usage.v1')).toBeInTheDocument();
    expect(screen.getByText('Accessibility: Missing')).toBeInTheDocument();

    // Revoke token via Confirmation Dialog
    await user.click(screen.getByRole('button', { name: 'Revoke Device Token' }));
    expect(screen.getByRole('dialog', { name: 'Revoke Device Token?' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Confirm Revoke' }));

    expect(revokedCalled).toBe(true);
    expect(await screen.findByText(/Device token revoked/i)).toBeInTheDocument();
  });

  it('allows revoking a freshly paired pre-WS UNPAIRED device (revoked_at: null) and disables revoke for already-revoked devices', async () => {
    const user = userEvent.setup();
    let freshRevokedAt: string | null = null;
    let revokePostCount = 0;

    const freshDevice = {
      id: 'dev_fresh',
      group_id: 'grp_admin',
      group_name: 'Admin Family',
      name: 'Fresh Paired Phone',
      device_name: 'Fresh Paired Phone',
      platform: 'android',
      app_version: '1.0.0',
      presence_state: 'UNPAIRED',
      policy_version: 1,
      capabilities: ['app_usage.v1'],
      last_seen_at: null,
      standby_since: null,
      created_at: '2026-12-18T10:00:00Z',
      active_conn_id: '',
      ws_connected: false,
      interruption_count: 0,
    };

    const alreadyRevokedDevice = {
      id: 'dev_old_revoked',
      group_id: 'grp_admin',
      group_name: 'Admin Family',
      name: 'Previously Revoked Tablet',
      device_name: 'Previously Revoked Tablet',
      platform: 'linux',
      app_version: '1.0.0',
      presence_state: 'UNPAIRED',
      policy_version: 1,
      capabilities: [],
      last_seen_at: null,
      standby_since: null,
      created_at: '2026-12-17T10:00:00Z',
      active_conn_id: '',
      ws_connected: false,
      interruption_count: 0,
    };

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) return jsonResponse(ADMIN_ME);
      if (url.endsWith('/api/v1/admin/fleet')) {
        return jsonResponse({ devices: [freshDevice, alreadyRevokedDevice] });
      }
      if (url.endsWith('/api/v1/devices/dev_fresh')) {
        return jsonResponse({
          ...freshDevice,
          timezone_offset_min: 0,
          last_state_change_at: '2026-12-18T10:00:00Z',
          last_exit_info: null,
          policy_hash: 'h1',
          last_synced_version: 1,
          last_synced_at: null,
          revoked_at: freshRevokedAt,
        });
      }
      if (url.endsWith('/api/v1/devices/dev_old_revoked')) {
        return jsonResponse({
          ...alreadyRevokedDevice,
          timezone_offset_min: 0,
          last_state_change_at: '2026-12-17T11:00:00Z',
          last_exit_info: null,
          policy_hash: 'h2',
          last_synced_version: 1,
          last_synced_at: null,
          revoked_at: '2026-12-17T11:00:00Z',
        });
      }
      if (url.endsWith('/api/v1/admin/devices/dev_fresh/revoke') && init?.method === 'POST') {
        revokePostCount += 1;
        freshRevokedAt = '2026-12-18T10:30:00Z';
        return jsonResponse({ presence_state: 'UNPAIRED' });
      }
      return jsonResponse({});
    });

    renderAdminApp({
      initialRoute: '/fleet',
      fetchImpl: fetchMock,
    });

    // 1. Inspect freshly paired UNPAIRED device (revoked_at === null)
    await user.click(await screen.findByText('Fresh Paired Phone'));
    expect(await screen.findByText('Token: Active')).toBeInTheDocument();

    const revokeBtn = screen.getByRole('button', { name: 'Revoke Device Token' });
    expect(revokeBtn).toBeEnabled();

    // Open confirm dialog, press Escape -> ONLY dialog closes, SideSheet stays open!
    await user.click(revokeBtn);
    expect(screen.getByRole('dialog', { name: 'Revoke Device Token?' })).toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog', { name: 'Revoke Device Token?' })).not.toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Fresh Paired Phone' })).toBeInTheDocument();

    // Now reopen and confirm revoke -> token revoked and button immediately disabled
    await user.click(screen.getByRole('button', { name: 'Revoke Device Token' }));
    await user.click(screen.getByRole('button', { name: 'Confirm Revoke' }));

    expect(revokePostCount).toBe(1);
    expect(await screen.findByText('Token: Revoked')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Revoke Device Token' })).toBeDisabled();

    // Close SideSheet via Escape and inspect already-revoked device
    await user.keyboard('{Escape}');
    await user.click(screen.getByText('Previously Revoked Tablet'));
    expect(await screen.findByText('Token: Revoked')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Revoke Device Token' })).toBeDisabled();
  });

  it('does not poison an active cross-group device when a late post-revoke getDevice(dev_own) resolves after switching', async () => {
    const user = userEvent.setup();
    let ownGetDeviceCalls = 0;
    let otherGetDeviceCalls = 0;
    let resolveLateOwnDetail!: (res: Response) => void;
    const lateOwnDetailPromise = new Promise<Response>((resolve) => {
      resolveLateOwnDetail = resolve;
    });

    const ownDevice = {
      id: 'dev_own',
      group_id: 'grp_admin',
      group_name: 'Admin Family',
      name: 'Own Group Phone',
      device_name: 'Own Group Phone',
      platform: 'android',
      app_version: '1.0.0',
      presence_state: 'UNPAIRED',
      policy_version: 1,
      capabilities: ['app_usage.v1'],
      last_seen_at: null,
      standby_since: null,
      created_at: '2026-12-18T10:00:00Z',
      active_conn_id: '',
      ws_connected: false,
      interruption_count: 0,
    };

    const crossGroupDevice = {
      id: 'dev_other',
      group_id: 'grp_other',
      group_name: 'Other Family',
      name: 'Cross Group Active Device',
      device_name: 'Cross Group Active Device',
      platform: 'android',
      app_version: '1.0.0',
      presence_state: 'ACTIVE',
      policy_version: 3,
      capabilities: ['app_usage.v1'],
      last_seen_at: '2026-12-18T10:55:00Z',
      standby_since: null,
      created_at: '2026-12-18T09:00:00Z',
      active_conn_id: 'conn_other_99',
      ws_connected: true,
      interruption_count: 0,
    };

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) return jsonResponse(ADMIN_ME);
      if (url.endsWith('/api/v1/admin/fleet')) {
        return jsonResponse({ devices: [ownDevice, crossGroupDevice] });
      }
      if (url.endsWith('/api/v1/devices/dev_own')) {
        ownGetDeviceCalls += 1;
        if (ownGetDeviceCalls === 1) {
          return jsonResponse({
            ...ownDevice,
            timezone_offset_min: 0,
            last_state_change_at: '2026-12-18T10:00:00Z',
            last_exit_info: null,
            policy_hash: 'h_own',
            last_synced_version: 1,
            last_synced_at: null,
            revoked_at: null,
          });
        }
        // Hold post-revoke getDevice('dev_own') in a deferred promise
        return lateOwnDetailPromise;
      }
      if (url.endsWith('/api/v1/devices/dev_other')) {
        otherGetDeviceCalls += 1;
        return jsonResponse({ error: { code: 'FORBIDDEN', message: 'cross-group' } }, 403);
      }
      if (url.endsWith('/api/v1/admin/devices/dev_own/revoke') && init?.method === 'POST') {
        return jsonResponse({ presence_state: 'UNPAIRED' });
      }
      return jsonResponse({});
    });

    renderAdminApp({
      initialRoute: '/fleet',
      fetchImpl: fetchMock,
    });

    // 1. Open own-group device and confirm revoke (triggers deferred 2nd GET /devices/dev_own)
    await user.click(await screen.findByText('Own Group Phone'));
    expect(await screen.findByText('Token: Active')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Revoke Device Token' }));
    await user.click(screen.getByRole('button', { name: 'Confirm Revoke' }));

    await waitFor(() => {
      expect(ownGetDeviceCalls).toBe(2);
    });

    // 2. Immediately close SideSheet and switch to active cross-group device while dev_own fetch is pending
    await user.keyboard('{Escape}');
    await user.click(screen.getByText('Cross Group Active Device'));

    const otherSheet = await screen.findByRole('dialog', { name: 'Cross Group Active Device' });
    expect(otherSheet).toBeInTheDocument();
    expect(screen.getByText('Token: Active')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Revoke Device Token' })).toBeEnabled();

    // 3. Resolve late getDevice('dev_own') with revoked_at timestamp
    await act(async () => {
      resolveLateOwnDetail(
        jsonResponse({
          ...ownDevice,
          timezone_offset_min: 0,
          last_state_change_at: '2026-12-18T11:00:00Z',
          last_exit_info: null,
          policy_hash: 'h_own',
          last_synced_version: 1,
          last_synced_at: null,
          revoked_at: '2026-12-18T11:00:00Z',
        }),
      );
      await Promise.resolve();
    });

    // 4. Cross-group device MUST remain Token: Active with NO revoked status and Revoke button STILL enabled
    expect(screen.getByText('Token: Active')).toBeInTheDocument();
    expect(screen.queryByText('Token: Revoked')).not.toBeInTheDocument();
    expect(otherSheet.textContent).not.toMatch(/Revoked\s*\(/i);
    expect(screen.getByRole('button', { name: 'Revoke Device Token' })).toBeEnabled();
    expect(otherGetDeviceCalls).toBe(0);
  });
});
