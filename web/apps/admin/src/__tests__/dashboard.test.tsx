import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, screen } from '@testing-library/react';
import { ALL_PRESENCE_STATES } from '@yueguard/api-client';
import { ADMIN_ME, jsonResponse, renderAdminApp } from '../test/harness.tsx';

afterEach(() => {
  cleanup();
});

describe('DashboardPage (/admin/dashboard)', () => {
  it('renders KPIs, all 8 presence states, and updates live on WS events without reload', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) return jsonResponse(ADMIN_ME);
      if (url.endsWith('/api/v1/admin/overview')) {
        return jsonResponse({
          total_devices: 3,
          by_state: {
            ACTIVE: 2,
            STANDBY: 1,
            DISCONNECT_GRACE: 0,
            INTERRUPTED_KILLED: 0,
            OFFLINE_TIMEOUT: 0,
            PERMISSION_REVOKED: 0,
            PAUSED: 0,
            UNPAIRED: 0,
          },
          unacknowledged_alerts: 1,
          pending_unlock_requests: 2,
          registered_modules: 1,
          uptime_sec: 125,
        });
      }
      if (url.includes('/api/v1/admin/audit')) {
        return jsonResponse({ events: [] });
      }
      return jsonResponse({});
    });

    const { result, stream } = renderAdminApp({
      initialRoute: '/dashboard',
      fetchImpl: fetchMock,
    });

    expect(await screen.findByText('Fleet Overview')).toBeInTheDocument();
    expect(screen.getByText('Total Devices')).toBeInTheDocument();

    // All 8 presence state pills rendered
    for (const st of ALL_PRESENCE_STATES) {
      expect(
        result.container.querySelector(`[data-presence-state="${st}"]`),
        `missing ${st}`,
      ).not.toBeNull();
    }

    // Emit initial snapshot (unacknowledged_alerts: 1) then live alert.created (+1 -> 2) and alert.acknowledged (-1 -> 1)
    act(() => {
      stream.emit({
        type: 'snapshot',
        timestamp: '2026-12-18T10:19:00Z',
        payload: {
          devices: [],
          unacknowledged_alerts: 1,
          pending_unlock_requests: 2,
        },
      });
    });

    const getAuditBadgeText = (): string | null => {
      const btn = screen.getAllByRole('button', { name: /Live Audit/i })[0];
      return btn?.querySelector('.m3-badge')?.textContent ?? null;
    };
    expect(getAuditBadgeText()).toBe('1');

    act(() => {
      stream.emit({
        type: 'alert.created',
        group_id: 'grp_admin',
        timestamp: '2026-12-18T10:20:00Z',
        payload: {
          id: 'alt_live_1',
          alert_id: 'alt_live_1',
          group_id: 'grp_admin',
          device_id: 'dev_1',
          module_id: 'core',
          alert_type: 'device.interrupted_killed',
          severity: 'critical',
          title: 'Guarded agent terminated unexpectedly',
          message: 'Device TCP dropped past grace window',
          occurred_at: '2026-12-18T10:20:00Z',
          acknowledged_at: null,
        },
      });
    });

    expect(await screen.findByText('Guarded agent terminated unexpectedly')).toBeInTheDocument();
    expect(screen.getByText(/Critical: Guarded agent terminated unexpectedly/i)).toBeInTheDocument();
    expect(getAuditBadgeText()).toBe('2');

    act(() => {
      stream.emit({
        type: 'alert.acknowledged',
        group_id: 'grp_admin',
        timestamp: '2026-12-18T10:21:00Z',
        payload: {
          alert_id: 'alt_live_1',
          group_id: 'grp_admin',
          acknowledged_at: '2026-12-18T10:21:00Z',
          acknowledged_by: 'usr_admin',
          count: 1,
        },
      });
    });

    expect(getAuditBadgeText()).toBe('1');
  });
});
