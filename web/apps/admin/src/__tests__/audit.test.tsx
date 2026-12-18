import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ADMIN_ME, jsonResponse, renderAdminApp } from '../test/harness.tsx';

afterEach(() => {
  cleanup();
});

describe('AuditPage (/admin/audit)', () => {
  it('prepends live WS alerts without reload, deduplicates extension events, filters, and enforces own-group Ack', async () => {
    const user = userEvent.setup();
    let ackedAlertId: string | null = null;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) return jsonResponse(ADMIN_ME);
      if (url.includes('/api/v1/admin/audit')) {
        return jsonResponse({
          events: [
            {
              id: 'alt_own_1',
              alert_id: 'alt_own_1',
              group_id: 'grp_admin',
              device_id: 'dev_1',
              module_id: 'core',
              alert_type: 'device.interrupted_killed',
              severity: 'critical',
              title: 'Own Group Device Killed',
              message: 'Process killed by OS',
              occurred_at: '2026-12-18T10:00:00Z',
              acknowledged_at: null,
              payload: { reason: 'sigkill' },
            },
            {
              id: 'alt_other_2',
              alert_id: 'alt_other_2',
              group_id: 'grp_other',
              device_id: 'dev_9',
              module_id: 'focus_break',
              alert_type: 'focus_break.break_triggered',
              severity: 'warning',
              title: 'Other Group Break Alert',
              message: 'Reminder triggered',
              occurred_at: '2026-12-18T09:55:00Z',
              acknowledged_at: null,
            },
          ],
        });
      }
      if (url.endsWith('/api/v1/modules')) return jsonResponse({ modules: [] });
      if (url.endsWith('/api/v1/admin/fleet')) {
        return jsonResponse({
          devices: [
            {
              id: 'dev_1',
              group_id: 'grp_admin',
              name: 'Child Phone',
              device_name: 'Child Phone',
              platform: 'android',
              app_version: '1.0.0',
              presence_state: 'INTERRUPTED_KILLED',
              policy_version: 1,
              capabilities: [],
              last_seen_at: '2026-12-18T10:00:00Z',
              standby_since: null,
              created_at: '2026-12-18T09:00:00Z',
              active_conn_id: '',
              ws_connected: false,
              interruption_count: 1,
            },
          ],
        });
      }
      if (url.endsWith('/api/v1/alerts/alt_own_1/ack') && init?.method === 'POST') {
        ackedAlertId = 'alt_own_1';
        return jsonResponse({
          id: 'alt_own_1',
          alert_id: 'alt_own_1',
          group_id: 'grp_admin',
          device_id: 'dev_1',
          module_id: 'core',
          alert_type: 'device.interrupted_killed',
          severity: 'critical',
          title: 'Own Group Device Killed',
          message: 'Process killed by OS',
          occurred_at: '2026-12-18T10:00:00Z',
          acknowledged_at: '2026-12-18T10:05:00Z',
          acknowledged_by: 'usr_admin',
        });
      }
      return jsonResponse({});
    });

    const { stream } = renderAdminApp({
      initialRoute: '/audit',
      fetchImpl: fetchMock,
    });

    expect(await screen.findByText('Own Group Device Killed')).toBeInTheDocument();
    expect(screen.getByText('Other Group Break Alert')).toBeInTheDocument();
    expect(screen.getByText('Other group')).toBeInTheDocument();

    // Only 1 Acknowledge button (own-group alert only)
    const ackButtons = screen.getAllByRole('button', { name: 'Acknowledge' });
    expect(ackButtons).toHaveLength(1);

    // Expand JSON payload
    await user.click(screen.getByRole('button', { name: 'Payload' }));
    expect(screen.getByText(/"sigkill"/)).toBeInTheDocument();

    // Acknowledge own-group alert
    await user.click(ackButtons[0]!);
    expect(ackedAlertId).toBe('alt_own_1');
    expect(await screen.findByText(/^Acknowledged /)).toBeInTheDocument();
    expect(screen.getByText('Alert acknowledged')).toBeInTheDocument();

    // Push live extension event pair (alert.created + extension.event) + duplicate alert.created
    act(() => {
      const liveAlert = {
        id: 'alt_live_ext',
        alert_id: 'alt_live_ext',
        group_id: 'grp_admin',
        device_id: 'dev_1',
        module_id: 'focus_break',
        alert_type: 'focus_break.break_triggered',
        severity: 'warning' as const,
        title: 'Live Extension Break Event',
        message: '25m reached',
        occurred_at: '2026-12-18T10:06:00Z',
        acknowledged_at: null,
      };
      stream.emit({
        type: 'alert.created',
        group_id: 'grp_admin',
        timestamp: '2026-12-18T10:06:00Z',
        payload: liveAlert,
      });
      stream.emit({
        type: 'alert.created',
        group_id: 'grp_admin',
        timestamp: '2026-12-18T10:06:00Z',
        payload: liveAlert,
      });
      stream.emit({
        type: 'extension.event',
        group_id: 'grp_admin',
        timestamp: '2026-12-18T10:06:00Z',
        payload: {
          event_id: 'ext_1',
          device_id: 'dev_1',
          module_id: 'focus_break',
          event_type: 'break_triggered',
          severity: 'warning',
          title: 'Live Extension Break Event',
          occurred_at: '2026-12-18T10:06:00Z',
        },
      });
    });

    // Strictly ONE row rendered despite duplicate alert.created + extension.event
    expect(await screen.findAllByText('Live Extension Break Event')).toHaveLength(1);

    // Filter by CRITICAL only
    await user.click(screen.getByRole('button', { name: 'CRITICAL' }));
    expect(screen.getByText('Own Group Device Killed')).toBeInTheDocument();
    expect(screen.queryByText('Live Extension Break Event')).not.toBeInTheDocument();
  });
});
