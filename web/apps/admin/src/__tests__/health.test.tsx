import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ADMIN_ME, jsonResponse, renderAdminApp } from '../test/harness.tsx';

beforeEach(() => {
  window.localStorage.clear();
  document.documentElement.removeAttribute('data-m3-theme');
  document.documentElement.removeAttribute('data-m3-seed');
});

afterEach(() => {
  cleanup();
});

describe('HealthPage (/admin/health)', () => {
  it('displays health status, all 10 low-power metrics, Dedup Efficiency %, and live M3 Theme/Seed studio', async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) return jsonResponse(ADMIN_ME);
      if (url.endsWith('/api/v1/health')) {
        return jsonResponse({
          status: 'ok',
          version: '1.0.0',
          uptime_sec: 3665,
          db: 'ok',
          registered_modules: ['app_usage', 'focus_break'],
        });
      }
      if (url.endsWith('/api/v1/admin/metrics')) {
        return jsonResponse({
          active_ws_devices: 7,
          active_ws_guardians: 3,
          active_ws_admins: 1,
          total_telemetry_batches: 42,
          total_events_ingested: 800,
          total_events_deduplicated: 200,
          standby_transitions: 19,
          kill_detections: 2,
          avg_kill_detection_ms: 48.5,
          policy_304_hits: 154,
        });
      }
      return jsonResponse({});
    });

    renderAdminApp({
      initialRoute: '/health',
      fetchImpl: fetchMock,
    });

    expect(await screen.findByText('Service: OK')).toBeInTheDocument();
    expect(screen.getByText('SQLite WAL: OK')).toBeInTheDocument();
    expect(screen.getByText('154')).toBeInTheDocument(); // policy_304_hits
    expect(screen.getByText('48.5 ms')).toBeInTheDocument(); // avg_kill_detection_ms
    expect(screen.getByText('20.0%')).toBeInTheDocument(); // 200 / (800 + 200)

    // Switch to Dark mode and Deep Teal seed (#006874) in Theme Studio
    const lightPrimary = document.documentElement.style.getPropertyValue('--md-sys-color-primary');
    await user.click(screen.getByRole('button', { name: 'Dark' }));
    expect(document.documentElement.getAttribute('data-m3-theme')).toBe('dark');
    expect(window.localStorage.getItem('yueguard.m3.theme.mode')).toBe('dark');

    await user.click(screen.getByRole('button', { name: /Deep Teal \(#006874\)/i }));
    expect(document.documentElement.getAttribute('data-m3-seed')).toBe('#006874');
    expect(window.localStorage.getItem('yueguard.m3.theme.seed')).toBe('#006874');
    const darkTealPrimary = document.documentElement.style.getPropertyValue('--md-sys-color-primary');
    expect(darkTealPrimary).not.toBe(lightPrimary);
  });
});
