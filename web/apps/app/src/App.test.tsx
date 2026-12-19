import React from 'react';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  GuardianRealtimeClient,
  GuardianSseClient,
  LocalStorageTokenStorage,
  YueGuardApiClient,
  type EventSourceConstructor,
  type WebSocketConstructor,
} from '@yueguard/api-client';
import { M3SnackbarProvider, M3ThemeProvider } from '@yueguard/m3';
import {
  ADMIN_TOKEN_STORAGE_KEY,
  APP_ROLE_STORAGE_KEY,
  DEFAULT_TOKEN_STORAGE_KEY,
  GUARDED_STATE_STORAGE_KEY,
  GUARDIAN_TOKEN_STORAGE_KEY,
} from './api/clients.ts';
import { resolveAppBasename } from './App.tsx';
import { AppAuthProvider } from './context/AppAuthContext.tsx';
import {
  GuardianRealtimeProvider,
  useGuardianRealtime,
} from './context/GuardianRealtimeContext.tsx';
import {
  REDEEMED_CODES_STORAGE_KEY,
  computeOfflineUnlockCodeForSlot,
  offlineUnlockSlot,
} from './guarded/offlineUnlock.ts';
import { FakeGuardianStream, jsonResponse, renderUnifiedApp } from './test/harness.tsx';

const TEST_OFFLINE_SECRET =
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

const SAMPLE_USER = {
  id: 'usr_1',
  email: 'parent@example.com',
  display_name: 'Parent Owner',
  role: 'OWNER',
  is_admin: true,
};

const SAMPLE_GROUP = {
  id: 'grp_1',
  name: 'Family Guard',
  has_protection_pin: true,
  pin_updated_at: '2026-12-18T10:00:00Z',
};

const SAMPLE_DEVICE = {
  id: 'dev_kid_1',
  group_id: 'grp_1',
  name: 'Kid Tablet',
  device_name: 'Kid Tablet',
  platform: 'web',
  app_version: '1.0.0',
  presence_state: 'ACTIVE',
  policy_version: 2,
  capabilities: ['core.presence.v1', 'app_usage.recording.v1'],
  permissions: { usage_stats: true, overlay: true, accessibility: true },
  last_seen_at: '2026-12-18T11:55:00Z',
  standby_since: null,
  resume_at: null,
  created_at: '2026-12-18T08:00:00Z',
};

const SAMPLE_POLICY_BUNDLE = {
  device_id: 'dev_kid_1',
  policy_version: 2,
  policy_hash: '"sha256-v2"',
  updated_at: '2026-12-18T11:55:00Z',
  rules: [
    {
      id: 'rule_block_game',
      rule_id: 'rule_block_game',
      module_id: 'app_usage',
      rule_type: 'blocklist',
      schema_version: 1,
      enabled: true,
      priority: 100,
      payload: {
        target: { type: 'packages', packages: ['com.demo.game'] },
        action: 'hard_block',
        label: 'Homework time',
      },
    },
    {
      id: 'rule_soft_video',
      rule_id: 'rule_soft_video',
      module_id: 'app_usage',
      rule_type: 'blocklist',
      schema_version: 1,
      enabled: true,
      priority: 100,
      payload: {
        target: { type: 'packages', packages: ['com.demo.video'] },
        action: 'soft_block',
        label: 'Soft video cap',
      },
    },
  ],
  active_grants: [],
  extension_configs: {},
};

const SAMPLE_MODULES = [
  {
    id: 'app_usage',
    name: 'App Usage Control',
    version: '1.0.0',
    description: 'Built-in app usage module',
    enabled: true,
    builtin: true,
    capabilities: ['app_usage.recording.v1'],
    config_schema: {
      type: 'object',
      properties: {
        default_unlock_ttl_sec: { type: 'integer', minimum: 60, maximum: 86400, default: 900 },
        track_system_apps: { type: 'boolean', default: false },
      },
      additionalProperties: false,
    },
    event_types: ['usage_session_recorded'],
  },
  {
    id: 'focus_break',
    name: 'Focus Break Reminder',
    version: '1.0.0',
    description: 'Dynamic extension proof module',
    enabled: true,
    builtin: false,
    capabilities: ['focus_break.v1'],
    config_schema: {
      type: 'object',
      properties: {
        interval_minutes: {
          type: 'integer',
          title: 'Break Interval (minutes)',
          minimum: 5,
          maximum: 120,
          default: 25,
        },
        strict_mode: {
          type: 'boolean',
          title: 'Strict Reminder',
          default: true,
        },
      },
      required: ['interval_minutes'],
      additionalProperties: false,
    },
    event_types: ['break_triggered'],
  },
];

describe('Surface A — Unified Guardian + Guarded M3 App Integration', () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  it('resolves BrowserRouter basename cleanly for both / and /app/*', () => {
    expect(resolveAppBasename('/')).toBeUndefined();
    expect(resolveAppBasename('/auth')).toBeUndefined();
    expect(resolveAppBasename('/app')).toBe('/app');
    expect(resolveAppBasename('/app/')).toBe('/app');
    expect(resolveAppBasename('/app/guardian/devices')).toBe('/app');
  });

  it('purges Guardian JWT credentials from localStorage synchronously when entering Guarded Mode', async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({ user: SAMPLE_USER, group: SAMPLE_GROUP });
      }
      return jsonResponse({});
    });

    renderUnifiedApp({
      initialRoute: '/mode-select',
      guardianFetch: fetchMock,
      seedGuardianTokens: true,
    });

    expect(window.localStorage.getItem(GUARDIAN_TOKEN_STORAGE_KEY)).toContain('guardian-access-jwt');
    const guardedBtn = await screen.findByRole('button', { name: /Enter Guarded Mode/i });
    await user.click(guardedBtn);

    await screen.findByText(/Pair This Guarded Device/i);
    // Strict F12 credential isolation guarantee
    expect(window.localStorage.getItem(GUARDIAN_TOKEN_STORAGE_KEY)).toBeNull();
    expect(window.localStorage.getItem(APP_ROLE_STORAGE_KEY)).toBe('guarded');
  });

  it('renders Guardian Fleet, generates Pairing QR SVG, handles live WS alert & unlock approval', async () => {
    const user = userEvent.setup();
    let decidedUnlockPayload: Record<string, unknown> | null = null;
    let ackedAlertId: string | null = null;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({ user: SAMPLE_USER, group: SAMPLE_GROUP });
      }
      if (url.endsWith('/api/v1/groups/grp_1/devices')) {
        return jsonResponse({ devices: [SAMPLE_DEVICE] });
      }
      if (url.includes('/api/v1/groups/grp_1/alerts')) {
        return jsonResponse({ alerts: [], unacknowledged_count: 0 });
      }
      if (url.includes('/api/v1/modules/app_usage/groups/grp_1/unlock-requests')) {
        return jsonResponse({ unlock_requests: [] });
      }
      if (url.endsWith('/api/v1/groups/grp_1/pairing-tokens') && method === 'POST') {
        return jsonResponse(
          {
            id: 'ptk_1',
            code: 'YUE-K4M9-PQ',
            qr_uri: 'yueguard://pair?code=YUE-K4M9-PQ&server=http%3A%2F%2F127.0.0.1%3A8080',
            expires_at: new Date(Date.now() + 600_000).toISOString(),
          },
          201,
        );
      }
      if (url.endsWith('/api/v1/alerts/alt_kill_1/ack') && method === 'POST') {
        ackedAlertId = 'alt_kill_1';
        return jsonResponse({
          id: 'alt_kill_1',
          alert_id: 'alt_kill_1',
          group_id: 'grp_1',
          device_id: 'dev_kid_1',
          module_id: 'core',
          alert_type: 'device.interrupted_killed',
          severity: 'critical',
          title: 'Device Killed',
          message: 'Kid Tablet terminated unexpectedly',
          occurred_at: '2026-12-18T12:00:00Z',
          acknowledged_at: '2026-12-18T12:01:00Z',
        });
      }
      if (url.endsWith('/api/v1/modules/app_usage/unlock-requests/req_1/decision') && method === 'POST') {
        decidedUnlockPayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonResponse({
          unlock_request: {
            id: 'req_1',
            device_id: 'dev_kid_1',
            package_id: 'com.demo.game',
            requested_sec: 900,
            granted_sec: 900,
            status: 'approved',
            created_at: '2026-12-18T12:00:00Z',
          },
          grant: null,
          policy_version: 3,
        });
      }
      return jsonResponse({});
    });

    const { guardianStreams } = renderUnifiedApp({
      initialRoute: '/guardian/devices',
      guardianFetch: fetchMock,
      seedGuardianTokens: true,
    });

    await screen.findByText('Kid Tablet');

    // Open Pairing Dialog and verify real inline QR SVG + pairing code
    const pairButtons = screen.getAllByRole('button', { name: /Pair Device/i });
    await user.click(pairButtons[0]!);
    expect(await screen.findByTestId('pairing-code-value')).toHaveTextContent('YUE-K4M9-PQ');
    const qrSvg = screen.getByRole('img', { name: /Device pairing QR code/i });
    expect(qrSvg.tagName.toLowerCase()).toBe('svg');
    expect(qrSvg.querySelector('path')?.getAttribute('d')).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Done' }));

    // Emit live critical kill alert & extra-time unlock request over Guardian WS stream
    const stream = guardianStreams[0];
    expect(stream).toBeDefined();
    act(() => {
      stream?.emit({
        type: 'alert.created',
        group_id: 'grp_1',
        timestamp: '2026-12-18T12:00:00Z',
        payload: {
          id: 'alt_kill_1',
          alert_id: 'alt_kill_1',
          group_id: 'grp_1',
          device_id: 'dev_kid_1',
          module_id: 'core',
          alert_type: 'device.interrupted_killed',
          severity: 'critical',
          title: 'Device Killed',
          message: 'Kid Tablet terminated unexpectedly',
          occurred_at: '2026-12-18T12:00:00Z',
          acknowledged_at: null,
        },
      });
      stream?.emit({
        type: 'unlock_request.created',
        group_id: 'grp_1',
        timestamp: '2026-12-18T12:00:05Z',
        payload: {
          unlock_request: {
            id: 'req_1',
            device_id: 'dev_kid_1',
            package_id: 'com.demo.game',
            requested_sec: 900,
            reason: 'Finish math level',
            status: 'pending',
            created_at: '2026-12-18T12:00:05Z',
          },
        },
      });
    });

    // Navigate to Alerts tab via navigation rail
    await user.click(screen.getByRole('button', { name: /Alerts/i }));
    expect(await screen.findByText('Device Killed')).toBeInTheDocument();
    expect(screen.getByText(/Finish math level/i)).toBeInTheDocument();

    // Approve unlock request inline & acknowledge alert
    await user.click(screen.getByRole('button', { name: 'Approve' }));
    await waitFor(() => expect(decidedUnlockPayload).toMatchObject({ decision: 'approve', granted_sec: 900 }));

    await user.click(screen.getByRole('button', { name: 'Acknowledge' }));
    await waitFor(() => expect(ackedAlertId).toBe('alt_kill_1'));
  });

  it('renders Device Detail 4 tabs including dynamic Extension Module M3SchemaForm save', async () => {
    const user = userEvent.setup();
    let savedExtensionConfig: Record<string, unknown> | null = null;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({ user: SAMPLE_USER, group: SAMPLE_GROUP });
      }
      if (url.endsWith('/api/v1/groups/grp_1/devices')) {
        return jsonResponse({ devices: [SAMPLE_DEVICE] });
      }
      if (url.includes('/api/v1/groups/grp_1/alerts')) {
        return jsonResponse({ alerts: [], unacknowledged_count: 0 });
      }
      if (url.includes('/api/v1/modules/app_usage/groups/grp_1/unlock-requests')) {
        return jsonResponse({ unlock_requests: [] });
      }
      if (url.endsWith('/api/v1/devices/dev_kid_1')) {
        return jsonResponse({
          ...SAMPLE_DEVICE,
          timezone_offset_min: 480,
          active_conn_id: 'conn_1',
          last_state_change_at: '2026-12-18T11:55:00Z',
          last_exit_info: null,
          policy_hash: '"sha256-v2"',
          last_synced_version: 2,
          last_synced_at: '2026-12-18T11:55:00Z',
          interruption_count: 0,
          revoked_at: null,
        });
      }
      if (url.endsWith('/api/v1/devices/dev_kid_1/policy')) {
        return jsonResponse(SAMPLE_POLICY_BUNDLE, 200, { ETag: '"sha256-v2"' });
      }
      if (url.includes('/api/v1/devices/dev_kid_1/interruptions')) {
        return jsonResponse({ interruptions: [] });
      }
      if (url.endsWith('/api/v1/modules')) {
        return jsonResponse({ modules: SAMPLE_MODULES });
      }
      if (url.includes('/api/v1/modules/app_usage/devices/dev_kid_1/summary')) {
        return jsonResponse({
          period: 'daily',
          date: '2026-12-18',
          total_duration_ms: 1800000,
          prior_period_duration_ms: 1200000,
          delta_ms: 600000,
          hourly_ms: Array.from({ length: 24 }, (_, i) => (i === 10 ? 1800000 : 0)),
          daily_breakdown: [],
          by_app: [
            {
              package_id: 'com.demo.game',
              display_name: 'Space Quest',
              category: 'games',
              duration_ms: 1800000,
              launch_count: 3,
              daily_limit_sec: 3600,
              utilization_pct: 50,
            },
          ],
          by_category: [{ category: 'games', duration_ms: 1800000, share_pct: 100 }],
        });
      }
      if (url.includes('/api/v1/modules/app_usage/devices/dev_kid_1/timeline')) {
        return jsonResponse({ items: [], next_cursor: '' });
      }
      if (url.endsWith('/api/v1/devices/dev_kid_1/extensions/focus_break/config') && method === 'PUT') {
        savedExtensionConfig = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return jsonResponse({ policy_version: 3, config: savedExtensionConfig['config'] });
      }
      return jsonResponse({});
    });

    renderUnifiedApp({
      initialRoute: '/guardian/devices/dev_kid_1',
      guardianFetch: fetchMock,
      seedGuardianTokens: true,
    });

    // Tab 1: Usage Analytics
    expect(await screen.findByText('Space Quest')).toBeInTheDocument();

    // Switch to Tab 4: Extension Modules -> Dynamic Focus Break M3SchemaForm
    await user.click(screen.getByRole('tab', { name: /Extension Modules/i }));
    const focusHeading = await screen.findByText('Focus Break Reminder');
    const focusCard = focusHeading.closest('[data-module-id="focus_break"]') as HTMLElement | null;
    expect(focusCard).not.toBeNull();

    await user.click(within(focusCard!).getByRole('button', { name: /^Save Module Config$/i }));
    await waitFor(() =>
      expect(savedExtensionConfig).toMatchObject({
        config: { interval_minutes: 25, strict_mode: true },
      }),
    );
  });

  it('enforces Standby 0-network NetworkGate ordering, offline 8-digit HMAC unlock (0 fetch), and PIN 401/429 lockout in Guarded Mode', async () => {
    const user = userEvent.setup();
    let httpCallsDuringStandby = 0;
    let inStandbyAudit = false;
    let pinCallCount = 0;

    const guardedFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (inStandbyAudit) {
        httpCallsDuringStandby += 1;
      }
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.endsWith('/api/v1/devices/pair') && method === 'POST') {
        return jsonResponse(
          {
            device: { ...SAMPLE_DEVICE, presence_state: 'UNPAIRED' },
            device_token: 'ygd_test_token',
            offline_unlock_secret: TEST_OFFLINE_SECRET,
            policy_bundle: SAMPLE_POLICY_BUNDLE,
          },
          201,
        );
      }
      if (url.endsWith('/api/v1/modules/app_usage/devices/dev_kid_1/apps') && method === 'PUT') {
        return jsonResponse({ synced: 5 });
      }
      if (url.endsWith('/api/v1/modules/app_usage/devices/dev_kid_1/apps') && method === 'GET') {
        return jsonResponse({ apps: [], app_groups: [] });
      }
      if (url.endsWith('/api/v1/devices/dev_kid_1/verify-pin') && method === 'POST') {
        pinCallCount += 1;
        if (pinCallCount === 1) {
          return jsonResponse(
            {
              error: { code: 'INVALID_PIN', message: 'invalid Guardian protection PIN' },
              attempts_remaining: 2,
            },
            401,
          );
        }
        return jsonResponse(
          {
            error: { code: 'PIN_LOCKED', message: 'too many failed PIN attempts' },
            retry_after_sec: 30,
            attempts_remaining: 0,
          },
          429,
        );
      }
      return jsonResponse({});
    });

    const { deviceSockets } = renderUnifiedApp({
      initialRoute: '/guarded/pair',
      guardianFetch: guardedFetch,
      guardedFetch,
    });

    // Pair using a yueguard://pair URI
    await user.type(
      screen.getByLabelText(/Pairing Code or QR URI/i),
      'yueguard://pair?code=YUE-K4M9-PQ&server=http%3A%2F%2F127.0.0.1%3A8080',
    );
    await user.click(screen.getByRole('button', { name: /Pair & Activate Guard/i }));

    await screen.findByText(/Low-Power NetworkGate Telemetry/i);
    const ws = deviceSockets[0];
    expect(ws).toBeDefined();
    // Verify DeviceWs sent hello on open
    expect(ws?.sentMessages.some((m) => m['type'] === 'hello')).toBe(true);

    // Enter Standby -> MUST send state_transition(STANDBY), receive standby_ack, then quiesceForStandby()
    await user.click(screen.getByRole('button', { name: /Enter Standby \(0-Network\)/i }));
    await waitFor(() =>
      expect(screen.getByTestId('network-gate-state')).toHaveTextContent('STANDBY_SILENT'),
    );
    expect(ws?.sentMessages.some((m) => m['type'] === 'state_transition' && m['to_state'] === 'STANDBY')).toBe(true);
    expect(ws?.quiesced).toBe(true);

    // Begin strict 0-network Standby audit
    inStandbyAudit = true;

    // Attempt flush while STANDBY_SILENT -> synchronously blocked, increments counter, 0 HTTP calls!
    await user.click(screen.getByRole('button', { name: /Verify Standby 0-Net Block/i }));
    await waitFor(() => expect(screen.getByTestId('standby-blocked-count')).toHaveTextContent('1'));
    expect(httpCallsDuringStandby).toBe(0);

    // Launch blocked app (`com.demo.game`) locally during Standby -> triggers Limit Reached Shield
    await user.click(screen.getByRole('button', { name: /Launch \/ Switch App/i }));
    expect(await screen.findByText(/Time Limit Reached/i)).toBeInTheDocument();

    // Compute genuine current-slot 8-digit offline HMAC code and redeem it with ZERO network calls!
    const nowSlot = offlineUnlockSlot(Date.now());
    const validCode = await computeOfflineUnlockCodeForSlot(
      TEST_OFFLINE_SECRET,
      'dev_kid_1',
      15,
      nowSlot,
    );
    await user.type(screen.getByLabelText(/8-Digit Offline Code/i), validCode);
    await user.click(screen.getByRole('button', { name: /Unlock Offline/i }));

    // Shield lifts immediately with 0 HTTP calls during Standby!
    await waitFor(() => expect(screen.queryByText(/Time Limit Reached/i)).not.toBeInTheDocument());
    expect(httpCallsDuringStandby).toBe(0);
    expect(window.localStorage.getItem(REDEEMED_CODES_STORAGE_KEY)).toContain(validCode);

    // Wake from Standby and test PIN lockout in Guarded Settings
    inStandbyAudit = false;
    await user.click(screen.getByRole('button', { name: /Wake From Standby/i }));
    await waitFor(() =>
      expect(screen.getByTestId('network-gate-state')).toHaveTextContent('ACTIVE_ONLINE'),
    );

    await user.click(screen.getByRole('button', { name: /^Settings$/i }));
    await user.click(screen.getByRole('button', { name: /Switch to Guardian Mode/i }));

    // 1st wrong PIN -> 401 INVALID_PIN showing 2 attempts remaining
    await user.type(screen.getByLabelText(/Guardian Protection PIN/i), '9999');
    await user.click(screen.getByRole('button', { name: /Verify & Switch/i }));
    expect(await screen.findByText(/2 attempts remaining/i)).toBeInTheDocument();

    // 2nd mock call -> 429 PIN_LOCKED showing live lockout countdown
    await user.click(screen.getByRole('button', { name: /Verify & Switch/i }));
    expect(await screen.findByText(/PIN Verification Locked/i)).toBeInTheDocument();
    expect(screen.getByText(/Try again in 30s/i)).toBeInTheDocument();

    expect(window.localStorage.getItem(GUARDED_STATE_STORAGE_KEY)).toContain('dev_kid_1');
  });

  it('allows SOFT_BLOCK bypass emitting soft_block_bypassed telemetry and supports Guardian Settings PIN + zero-bounce Sign Out', async () => {
    const user = userEvent.setup();
    let pinSaved: string | null = null;
    let logoutCalled = false;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({ user: SAMPLE_USER, group: SAMPLE_GROUP });
      }
      if (url.endsWith('/api/v1/groups/grp_1')) {
        return jsonResponse({
          ...SAMPLE_GROUP,
          members: [
            {
              user_id: 'usr_1',
              email: 'parent@example.com',
              display_name: 'Parent Owner',
              role: 'OWNER',
              joined_at: '2026-12-18T08:00:00Z',
            },
          ],
        });
      }
      if (url.endsWith('/api/v1/groups/grp_1/devices')) {
        return jsonResponse({ devices: [SAMPLE_DEVICE] });
      }
      if (url.includes('/api/v1/groups/grp_1/alerts')) {
        return jsonResponse({ alerts: [], unacknowledged_count: 0 });
      }
      if (url.includes('/api/v1/modules/app_usage/groups/grp_1/unlock-requests')) {
        return jsonResponse({ unlock_requests: [] });
      }
      if (url.endsWith('/api/v1/groups/grp_1/protection-pin') && method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { pin: string };
        pinSaved = body.pin;
        return jsonResponse({
          has_protection_pin: true,
          pin_updated_at: '2026-12-18T12:30:00Z',
        });
      }
      if (url.endsWith('/api/v1/auth/logout') && method === 'POST') {
        logoutCalled = true;
        return new Response(null, { status: 204 });
      }
      return jsonResponse({});
    });

    const { unmount } = renderUnifiedApp({
      initialRoute: '/guardian/settings',
      guardianFetch: fetchMock,
      seedGuardianTokens: true,
    });

    // Save Protection PIN
    await screen.findByText(/Guardian Protection PIN/i);
    await user.type(screen.getByLabelText(/New Protection PIN/i), '654321');
    await user.type(screen.getByLabelText(/Confirm PIN/i), '654321');
    await user.click(screen.getByRole('button', { name: /Update PIN/i }));
    await waitFor(() => expect(pinSaved).toBe('654321'));

    // Admin Console link visible for is_admin === true
    const adminLink = screen.getByRole('link', { name: /Open Backend Admin Console/i });
    expect(adminLink).toHaveAttribute('href', '/admin');

    // Zero-bounce Sign Out purges token synchronously
    await user.click(screen.getByRole('button', { name: /Sign Out/i }));
    await screen.findByText(/Unified Guardian & Guarded App/i);
    expect(window.localStorage.getItem(GUARDIAN_TOKEN_STORAGE_KEY)).toBeNull();
    await waitFor(() => expect(logoutCalled).toBe(true));

    unmount();

    // Now test Guarded SOFT_BLOCK bypass emitting soft_block_bypassed over DeviceWs
    window.localStorage.setItem(
      GUARDED_STATE_STORAGE_KEY,
      JSON.stringify({
        deviceId: 'dev_kid_1',
        deviceName: 'Kid Tablet',
        platform: 'web',
        deviceToken: 'ygd_tok',
        offlineUnlockSecret: TEST_OFFLINE_SECRET,
        policyBundle: SAMPLE_POLICY_BUNDLE,
        policyEtag: '"sha256-v2"',
        appGroups: [],
        installedApps: [
          { package_id: 'com.demo.video', display_name: 'TubeStream', category: 'video', is_system_app: false, version_name: '1.0' },
        ],
        usageDate: new Date().toISOString().slice(0, 10),
        dailyUsedByAppSec: {},
        cooldownUntilByRuleMs: {},
        firedWarnings: {},
        outbox: [],
        localGrants: [],
        permissions: { usage_stats: true, overlay: true, accessibility: true },
      }),
    );

    const { deviceSockets } = renderUnifiedApp({
      initialRoute: '/guarded/status',
      guardianFetch: vi.fn(async () => jsonResponse({})),
      guardedFetch: vi.fn(async () => jsonResponse({ synced: 1, apps: [], app_groups: [] })),
    });

    await screen.findByText(/Foreground App Simulator/i);
    await user.click(screen.getByRole('button', { name: /Launch \/ Switch App/i }));
    expect(await screen.findByText(/Time Limit Reached/i)).toBeInTheDocument();

    // Soft-block bypass button present and emits urgent soft_block_bypassed
    await user.click(screen.getByRole('button', { name: /Continue Anyway \(Notifies Guardian\)/i }));
    await waitFor(() => expect(screen.queryByText(/Time Limit Reached/i)).not.toBeInTheDocument());

    const ws = deviceSockets[0];
    const hasBypass = ws?.sentMessages.some(
      (m) =>
        m['type'] === 'telemetry_batch' &&
        Array.isArray(m['events']) &&
        (m['events'] as Array<{ event_type: string }>).some(
          (ev) => ev.event_type === 'soft_block_bypassed',
        ),
    );
    expect(hasBypass).toBe(true);
  });

  it('[HIGH-1 / C2-D1] automatically falls back from real GuardianRealtimeClient WS (1006) to SSE without concurrency and delivers live alerts', async () => {
    const wsInstances: Array<{ url: string; closed: boolean }> = [];
    const sseInstances: Array<{
      url: string;
      closed: boolean;
      readyState: number;
      onopen: ((ev: Event) => void) | null;
      onerror: ((ev: Event) => void) | null;
      onmessage: ((ev: MessageEvent) => void) | null;
      listeners: Map<string, Set<EventListener>>;
      dispatchNamed: (type: string, data: unknown) => void;
    }> = [];

    // Failing WebSocketImpl closing with 1006 immediately on every connect attempt (real ReconnectingWebSocket behavior).
    class FailingWebSocket {
      static readonly CONNECTING = 0;
      static readonly OPEN = 1;
      static readonly CLOSING = 2;
      static readonly CLOSED = 3;
      readyState = 0;
      url: string;
      onopen: ((ev: Event) => void) | null = null;
      onmessage: ((ev: MessageEvent) => void) | null = null;
      onerror: ((ev: Event) => void) | null = null;
      onclose: ((ev: CloseEvent) => void) | null = null;
      private readonly record: { url: string; closed: boolean };

      constructor(url: string) {
        this.url = url;
        this.record = { url, closed: false };
        wsInstances.push(this.record);
        queueMicrotask(() => {
          if (this.record.closed) return;
          this.readyState = 3;
          this.onerror?.(new Event('error'));
          this.onclose?.({ code: 1006, reason: 'proxy_blocked' } as CloseEvent);
        });
      }

      send(): void {
        // never opens
      }

      close(): void {
        this.record.closed = true;
        this.readyState = 3;
      }
    }

    class TestEventSource {
      static readonly CONNECTING = 0;
      static readonly OPEN = 1;
      static readonly CLOSED = 2;
      url: string;
      readyState = 0;
      closed = false;
      onopen: ((ev: Event) => void) | null = null;
      onerror: ((ev: Event) => void) | null = null;
      onmessage: ((ev: MessageEvent) => void) | null = null;
      listeners = new Map<string, Set<EventListener>>();

      constructor(url: string) {
        this.url = url;
        sseInstances.push(this);
        queueMicrotask(() => {
          if (this.closed) return;
          this.readyState = 1;
          this.onopen?.(new Event('open'));
        });
      }

      addEventListener(type: string, listener: EventListener): void {
        let set = this.listeners.get(type);
        if (!set) {
          set = new Set();
          this.listeners.set(type, set);
        }
        set.add(listener);
      }

      removeEventListener(type: string, listener: EventListener): void {
        this.listeners.get(type)?.delete(listener);
      }

      dispatchNamed(type: string, data: unknown): void {
        const ev = new MessageEvent(type, { data: JSON.stringify(data) });
        for (const fn of this.listeners.get(type) ?? []) {
          fn(ev);
        }
      }

      close(): void {
        this.closed = true;
        this.readyState = 2;
      }
    }

    const prevEventSource = globalThis.EventSource;
    (globalThis as unknown as { EventSource: unknown }).EventSource = TestEventSource;

    const createdClients: Array<{ transport: 'ws' | 'sse'; client: GuardianRealtimeClient | GuardianSseClient }> = [];

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({ user: SAMPLE_USER, group: SAMPLE_GROUP });
      }
      if (url.endsWith('/api/v1/groups/grp_1/devices')) {
        return jsonResponse({ devices: [SAMPLE_DEVICE] });
      }
      if (url.includes('/api/v1/groups/grp_1/alerts')) {
        return jsonResponse({ alerts: [], unacknowledged_count: 0 });
      }
      if (url.includes('/api/v1/modules/app_usage/groups/grp_1/unlock-requests')) {
        return jsonResponse({ unlock_requests: [] });
      }
      return jsonResponse({});
    });

    try {
      renderUnifiedApp({
        initialRoute: '/guardian/devices',
        guardianFetch: fetchMock,
        seedGuardianTokens: true,
        createGuardianStream: (opts) => {
          if (opts.transport === 'sse') {
            const sse = new GuardianSseClient({
              baseUrl: opts.baseUrl,
              groupId: opts.groupId,
              getToken: opts.getToken,
              EventSourceImpl: TestEventSource as unknown as EventSourceConstructor,
            });
            createdClients.push({ transport: 'sse', client: sse });
            return sse;
          }
          const ws = new GuardianRealtimeClient({
            baseUrl: opts.baseUrl,
            groupId: opts.groupId,
            getToken: opts.getToken,
            WebSocketImpl: FailingWebSocket as unknown as WebSocketConstructor,
            baseDelayMs: 200,
          });
          createdClients.push({ transport: 'ws', client: ws });
          return ws;
        },
      });

      await screen.findByText('Kid Tablet');

      // Wait for real GuardianRealtimeClient -> bounded fallback timer -> real GuardianSseClient!
      await waitFor(
        () => {
          expect(sseInstances.length).toBe(1);
          expect(screen.getByText('SSE Live')).toBeInTheDocument();
        },
        { timeout: 3500 },
      );

      // Verify WS client was cleanly disconnected BEFORE SSE opened (zero concurrency).
      const wsClientEntry = createdClients.find((c) => c.transport === 'ws');
      expect(wsClientEntry?.client.getStatus()).toBe('closed');
      expect(wsInstances.length).toBeGreaterThanOrEqual(1);
      const wsCountAtFallback = wsInstances.length;

      // Deliver a live alert over the SSE EventSource and verify live UI delivery!
      act(() => {
        sseInstances[0]!.dispatchNamed('alert.created', {
          type: 'alert.created',
          group_id: 'grp_1',
          timestamp: '2026-12-18T12:15:00Z',
          payload: {
            id: 'alt_sse_live_1',
            alert_id: 'alt_sse_live_1',
            group_id: 'grp_1',
            device_id: 'dev_kid_1',
            module_id: 'core',
            alert_type: 'device.interrupted_killed',
            severity: 'critical',
            title: 'SSE Live Fallback Alert',
            message: 'Delivered automatically over SSE',
            occurred_at: '2026-12-18T12:15:00Z',
            acknowledged_at: null,
          },
        });
      });

      expect(await screen.findByText(/SSE Live Fallback Alert/i)).toBeInTheDocument();
      // Confirm no background WS retries occurred after switching to SSE.
      await new Promise((r) => setTimeout(r, 300));
      expect(wsInstances.length).toBe(wsCountAtFallback);
    } finally {
      (globalThis as unknown as { EventSource: unknown }).EventSource = prevEventSource;
    }
  });

  it('[HIGH-2 / M4-P1-NB-1] adjusts alert and unlock badge counts by exact +1/-1 under React.StrictMode without duplicate fleet fetches', async () => {
    let fleetFetchCount = 0;
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({ user: SAMPLE_USER, group: SAMPLE_GROUP });
      }
      if (url.endsWith('/api/v1/groups/grp_1/devices')) {
        fleetFetchCount += 1;
        return jsonResponse({ devices: [SAMPLE_DEVICE] });
      }
      if (url.includes('/api/v1/groups/grp_1/alerts')) {
        return jsonResponse({ alerts: [], unacknowledged_count: 0 });
      }
      if (url.includes('/api/v1/modules/app_usage/groups/grp_1/unlock-requests')) {
        return jsonResponse({ unlock_requests: [] });
      }
      return jsonResponse({});
    });

    const storage = new LocalStorageTokenStorage(GUARDIAN_TOKEN_STORAGE_KEY);
    storage.setTokens({ accessToken: 'guardian-access-jwt', refreshToken: 'guardian-refresh-jwt' });
    const client = new YueGuardApiClient({
      baseUrl: 'http://127.0.0.1:8080',
      tokenStorage: storage,
      fetchImpl: fetchMock,
    });

    const streams: FakeGuardianStream[] = [];

    function CounterProbe() {
      const { unacknowledgedCount, pendingUnlockCount, devices } = useGuardianRealtime();
      return (
        <div>
          <span data-testid="strict-unack">{unacknowledgedCount}</span>
          <span data-testid="strict-pending">{pendingUnlockCount}</span>
          <span data-testid="strict-devices">{devices.length}</span>
        </div>
      );
    }

    render(
      <React.StrictMode>
        <M3ThemeProvider defaultMode="light">
          <M3SnackbarProvider>
            <MemoryRouter initialEntries={['/guardian/devices']}>
              <AppAuthProvider client={client}>
                <GuardianRealtimeProvider
                  createStream={() => {
                    const s = new FakeGuardianStream();
                    streams.push(s);
                    return s;
                  }}
                >
                  <CounterProbe />
                </GuardianRealtimeProvider>
              </AppAuthProvider>
            </MemoryRouter>
          </M3SnackbarProvider>
        </M3ThemeProvider>
      </React.StrictMode>,
    );

    await waitFor(() => expect(screen.getByTestId('strict-devices')).toHaveTextContent('1'));
    const activeStream = streams[streams.length - 1]!;
    const initialFleetFetches = fleetFetchCount;

    // 1. alert.created -> exact +1 (NOT +2 under React.StrictMode)
    act(() => {
      activeStream.emit({
        type: 'alert.created',
        group_id: 'grp_1',
        timestamp: '2026-12-18T12:20:00Z',
        payload: {
          id: 'alt_strict_1',
          alert_id: 'alt_strict_1',
          group_id: 'grp_1',
          device_id: 'dev_kid_1',
          module_id: 'core',
          alert_type: 'device.interrupted_killed',
          severity: 'critical',
          title: 'Strict Alert',
          message: 'Exact count test',
          occurred_at: '2026-12-18T12:20:00Z',
          acknowledged_at: null,
        },
      });
    });
    expect(screen.getByTestId('strict-unack')).toHaveTextContent('1');

    // 2. alert.acknowledged -> exact -1 (back to 0)
    act(() => {
      activeStream.emit({
        type: 'alert.acknowledged',
        group_id: 'grp_1',
        timestamp: '2026-12-18T12:20:10Z',
        payload: {
          group_id: 'grp_1',
          alert_id: 'alt_strict_1',
          acknowledged_at: '2026-12-18T12:20:10Z',
          acknowledged_by: 'usr_1',
        },
      });
    });
    expect(screen.getByTestId('strict-unack')).toHaveTextContent('0');

    // 3. unlock_request.created -> exact +1 (NOT +2 under React.StrictMode)
    act(() => {
      activeStream.emit({
        type: 'unlock_request.created',
        group_id: 'grp_1',
        timestamp: '2026-12-18T12:21:00Z',
        payload: {
          unlock_request: {
            id: 'req_strict_1',
            device_id: 'dev_kid_1',
            package_id: 'com.demo.game',
            requested_sec: 900,
            status: 'pending',
            created_at: '2026-12-18T12:21:00Z',
          },
        },
      });
    });
    expect(screen.getByTestId('strict-pending')).toHaveTextContent('1');

    // 4. unlock_request.resolved -> exact -1 (back to 0)
    act(() => {
      activeStream.emit({
        type: 'unlock_request.resolved',
        group_id: 'grp_1',
        timestamp: '2026-12-18T12:21:15Z',
        payload: {
          unlock_request: {
            id: 'req_strict_1',
            device_id: 'dev_kid_1',
            package_id: 'com.demo.game',
            requested_sec: 900,
            granted_sec: 600,
            status: 'approved',
            created_at: '2026-12-18T12:21:00Z',
          },
          policy_version: 3,
        },
      });
    });
    expect(screen.getByTestId('strict-pending')).toHaveTextContent('0');

    // 5. Unknown device presence_changed fires refreshFleet EXACTLY ONCE (not twice under StrictMode)
    act(() => {
      activeStream.emit({
        type: 'device.presence_changed',
        group_id: 'grp_1',
        timestamp: '2026-12-18T12:22:00Z',
        payload: {
          device_id: 'dev_new_unknown',
          from_state: 'UNPAIRED',
          to_state: 'ACTIVE',
          reason: 'hello',
          changed_at: '2026-12-18T12:22:00Z',
        },
      });
    });
    await waitFor(() => expect(fleetFetchCount).toBe(initialFleetFetches + 1));
  });

  it('[HIGH-3 / M4-P1-BLOCK-1] PairingDialog fires POST /pairing-tokens exactly once on 500 error, ignores label typing, and retries only on Regenerate', async () => {
    const user = userEvent.setup();
    let pairingTokenCalls = 0;
    let shouldFail = true;
    let lastRequestedLabel: string | undefined;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({ user: SAMPLE_USER, group: SAMPLE_GROUP });
      }
      if (url.endsWith('/api/v1/groups/grp_1/devices')) {
        return jsonResponse({ devices: [SAMPLE_DEVICE] });
      }
      if (url.includes('/api/v1/groups/grp_1/alerts')) {
        return jsonResponse({ alerts: [], unacknowledged_count: 0 });
      }
      if (url.includes('/api/v1/modules/app_usage/groups/grp_1/unlock-requests')) {
        return jsonResponse({ unlock_requests: [] });
      }
      if (url.endsWith('/api/v1/groups/grp_1/pairing-tokens') && method === 'POST') {
        pairingTokenCalls += 1;
        const body = JSON.parse(String(init?.body ?? '{}')) as { label?: string };
        lastRequestedLabel = body.label;
        if (shouldFail) {
          return jsonResponse(
            { error: { code: 'INTERNAL_ERROR', message: 'simulated pairing 500 failure' } },
            500,
          );
        }
        return jsonResponse(
          {
            id: 'ptk_retry',
            code: 'YUE-RTRY-01',
            qr_uri: 'yueguard://pair?code=YUE-RTRY-01&server=http%3A%2F%2F127.0.0.1%3A8080',
            expires_at: new Date(Date.now() + 600_000).toISOString(),
          },
          201,
        );
      }
      return jsonResponse({});
    });

    renderUnifiedApp({
      initialRoute: '/guardian/devices',
      guardianFetch: fetchMock,
      seedGuardianTokens: true,
      strictMode: true,
    });

    await screen.findByText('Kid Tablet');

    const pairButtons = screen.getAllByRole('button', { name: /Pair Device/i });
    await user.click(pairButtons[0]!);

    // Error banner stays visible and POST /pairing-tokens was called EXACTLY once (even under StrictMode!)
    expect(await screen.findByText(/simulated pairing 500 failure/i)).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 150));
    expect(pairingTokenCalls).toBe(1);

    // Typing into Optional Device Label MUST NOT fire additional POST requests
    await user.type(screen.getByLabelText(/Optional Device Label/i), 'Kid Phone');
    await new Promise((r) => setTimeout(r, 100));
    expect(pairingTokenCalls).toBe(1);
    expect(screen.getByText(/simulated pairing 500 failure/i)).toBeInTheDocument();

    // Explicit click on Regenerate retries cleanly with the updated label
    shouldFail = false;
    await user.click(screen.getByRole('button', { name: /Regenerate/i }));
    expect(await screen.findByTestId('pairing-code-value')).toHaveTextContent('YUE-RTRY-01');
    expect(pairingTokenCalls).toBe(2);
    expect(lastRequestedLabel).toBe('Kid Phone');
  });

  it('[MEDIUM-1] PIN-verified switch from Guarded to Guardian enters STANDBY_SILENT and keeps DeviceWs disconnected in Guardian Mode', async () => {
    const user = userEvent.setup();
    window.localStorage.setItem(
      GUARDED_STATE_STORAGE_KEY,
      JSON.stringify({
        deviceId: 'dev_kid_1',
        deviceName: 'Kid Tablet',
        platform: 'web',
        deviceToken: 'ygd_tok',
        offlineUnlockSecret: TEST_OFFLINE_SECRET,
        policyBundle: SAMPLE_POLICY_BUNDLE,
        policyEtag: '"sha256-v2"',
        appGroups: [],
        installedApps: [
          {
            package_id: 'com.demo.game',
            display_name: 'Space Quest',
            category: 'games',
            is_system_app: false,
            version_name: '1.0',
          },
        ],
        usageDate: new Date().toISOString().slice(0, 10),
        dailyUsedByAppSec: {},
        cooldownUntilByRuleMs: {},
        firedWarnings: {},
        outbox: [],
        localGrants: [],
        permissions: { usage_stats: true, overlay: true, accessibility: true },
      }),
    );

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      if (url.endsWith('/api/v1/devices/dev_kid_1/verify-pin') && method === 'POST') {
        return jsonResponse({ valid: true });
      }
      if (url.endsWith('/api/v1/auth/login') && method === 'POST') {
        return jsonResponse({
          user: SAMPLE_USER,
          group: SAMPLE_GROUP,
          access_token: 'guardian-access-jwt',
          refresh_token: 'guardian-refresh-jwt',
        });
      }
      if (url.endsWith('/api/v1/auth/me')) {
        return jsonResponse({ user: SAMPLE_USER, group: SAMPLE_GROUP });
      }
      if (url.endsWith('/api/v1/groups/grp_1/devices')) {
        return jsonResponse({ devices: [SAMPLE_DEVICE] });
      }
      if (url.includes('/api/v1/groups/grp_1/alerts')) {
        return jsonResponse({ alerts: [], unacknowledged_count: 0 });
      }
      if (url.includes('/api/v1/modules/app_usage/groups/grp_1/unlock-requests')) {
        return jsonResponse({ unlock_requests: [] });
      }
      return jsonResponse({});
    });

    const { deviceSockets, networkGate, unmount } = renderUnifiedApp({
      initialRoute: '/guarded/settings',
      guardianFetch: fetchMock,
      guardedFetch: fetchMock,
    });

    await screen.findByText(/Guardian-Protected Controls/i);
    expect(deviceSockets.length).toBe(1);
    const guardedWs = deviceSockets[0]!;
    expect(guardedWs.status).toBe('open');

    // PIN-verified switch to Guardian Mode MUST quiesce into STANDBY_SILENT before navigating to /auth
    await user.click(screen.getByRole('button', { name: /Switch to Guardian Mode/i }));
    await user.type(screen.getByLabelText(/Guardian Protection PIN/i), '654321');
    await user.click(screen.getByRole('button', { name: /Verify & Switch/i }));

    await screen.findByText(/Unified Guardian & Guarded App/i);
    expect(
      guardedWs.sentMessages.some(
        (m) => m['type'] === 'state_transition' && m['to_state'] === 'STANDBY' && m['reason'] === 'role_switch',
      ),
    ).toBe(true);
    expect(guardedWs.quiesced).toBe(true);
    expect(networkGate.getState()).toBe('STANDBY_SILENT');

    // Sign in as Guardian and enter Guardian Mode -> zero new DeviceWs connections!
    await user.type(screen.getByLabelText(/Email/i), 'parent@example.com');
    await user.type(screen.getByLabelText(/Password/i), 'password123');
    await user.click(screen.getByRole('button', { name: /Sign In as Guardian/i }));
    await user.click(await screen.findByRole('button', { name: /Enter Guardian Mode/i }));
    await screen.findByText('Kid Tablet');
    expect(deviceSockets.length).toBe(1);

    unmount();

    // Even after a full reload directly on /guardian/devices with yg_app_guarded_state persisted,
    // DeviceWsClient MUST NOT connect while active in Guardian Mode!
    const reloaded = renderUnifiedApp({
      initialRoute: '/guardian/devices',
      guardianFetch: fetchMock,
      guardedFetch: fetchMock,
      seedGuardianTokens: true,
    });
    await screen.findByText('Kid Tablet');
    expect(reloaded.deviceSockets.length).toBe(0);
  });

  it('[G2-1] purges same-origin yg_admin_tokens and yueguard.tokens from /mode-select AND on direct /guarded/status mount when /app is unauthenticated', async () => {
    const user = userEvent.setup();
    window.localStorage.setItem(
      ADMIN_TOKEN_STORAGE_KEY,
      JSON.stringify({ accessToken: 'admin-jwt', refreshToken: 'admin-ref' }),
    );
    window.localStorage.setItem(
      DEFAULT_TOKEN_STORAGE_KEY,
      JSON.stringify({ accessToken: 'default-jwt', refreshToken: 'default-ref' }),
    );

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).endsWith('/api/v1/auth/me')) {
        return jsonResponse({ user: SAMPLE_USER, group: SAMPLE_GROUP });
      }
      return jsonResponse({});
    });

    // 1. Entering Guarded Mode from /mode-select clears ALL three keys synchronously.
    const first = renderUnifiedApp({
      initialRoute: '/mode-select',
      guardianFetch: fetchMock,
      seedGuardianTokens: true,
    });
    const guardedBtn = await screen.findByRole('button', { name: /Enter Guarded Mode/i });
    await user.click(guardedBtn);
    await screen.findByText(/Pair This Guarded Device/i);
    expect(window.localStorage.getItem(GUARDIAN_TOKEN_STORAGE_KEY)).toBeNull();
    expect(window.localStorage.getItem(ADMIN_TOKEN_STORAGE_KEY)).toBeNull();
    expect(window.localStorage.getItem(DEFAULT_TOKEN_STORAGE_KEY)).toBeNull();
    first.unmount();

    // 2. Direct mount of /guarded/status when /app is unauthenticated STILL clears yg_admin_tokens!
    window.localStorage.setItem(
      ADMIN_TOKEN_STORAGE_KEY,
      JSON.stringify({ accessToken: 'admin-jwt-direct', refreshToken: 'admin-ref-direct' }),
    );
    window.localStorage.setItem(
      DEFAULT_TOKEN_STORAGE_KEY,
      JSON.stringify({ accessToken: 'default-jwt-direct', refreshToken: 'default-ref-direct' }),
    );
    window.localStorage.setItem(
      GUARDED_STATE_STORAGE_KEY,
      JSON.stringify({
        deviceId: 'dev_kid_1',
        deviceName: 'Kid Tablet',
        platform: 'web',
        deviceToken: 'ygd_tok',
        offlineUnlockSecret: TEST_OFFLINE_SECRET,
        policyBundle: SAMPLE_POLICY_BUNDLE,
        policyEtag: '"sha256-v2"',
        appGroups: [],
        installedApps: [],
        usageDate: new Date().toISOString().slice(0, 10),
        dailyUsedByAppSec: {},
        cooldownUntilByRuleMs: {},
        firedWarnings: {},
        outbox: [],
        localGrants: [],
        permissions: { usage_stats: true, overlay: true, accessibility: true },
        networkGateState: 'STANDBY_SILENT',
        presenceState: 'STANDBY',
      }),
    );

    renderUnifiedApp({
      initialRoute: '/guarded/status',
      guardianFetch: vi.fn(async () => jsonResponse({})),
      guardedFetch: vi.fn(async () => jsonResponse({})),
      seedGuardianTokens: false,
    });
    await screen.findByText(/Low-Power NetworkGate Telemetry/i);
    expect(window.localStorage.getItem(GUARDIAN_TOKEN_STORAGE_KEY)).toBeNull();
    expect(window.localStorage.getItem(ADMIN_TOKEN_STORAGE_KEY)).toBeNull();
    expect(window.localStorage.getItem(DEFAULT_TOKEN_STORAGE_KEY)).toBeNull();
  });

  it('[G2-4 + BE-03 parity] verifies Guardian PIN offline in STANDBY_SILENT with 0 network calls, enforces 3-strike tamper queuing, mirrors online lockout, and keeps Unpair online-only', async () => {
    const user = userEvent.setup();
    // Real Go Argon2id PHC hash for PIN "654321" (m=4096, t=2, p=1)
    const GO_PIN_HASH =
      '$argon2id$v=19$m=4096,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$KJyn227DD7k1vYsM6bJh8OtvzhBv9yIC/3zuTpOwxKc';

    const bundleWithPin = {
      ...SAMPLE_POLICY_BUNDLE,
      guardian_pin_hash: GO_PIN_HASH,
    };

    window.localStorage.setItem(
      GUARDED_STATE_STORAGE_KEY,
      JSON.stringify({
        deviceId: 'dev_kid_1',
        deviceName: 'Kid Tablet',
        platform: 'web',
        deviceToken: 'ygd_tok',
        offlineUnlockSecret: TEST_OFFLINE_SECRET,
        policyBundle: bundleWithPin,
        policyEtag: '"sha256-v2"',
        appGroups: [],
        installedApps: [],
        usageDate: new Date().toISOString().slice(0, 10),
        dailyUsedByAppSec: {},
        cooldownUntilByRuleMs: {},
        firedWarnings: {},
        outbox: [],
        localGrants: [],
        permissions: { usage_stats: true, overlay: true, accessibility: true },
        networkGateState: 'STANDBY_SILENT',
        presenceState: 'STANDBY',
        pinFailedAttempts: 0,
        pinLockoutLevel: 0,
        pinLockedUntilMs: null,
      }),
    );

    let guardedHttpCalls = 0;
    const guardedFetch = vi.fn(async () => {
      guardedHttpCalls += 1;
      return jsonResponse({});
    });

    // Part A: In STANDBY_SILENT, Unpair MUST stay disabled (online-only), while Switch to Guardian Mode
    // verifies offline Argon2id hash with 0 HTTP calls and 0 standbyBlockedAttempts!
    const first = renderUnifiedApp({
      initialRoute: '/guarded/settings',
      guardianFetch: vi.fn(async () => jsonResponse({})),
      guardedFetch,
    });

    await screen.findByText(/Guardian-Protected Controls/i);
    // Unpair stays blocked in STANDBY_SILENT
    await user.click(screen.getByRole('button', { name: /Unpair Device/i }));
    expect(await screen.findByText(/Standby Silent Active/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Verify & Unpair/i })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: /^Cancel$/i }));

    // Switch to Guardian Mode succeeds offline in STANDBY_SILENT with 0 HTTP calls and 0 blocked attempts!
    await user.click(screen.getByRole('button', { name: /Switch to Guardian Mode/i }));
    expect(await screen.findByText(/Offline PIN Verification \(Standby Silent\)/i)).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Guardian Protection PIN/i), '654321');
    await user.click(screen.getByRole('button', { name: /Verify & Switch/i }));

    await screen.findByText(/Unified Guardian & Guarded App/i);
    expect(guardedHttpCalls).toBe(0);
    expect(first.networkGate.getSnapshot().standbyBlockedAttempts).toBe(0);
    expect(first.deviceSockets.length).toBe(0);
    first.unmount();

    // Part B: 3 wrong PINs offline during STANDBY_SILENT lock for 30s and queue tamper.auth_failed in outbox!
    const second = renderUnifiedApp({
      initialRoute: '/guarded/settings',
      guardianFetch: vi.fn(async () => jsonResponse({})),
      guardedFetch,
    });
    await screen.findByText(/Guardian-Protected Controls/i);
    await user.click(screen.getByRole('button', { name: /Switch to Guardian Mode/i }));
    const pinInput = screen.getByLabelText(/Guardian Protection PIN/i);
    await user.type(pinInput, '000000');
    await user.click(screen.getByRole('button', { name: /Verify & Switch/i }));
    expect(await screen.findByText(/2 attempts remaining/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Verify & Switch/i }));
    expect(await screen.findByText(/1 attempt remaining/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Verify & Switch/i }));
    expect(await screen.findByText(/PIN Verification Locked/i)).toBeInTheDocument();
    expect(guardedHttpCalls).toBe(0);
    expect(second.networkGate.getSnapshot().standbyBlockedAttempts).toBe(0);

    const persisted = JSON.parse(window.localStorage.getItem(GUARDED_STATE_STORAGE_KEY) || '{}') as {
      outbox?: Array<{ module_id: string; event_type: string }>;
      pinLockedUntilMs?: number | null;
    };
    expect(persisted.pinLockedUntilMs).toBeGreaterThan(Date.now());
    expect(
      persisted.outbox?.some(
        (ev) => ev.module_id === 'app_usage' && ev.event_type === 'tamper.auth_failed',
      ),
    ).toBe(true);
    second.unmount();
  });

  it('[G2-9a & G2-9b] Escape cannot dismiss HARD_BLOCK BlockShieldModal AND STANDBY_SILENT persists across remount with 0 WS/HTTP until explicit wake', async () => {
    const user = userEvent.setup();
    window.localStorage.setItem(
      GUARDED_STATE_STORAGE_KEY,
      JSON.stringify({
        deviceId: 'dev_kid_1',
        deviceName: 'Kid Tablet',
        platform: 'web',
        deviceToken: 'ygd_tok',
        offlineUnlockSecret: TEST_OFFLINE_SECRET,
        policyBundle: SAMPLE_POLICY_BUNDLE,
        policyEtag: '"sha256-v2"',
        appGroups: [],
        installedApps: [
          {
            package_id: 'com.demo.game',
            display_name: 'Space Quest',
            category: 'games',
            is_system_app: false,
            version_name: '1.0',
          },
        ],
        usageDate: new Date().toISOString().slice(0, 10),
        dailyUsedByAppSec: {},
        cooldownUntilByRuleMs: {},
        firedWarnings: {},
        outbox: [],
        localGrants: [],
        permissions: { usage_stats: true, overlay: true, accessibility: true },
        networkGateState: 'ACTIVE_ONLINE',
        presenceState: 'ACTIVE',
      }),
    );

    const firstFetch = vi.fn(async () => jsonResponse({ synced: 1, apps: [], app_groups: [] }));
    const first = renderUnifiedApp({
      initialRoute: '/guarded/status',
      guardianFetch: vi.fn(async () => jsonResponse({})),
      guardedFetch: firstFetch,
    });

    await screen.findByText(/Foreground App Simulator/i);

    // G2-9a: Trigger HARD_BLOCK BlockShieldModal and press Escape -> MUST remain visible!
    await user.click(screen.getByRole('button', { name: /Launch \/ Switch App/i }));
    expect(await screen.findByText(/Time Limit Reached/i)).toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(screen.getByText(/Time Limit Reached/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Return Home/i }));
    await waitFor(() => expect(screen.queryByText(/Time Limit Reached/i)).not.toBeInTheDocument());

    // G2-9b: Enter STANDBY_SILENT -> persisted into localStorage['yg_app_guarded_state']!
    await user.click(screen.getByRole('button', { name: /Enter Standby \(0-Network\)/i }));
    await waitFor(() =>
      expect(screen.getByTestId('network-gate-state')).toHaveTextContent('STANDBY_SILENT'),
    );
    const savedBeforeReload = JSON.parse(
      window.localStorage.getItem(GUARDED_STATE_STORAGE_KEY) || '{}',
    ) as { networkGateState?: string; presenceState?: string };
    expect(savedBeforeReload.networkGateState).toBe('STANDBY_SILENT');
    expect(savedBeforeReload.presenceState).toBe('STANDBY');
    first.unmount();

    // Remount on /guarded/status (simulating full page reload during STANDBY_SILENT):
    // MUST restore STANDBY_SILENT with 0 WS dials and 0 HTTP calls until Wake From Standby!
    let reloadHttpCalls = 0;
    const reloadFetch = vi.fn(async () => {
      reloadHttpCalls += 1;
      return jsonResponse({ synced: 1, apps: [], app_groups: [] });
    });
    const reloaded = renderUnifiedApp({
      initialRoute: '/guarded/status',
      guardianFetch: vi.fn(async () => jsonResponse({})),
      guardedFetch: reloadFetch,
    });
    await screen.findByText(/Low-Power NetworkGate Telemetry/i);
    expect(screen.getByTestId('network-gate-state')).toHaveTextContent('STANDBY_SILENT');
    expect(reloaded.deviceSockets.length).toBe(0);
    expect(reloadHttpCalls).toBe(0);

    // Explicit Wake From Standby restores ACTIVE_ONLINE and opens DeviceWs!
    await user.click(screen.getByRole('button', { name: /Wake From Standby/i }));
    await waitFor(() =>
      expect(screen.getByTestId('network-gate-state')).toHaveTextContent('ACTIVE_ONLINE'),
    );
    expect(reloaded.deviceSockets.length).toBe(1);
    const savedAfterWake = JSON.parse(
      window.localStorage.getItem(GUARDED_STATE_STORAGE_KEY) || '{}',
    ) as { networkGateState?: string };
    expect(savedAfterWake.networkGateState).toBe('ACTIVE_ONLINE');
  });

  it('[G2-4 + BE-03] falls back to local Argon2id on active-offline transport failure AND mirrors online 401 failures into offline lockout', async () => {
    const user = userEvent.setup();
    const GO_PIN_HASH =
      '$argon2id$v=19$m=4096,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$KJyn227DD7k1vYsM6bJh8OtvzhBv9yIC/3zuTpOwxKc';

    window.localStorage.setItem(
      GUARDED_STATE_STORAGE_KEY,
      JSON.stringify({
        deviceId: 'dev_kid_1',
        deviceName: 'Kid Tablet',
        platform: 'web',
        deviceToken: 'ygd_tok',
        offlineUnlockSecret: TEST_OFFLINE_SECRET,
        policyBundle: { ...SAMPLE_POLICY_BUNDLE, guardian_pin_hash: GO_PIN_HASH },
        policyEtag: '"sha256-v2"',
        appGroups: [],
        installedApps: [],
        usageDate: new Date().toISOString().slice(0, 10),
        dailyUsedByAppSec: {},
        cooldownUntilByRuleMs: {},
        firedWarnings: {},
        outbox: [],
        localGrants: [],
        permissions: { usage_stats: true, overlay: true, accessibility: true },
        networkGateState: 'ACTIVE_ONLINE',
        presenceState: 'ACTIVE',
      }),
    );

    let onlineAttempt = 0;
    const guardedFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/devices/dev_kid_1/verify-pin')) {
        onlineAttempt += 1;
        if (onlineAttempt === 1) {
          return jsonResponse(
            { error: { code: 'INVALID_PIN', message: 'invalid PIN' }, attempts_remaining: 2 },
            401,
          );
        }
        if (onlineAttempt === 2) {
          return jsonResponse(
            { error: { code: 'INVALID_PIN', message: 'invalid PIN' }, attempts_remaining: 1 },
            401,
          );
        }
        // 3rd attempt: network link severed (transport failure) -> seamless offline Argon2id fallback!
        throw new TypeError('Failed to fetch');
      }
      return jsonResponse({ synced: 0, apps: [], app_groups: [] });
    });

    renderUnifiedApp({
      initialRoute: '/guarded/settings',
      guardianFetch: vi.fn(async () => jsonResponse({})),
      guardedFetch,
    });

    await screen.findByText(/Guardian-Protected Controls/i);
    await user.click(screen.getByRole('button', { name: /Switch to Guardian Mode/i }));
    await user.type(screen.getByLabelText(/Guardian Protection PIN/i), '000000');

    // Online attempt 1 -> 401 (2 remaining, mirrored as pinFailedAttempts=1)
    await user.click(screen.getByRole('button', { name: /Verify & Switch/i }));
    expect(await screen.findByText(/2 attempts remaining/i)).toBeInTheDocument();

    // Online attempt 2 -> 401 (1 remaining, mirrored as pinFailedAttempts=2)
    await user.click(screen.getByRole('button', { name: /Verify & Switch/i }));
    expect(await screen.findByText(/1 attempt remaining/i)).toBeInTheDocument();

    // Attempt 3: transport error -> offline Argon2id sees mirrored pinFailedAttempts=2 -> IMMEDIATELY locks 30s!
    await user.click(screen.getByRole('button', { name: /Verify & Switch/i }));
    expect(await screen.findByText(/PIN Verification Locked/i)).toBeInTheDocument();
  });
});


