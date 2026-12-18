import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  AdminRealtimeClient,
  DeviceWsClient,
  GuardianRealtimeClient,
  WS_CLOSE_CODES,
  toWsUrl,
  type WebSocketConstructor,
} from '../index.ts';

class MockWebSocket {
  static instances: MockWebSocket[] = [];
  readonly url: string;
  readyState = 0; // CONNECTING
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  sent: string[] = [];
  closedWith: { code?: number; reason?: string } | null = null;

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }

  send(data: string): void {
    this.sent.push(data);
  }

  close(code?: number, reason?: string): void {
    this.readyState = 3; // CLOSED
    this.closedWith = { code, reason };
  }

  simulateOpen(): void {
    this.readyState = 1; // OPEN
    this.onopen?.(new Event('open'));
  }

  simulateMessage(obj: unknown): void {
    this.onmessage?.(new MessageEvent('message', { data: JSON.stringify(obj) }));
  }

  simulateClose(code: number, reason = ''): void {
    this.readyState = 3;
    this.onclose?.({ code, reason } as CloseEvent);
  }
}

describe('WebSocket clients (Admin, Guardian, Device)', () => {
  afterEach(() => {
    MockWebSocket.instances = [];
    vi.useRealTimers();
  });

  it('converts HTTP/HTTPS baseUrls to WS/WSS URLs with encoded query parameters', () => {
    expect(toWsUrl('http://127.0.0.1:8080/', '/api/v1/ws/admin', { token: 'abc' })).toBe(
      'ws://127.0.0.1:8080/api/v1/ws/admin?token=abc',
    );
    expect(
      toWsUrl('https://guard.example.com', '/api/v1/ws/guardian', {
        group_id: 'grp_1',
        token: 'xyz',
      }),
    ).toBe('wss://guard.example.com/api/v1/ws/guardian?group_id=grp_1&token=xyz');
  });

  it('routes snapshot and live payload events on AdminRealtimeClient and is StrictMode-safe', async () => {
    const client = new AdminRealtimeClient({
      baseUrl: 'http://127.0.0.1:8080',
      getToken: () => 'admin-jwt',
      WebSocketImpl: MockWebSocket as unknown as WebSocketConstructor,
    });

    const snapshots: unknown[] = [];
    const alerts: unknown[] = [];
    client.on('snapshot', (ev) => snapshots.push(ev.payload));
    client.on('alert.created', (ev) => alerts.push(ev.payload));

    // Simulate React StrictMode immediate mount -> unmount -> remount while first WS is CONNECTING
    client.connect();
    await Promise.resolve();
    expect(MockWebSocket.instances).toHaveLength(1);
    const firstSocket = MockWebSocket.instances[0]!;
    client.disconnect();
    // Should NOT have called close() while still CONNECTING; instead deferred to onopen
    expect(firstSocket.closedWith).toBeNull();
    firstSocket.simulateOpen();
    expect(firstSocket.closedWith).toEqual({ code: 1000, reason: 'client_disconnect' });

    // Remount
    client.connect();
    await Promise.resolve();
    expect(MockWebSocket.instances).toHaveLength(2);
    const liveSocket = MockWebSocket.instances[1]!;
    liveSocket.simulateOpen();
    expect(client.getStatus()).toBe('open');

    liveSocket.simulateMessage({
      type: 'snapshot',
      timestamp: '2026-12-18T10:00:00Z',
      payload: {
        devices: [],
        unacknowledged_alerts: 3,
        pending_unlock_requests: 1,
      },
    });
    liveSocket.simulateMessage({
      type: 'alert.created',
      group_id: 'grp_1',
      timestamp: '2026-12-18T10:01:00Z',
      payload: {
        id: 'alt_1',
        alert_id: 'alt_1',
        group_id: 'grp_1',
        module_id: 'core',
        alert_type: 'device.interrupted_killed',
        severity: 'critical',
        title: 'Guarded process interrupted',
        message: 'Unexpected disconnect',
        occurred_at: '2026-12-18T10:01:00Z',
        acknowledged_at: null,
      },
    });

    expect(snapshots).toHaveLength(1);
    expect(alerts).toHaveLength(1);
    client.disconnect();
  });

  it('reconnects on 1006 abnormal close with backoff and stops on non-retryable 4003', async () => {
    vi.useFakeTimers();
    const client = new GuardianRealtimeClient({
      baseUrl: 'http://127.0.0.1:8080',
      groupId: 'grp_42',
      getToken: () => 'guard-jwt',
      WebSocketImpl: MockWebSocket as unknown as WebSocketConstructor,
      baseDelayMs: 100,
      maxDelayMs: 400,
    });

    client.connect();
    await Promise.resolve();
    expect(MockWebSocket.instances).toHaveLength(1);
    expect(MockWebSocket.instances[0]!.url).toContain('group_id=grp_42');

    MockWebSocket.instances[0]!.simulateOpen();
    MockWebSocket.instances[0]!.simulateClose(1006, 'network_drop');
    expect(client.getStatus()).toBe('reconnecting');

    await vi.advanceTimersByTimeAsync(200);
    expect(MockWebSocket.instances).toHaveLength(2);

    MockWebSocket.instances[1]!.simulateOpen();
    MockWebSocket.instances[1]!.simulateClose(WS_CLOSE_CODES.DEVICE_UNPAIRED, 'revoked');
    expect(client.getStatus()).toBe('closed');

    await vi.advanceTimersByTimeAsync(2000);
    expect(MockWebSocket.instances).toHaveLength(2);
  });

  it('DeviceWsClient sends typed frames and quiesces with 4001 without reconnecting', async () => {
    vi.useFakeTimers();
    const deviceWs = new DeviceWsClient({
      baseUrl: 'http://127.0.0.1:8080',
      getDeviceToken: () => 'ygd_tok',
      WebSocketImpl: MockWebSocket as unknown as WebSocketConstructor,
    });

    const helloAcks: unknown[] = [];
    deviceWs.on('hello_ack', (msg) => helloAcks.push(msg));

    deviceWs.connect();
    await Promise.resolve();
    const sock = MockWebSocket.instances[0]!;
    sock.simulateOpen();

    expect(
      deviceWs.sendHello({
        connection_id: 'conn_1',
        policy_version: 0,
        timezone_offset_min: 480,
      }),
    ).toBe(true);
    expect(JSON.parse(sock.sent[0]!)).toMatchObject({
      type: 'hello',
      connection_id: 'conn_1',
    });

    sock.simulateMessage({
      type: 'hello_ack',
      server_time: '2026-12-18T10:00:00Z',
      clock_skew_ms: 12,
      enabled_capabilities: ['app_usage.v1'],
      config: {
        heartbeat_interval_sec: 60,
        heartbeat_timeout_sec: 135,
        grace_window_sec: 10,
        batch_flush_interval_sec: 300,
        batch_max_events: 20,
        standby_debounce_ms: 2000,
        standby_flush_timeout_ms: 2000,
      },
      policy_up_to_date: true,
      policy_bundle: null,
    });
    expect(helloAcks).toHaveLength(1);

    deviceWs.quiesceForStandby();
    expect(sock.closedWith).toEqual({
      code: WS_CLOSE_CODES.STANDBY_QUIESCE,
      reason: 'STANDBY_QUIESCE',
    });
    expect(deviceWs.getStatus()).toBe('closed');

    await vi.advanceTimersByTimeAsync(5000);
    expect(MockWebSocket.instances).toHaveLength(1);
  });

  it('transitions cleanly to closed without unhandled rejection when getToken throws or rejects', async () => {
    const wsAsyncFail = new AdminRealtimeClient({
      baseUrl: 'http://127.0.0.1:8080',
      getToken: () => Promise.reject(new Error('auth store failed')),
      WebSocketImpl: MockWebSocket as unknown as WebSocketConstructor,
    });
    wsAsyncFail.connect();
    await new Promise((r) => setTimeout(r, 0));
    expect(wsAsyncFail.getStatus()).toBe('closed');
    expect(MockWebSocket.instances).toHaveLength(0);

    const wsSyncThrow = new AdminRealtimeClient({
      baseUrl: 'http://127.0.0.1:8080',
      getToken: () => {
        throw new Error('sync auth failure');
      },
      WebSocketImpl: MockWebSocket as unknown as WebSocketConstructor,
    });
    expect(() => wsSyncThrow.connect()).not.toThrow();
    await new Promise((r) => setTimeout(r, 0));
    expect(wsSyncThrow.getStatus()).toBe('closed');
    expect(MockWebSocket.instances).toHaveLength(0);
  });
});
