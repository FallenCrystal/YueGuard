import { afterEach, describe, expect, it } from 'vitest';
import {
  ALL_REALTIME_EVENT_TYPES,
  GuardianSseClient,
  type EventSourceConstructor,
  type RealtimeEvent,
} from '../index.ts';

class MockEventSource {
  static instances: MockEventSource[] = [];
  readonly url: string;
  readyState = 0;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  closed = false;
  listeners = new Map<string, Set<EventListener>>();

  constructor(url: string) {
    this.url = url;
    MockEventSource.instances.push(this);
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

  close(): void {
    this.closed = true;
    this.readyState = 2;
  }

  emitNamed(type: string, payloadObj: unknown): void {
    const ev = new MessageEvent(type, { data: JSON.stringify(payloadObj) });
    for (const fn of this.listeners.get(type) ?? []) {
      fn(ev);
    }
  }
}

describe('GuardianSseClient', () => {
  afterEach(() => {
    MockEventSource.instances = [];
  });

  it('registers explicit listeners for all 9 named SSE events and cleans up on disconnect', async () => {
    const sse = new GuardianSseClient({
      baseUrl: 'http://127.0.0.1:8080',
      groupId: 'grp_9',
      getToken: () => 'jwt-123',
      EventSourceImpl: MockEventSource as unknown as EventSourceConstructor,
    });

    const received: RealtimeEvent[] = [];
    const presenceEvents: unknown[] = [];
    sse.onAny((e) => received.push(e));
    sse.on('device.presence_changed', (e) => presenceEvents.push(e.payload));

    sse.connect();
    await Promise.resolve();

    expect(MockEventSource.instances).toHaveLength(1);
    const src = MockEventSource.instances[0]!;
    expect(src.url).toBe('http://127.0.0.1:8080/api/v1/stream/guardian?token=jwt-123&group_id=grp_9');

    // Verify all 9 named event listeners were attached
    for (const typeName of ALL_REALTIME_EVENT_TYPES) {
      expect(src.listeners.get(typeName)?.size).toBe(1);
    }

    src.onopen?.(new Event('open'));
    expect(sse.getStatus()).toBe('open');

    src.emitNamed('device.presence_changed', {
      type: 'device.presence_changed',
      group_id: 'grp_9',
      timestamp: '2026-12-18T10:05:00Z',
      payload: {
        device_id: 'dev_1',
        from_state: 'ACTIVE',
        to_state: 'STANDBY',
        changed_at: '2026-12-18T10:05:00Z',
      },
    });

    expect(received).toHaveLength(1);
    expect(presenceEvents).toEqual([
      {
        device_id: 'dev_1',
        from_state: 'ACTIVE',
        to_state: 'STANDBY',
        changed_at: '2026-12-18T10:05:00Z',
      },
    ]);

    sse.disconnect();
    expect(src.closed).toBe(true);
    expect(sse.getStatus()).toBe('closed');
    for (const typeName of ALL_REALTIME_EVENT_TYPES) {
      expect(src.listeners.get(typeName)?.size ?? 0).toBe(0);
    }
  });

  it('transitions cleanly to closed without unhandled rejection when getToken rejects or throws', async () => {
    const sseAsyncFail = new GuardianSseClient({
      baseUrl: 'http://127.0.0.1:8080',
      getToken: () => Promise.reject(new Error('token store unavailable')),
      EventSourceImpl: MockEventSource as unknown as EventSourceConstructor,
    });
    const statusesAsync: string[] = [];
    sseAsyncFail.onStatus((s) => statusesAsync.push(s));

    sseAsyncFail.connect();
    await new Promise((r) => setTimeout(r, 0));
    expect(sseAsyncFail.getStatus()).toBe('closed');
    expect(statusesAsync).toEqual(['connecting', 'closed']);
    expect(MockEventSource.instances).toHaveLength(0);

    const sseSyncThrow = new GuardianSseClient({
      baseUrl: 'http://127.0.0.1:8080',
      getToken: () => {
        throw new Error('sync token failure');
      },
      EventSourceImpl: MockEventSource as unknown as EventSourceConstructor,
    });
    const statusesSync: string[] = [];
    sseSyncThrow.onStatus((s) => statusesSync.push(s));

    expect(() => sseSyncThrow.connect()).not.toThrow();
    await new Promise((r) => setTimeout(r, 0));
    expect(sseSyncThrow.getStatus()).toBe('closed');
    expect(statusesSync).toEqual(['connecting', 'closed']);
    expect(MockEventSource.instances).toHaveLength(0);
  });
});
