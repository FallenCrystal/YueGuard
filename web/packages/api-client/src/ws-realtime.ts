import { ReconnectingWebSocket, type WebSocketConstructor } from './ws-base.ts';
import type {
  RealtimeConnectionStatus,
  RealtimeEvent,
  RealtimeEventEnvelope,
  RealtimeEventType,
} from './types.ts';

export interface RealtimeClientOptions {
  baseUrl?: string;
  getToken: () => string | null | Promise<string | null>;
  WebSocketImpl?: WebSocketConstructor;
  baseDelayMs?: number;
  maxDelayMs?: number;
  maxRetries?: number;
}

export interface GuardianRealtimeClientOptions extends RealtimeClientOptions {
  groupId?: string;
}

type EventHandler<T extends RealtimeEventType> = (event: RealtimeEventEnvelope<T>) => void;
type AnyEventHandler = (event: RealtimeEvent) => void;
type StatusHandler = (status: RealtimeConnectionStatus) => void;

class BaseRealtimeStreamClient {
  private readonly socket: ReconnectingWebSocket;
  private readonly typedListeners = new Map<RealtimeEventType, Set<EventHandler<RealtimeEventType>>>();
  private readonly anyListeners = new Set<AnyEventHandler>();
  private readonly statusListeners = new Set<StatusHandler>();

  constructor(
    path: string,
    options: RealtimeClientOptions,
    getExtraQuery?: () => Record<string, string | undefined>,
  ) {
    this.socket = new ReconnectingWebSocket({
      baseUrl: options.baseUrl,
      path,
      getToken: options.getToken,
      getExtraQuery,
      WebSocketImpl: options.WebSocketImpl,
      baseDelayMs: options.baseDelayMs,
      maxDelayMs: options.maxDelayMs,
      maxRetries: options.maxRetries,
      onMessage: (raw) => this.handleRawMessage(raw),
      onStatusChange: (status) => {
        for (const listener of this.statusListeners) {
          listener(status);
        }
      },
    });
  }

  private handleRawMessage(raw: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== 'object' || typeof (parsed as RealtimeEvent).type !== 'string') {
      return;
    }
    const event = parsed as RealtimeEvent;
    const handlers = this.typedListeners.get(event.type);
    if (handlers) {
      for (const fn of handlers) {
        fn(event as RealtimeEventEnvelope<RealtimeEventType>);
      }
    }
    for (const fn of this.anyListeners) {
      fn(event);
    }
  }

  connect(): void {
    this.socket.connect();
  }

  disconnect(): void {
    this.socket.disconnect(1000, 'client_disconnect');
  }

  getStatus(): RealtimeConnectionStatus {
    return this.socket.getStatus();
  }

  on<T extends RealtimeEventType>(type: T, handler: EventHandler<T>): () => void {
    let set = this.typedListeners.get(type);
    if (!set) {
      set = new Set();
      this.typedListeners.set(type, set);
    }
    const wrapped = handler as EventHandler<RealtimeEventType>;
    set.add(wrapped);
    return () => {
      set?.delete(wrapped);
    };
  }

  onAny(handler: AnyEventHandler): () => void {
    this.anyListeners.add(handler);
    return () => {
      this.anyListeners.delete(handler);
    };
  }

  onStatus(handler: StatusHandler): () => void {
    this.statusListeners.add(handler);
    return () => {
      this.statusListeners.delete(handler);
    };
  }
}

export class AdminRealtimeClient extends BaseRealtimeStreamClient {
  constructor(options: RealtimeClientOptions) {
    super('/api/v1/ws/admin', options);
  }
}

export class GuardianRealtimeClient extends BaseRealtimeStreamClient {
  constructor(options: GuardianRealtimeClientOptions) {
    super(
      '/api/v1/ws/guardian',
      options,
      options.groupId ? () => ({ group_id: options.groupId }) : undefined,
    );
  }
}
