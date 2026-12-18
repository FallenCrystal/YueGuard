import { buildQueryString, normalizeBaseUrl } from './http.ts';
import {
  ALL_REALTIME_EVENT_TYPES,
  type RealtimeConnectionStatus,
  type RealtimeEvent,
  type RealtimeEventEnvelope,
  type RealtimeEventType,
} from './types.ts';

export type EventSourceConstructor = new (
  url: string,
  eventSourceInitDict?: EventSourceInit,
) => EventSource;

export interface GuardianSseClientOptions {
  baseUrl?: string;
  getToken: () => string | null | Promise<string | null>;
  groupId?: string;
  EventSourceImpl?: EventSourceConstructor;
}

type EventHandler<T extends RealtimeEventType> = (event: RealtimeEventEnvelope<T>) => void;
type AnyEventHandler = (event: RealtimeEvent) => void;
type StatusHandler = (status: RealtimeConnectionStatus) => void;

export class GuardianSseClient {
  private readonly baseUrl: string;
  private readonly getToken: () => string | null | Promise<string | null>;
  private readonly groupId?: string;
  private readonly EventSourceImpl: EventSourceConstructor;

  private es: EventSource | null = null;
  private connGen = 0;
  private disposed = false;
  private status: RealtimeConnectionStatus = 'idle';
  private boundNamedListeners: Array<{ type: string; listener: EventListener }> = [];

  private readonly typedListeners = new Map<RealtimeEventType, Set<EventHandler<RealtimeEventType>>>();
  private readonly anyListeners = new Set<AnyEventHandler>();
  private readonly statusListeners = new Set<StatusHandler>();

  constructor(options: GuardianSseClientOptions) {
    this.baseUrl = normalizeBaseUrl(options.baseUrl);
    this.getToken = options.getToken;
    this.groupId = options.groupId;
    this.EventSourceImpl = options.EventSourceImpl ?? globalThis.EventSource;
  }

  getStatus(): RealtimeConnectionStatus {
    return this.status;
  }

  private setStatus(next: RealtimeConnectionStatus): void {
    if (this.status !== next) {
      this.status = next;
      for (const fn of this.statusListeners) {
        fn(next);
      }
    }
  }

  private dispatchRaw(raw: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== 'object' || typeof (parsed as RealtimeEvent).type !== 'string') {
      return;
    }
    const evt = parsed as RealtimeEvent;
    const set = this.typedListeners.get(evt.type);
    if (set) {
      for (const fn of set) {
        fn(evt as RealtimeEventEnvelope<RealtimeEventType>);
      }
    }
    for (const fn of this.anyListeners) {
      fn(evt);
    }
  }

  connect(): void {
    this.cleanupSource();
    this.disposed = false;
    const gen = ++this.connGen;
    this.setStatus('connecting');

    let tokenPromise: Promise<string | null>;
    try {
      tokenPromise = Promise.resolve(this.getToken());
    } catch (err) {
      tokenPromise = Promise.reject(err);
    }

    void tokenPromise
      .then((token) => {
        if (this.disposed || gen !== this.connGen) return;
        if (!token) {
          this.setStatus('closed');
          return;
        }

        const qs = buildQueryString({
          token,
          group_id: this.groupId,
        });
        const url = `${this.baseUrl}/api/v1/stream/guardian${qs}`;
        const source = new this.EventSourceImpl(url);
        this.es = source;

        source.onopen = () => {
          if (this.disposed || gen !== this.connGen) return;
          this.setStatus('open');
        };

        source.onerror = () => {
          if (this.disposed || gen !== this.connGen) return;
          if (source.readyState === 2 /* CLOSED */) {
            this.setStatus('closed');
          } else {
            this.setStatus('reconnecting');
          }
        };

        // Fallback handler for unnamed SSE messages
        source.onmessage = (ev: MessageEvent) => {
          if (this.disposed || gen !== this.connGen) return;
          if (typeof ev.data === 'string') {
            this.dispatchRaw(ev.data);
          }
        };

        // Backend emits named SSE events (`event: <RealtimeEventType>`), which do NOT trigger onmessage.
        // Attach explicit listeners for all 9 RealtimeEventType names.
        this.boundNamedListeners = [];
        for (const eventType of ALL_REALTIME_EVENT_TYPES) {
          const listener: EventListener = (ev: Event) => {
            if (this.disposed || gen !== this.connGen) return;
            const msgEv = ev as MessageEvent;
            if (typeof msgEv.data === 'string') {
              this.dispatchRaw(msgEv.data);
            }
          };
          source.addEventListener(eventType, listener);
          this.boundNamedListeners.push({ type: eventType, listener });
        }
      })
      .catch(() => {
        if (!this.disposed && gen === this.connGen) {
          this.setStatus('closed');
        }
      });
  }

  private cleanupSource(): void {
    if (this.es) {
      for (const { type, listener } of this.boundNamedListeners) {
        this.es.removeEventListener(type, listener);
      }
      this.boundNamedListeners = [];
      this.es.onopen = null;
      this.es.onerror = null;
      this.es.onmessage = null;
      this.es.close();
      this.es = null;
    }
  }

  disconnect(): void {
    this.disposed = true;
    this.connGen += 1;
    this.cleanupSource();
    this.setStatus('closed');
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
