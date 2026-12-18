import { normalizeBaseUrl } from './http.ts';
import type { RealtimeConnectionStatus } from './types.ts';

export type WebSocketConstructor = new (url: string, protocols?: string | string[]) => WebSocket;

export function toWsUrl(
  baseUrl: string,
  path: string,
  query?: Record<string, string | undefined | null>,
): string {
  const normalized = normalizeBaseUrl(baseUrl);
  let wsOrigin: string;

  if (normalized) {
    if (normalized.startsWith('https://')) {
      wsOrigin = `wss://${normalized.slice('https://'.length)}`;
    } else if (normalized.startsWith('http://')) {
      wsOrigin = `ws://${normalized.slice('http://'.length)}`;
    } else if (normalized.startsWith('wss://') || normalized.startsWith('ws://')) {
      wsOrigin = normalized;
    } else {
      wsOrigin = `ws://${normalized}`;
    }
  } else if (typeof window !== 'undefined' && window.location?.host) {
    const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    wsOrigin = `${scheme}//${window.location.host}`;
  } else {
    wsOrigin = 'ws://127.0.0.1:8080';
  }

  const params = new URLSearchParams();
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== null && value !== '') {
        params.set(key, value);
      }
    }
  }
  const qs = params.toString();
  return `${wsOrigin}${path}${qs ? `?${qs}` : ''}`;
}

export interface ReconnectingWebSocketOptions {
  baseUrl?: string;
  path: string;
  getToken: () => string | null | Promise<string | null>;
  getExtraQuery?: () => Record<string, string | undefined>;
  WebSocketImpl?: WebSocketConstructor;
  baseDelayMs?: number;
  maxDelayMs?: number;
  maxRetries?: number;
  nonRetryableCodes?: number[];
  onOpen?: () => void;
  onMessage?: (rawData: string) => void;
  onClose?: (code: number, reason: string) => void;
  onStatusChange?: (status: RealtimeConnectionStatus) => void;
}

const DEFAULT_NON_RETRYABLE_CODES = [1000, 4001, 4003, 4004];

export class ReconnectingWebSocket {
  private readonly baseUrl: string;
  private readonly path: string;
  private readonly getToken: () => string | null | Promise<string | null>;
  private readonly getExtraQuery?: () => Record<string, string | undefined>;
  private readonly WebSocketImpl: WebSocketConstructor;
  private readonly baseDelayMs: number;
  private readonly maxDelayMs: number;
  private readonly maxRetries: number;
  private readonly nonRetryableCodes: Set<number>;
  private readonly onOpenCb?: () => void;
  private readonly onMessageCb?: (rawData: string) => void;
  private readonly onCloseCb?: (code: number, reason: string) => void;
  private readonly onStatusChangeCb?: (status: RealtimeConnectionStatus) => void;

  private connGen = 0;
  private disposed = false;
  private attempt = 0;
  private status: RealtimeConnectionStatus = 'idle';
  private ws: WebSocket | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(options: ReconnectingWebSocketOptions) {
    this.baseUrl = options.baseUrl ?? '';
    this.path = options.path;
    this.getToken = options.getToken;
    this.getExtraQuery = options.getExtraQuery;
    this.WebSocketImpl = options.WebSocketImpl ?? globalThis.WebSocket;
    this.baseDelayMs = options.baseDelayMs ?? 500;
    this.maxDelayMs = options.maxDelayMs ?? 15_000;
    this.maxRetries = options.maxRetries ?? Number.POSITIVE_INFINITY;
    this.nonRetryableCodes = new Set(options.nonRetryableCodes ?? DEFAULT_NON_RETRYABLE_CODES);
    this.onOpenCb = options.onOpen;
    this.onMessageCb = options.onMessage;
    this.onCloseCb = options.onClose;
    this.onStatusChangeCb = options.onStatusChange;
  }

  getStatus(): RealtimeConnectionStatus {
    return this.status;
  }

  private setStatus(next: RealtimeConnectionStatus): void {
    if (this.status !== next) {
      this.status = next;
      this.onStatusChangeCb?.(next);
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private closeSocketCleanly(ws: WebSocket, code: number, reason: string): void {
    ws.onmessage = null;
    ws.onerror = null;
    ws.onclose = null;

    // Avoid Chromium's "WebSocket is closed before the connection is established" console warning
    // when React StrictMode mounts/unmounts before the WS handshake completes.
    if (ws.readyState === 0 /* CONNECTING */) {
      ws.onopen = () => {
        try {
          ws.close(code, reason);
        } catch {
          // Ignore close errors on already-closing sockets
        }
      };
      return;
    }

    ws.onopen = null;
    if (ws.readyState === 1 /* OPEN */) {
      try {
        ws.close(code, reason);
      } catch {
        // Ignore close errors
      }
    }
  }

  connect(): void {
    this.disposed = false;
    this.clearReconnectTimer();

    if (this.ws) {
      this.closeSocketCleanly(this.ws, 1000, 'reconnect');
      this.ws = null;
    }

    const gen = ++this.connGen;
    this.setStatus(this.attempt > 0 ? 'reconnecting' : 'connecting');

    let tokenPromise: Promise<string | null>;
    try {
      tokenPromise = Promise.resolve(this.getToken());
    } catch (err) {
      tokenPromise = Promise.reject(err);
    }

    void tokenPromise
      .then((token) => {
        if (this.disposed || gen !== this.connGen) {
          return;
        }
        if (!token) {
          this.setStatus('closed');
          return;
        }

        let socket: WebSocket;
        try {
          const extra = this.getExtraQuery ? this.getExtraQuery() : {};
          const url = toWsUrl(this.baseUrl, this.path, { ...extra, token });
          socket = new this.WebSocketImpl(url);
        } catch {
          this.scheduleReconnect(gen);
          return;
        }
        this.ws = socket;

        socket.onopen = () => {
          if (this.disposed || gen !== this.connGen) {
            try {
              socket.close(1000, 'stale_generation');
            } catch {
              // Ignore
            }
            return;
          }
          this.attempt = 0;
          this.setStatus('open');
          this.onOpenCb?.();
        };

        socket.onmessage = (event: MessageEvent) => {
          if (this.disposed || gen !== this.connGen) return;
          if (typeof event.data === 'string') {
            this.onMessageCb?.(event.data);
          }
        };

        socket.onerror = () => {
          // Close handler will follow and schedule backoff if needed
        };

        socket.onclose = (event: CloseEvent) => {
          if (this.disposed || gen !== this.connGen) return;
          this.ws = null;
          const code = event?.code ?? 1006;
          const reason = event?.reason ?? '';
          this.onCloseCb?.(code, reason);

          if (this.nonRetryableCodes.has(code) || this.attempt >= this.maxRetries) {
            this.setStatus('closed');
            return;
          }

          this.scheduleReconnect(gen);
        };
      })
      .catch(() => {
        if (!this.disposed && gen === this.connGen) {
          this.setStatus('closed');
        }
      });
  }

  private scheduleReconnect(gen: number): void {
    if (this.disposed || gen !== this.connGen) return;
    this.setStatus('reconnecting');
    const expDelay = Math.min(this.maxDelayMs, this.baseDelayMs * Math.pow(2, this.attempt));
    const jittered = Math.round(expDelay * (0.75 + Math.random() * 0.5));
    this.attempt += 1;

    this.clearReconnectTimer();
    this.reconnectTimer = setTimeout(() => {
      if (this.disposed || gen !== this.connGen) return;
      this.connect();
    }, jittered);
  }

  sendJson(payload: unknown): boolean {
    if (!this.ws || this.ws.readyState !== 1 /* OPEN */) {
      return false;
    }
    this.ws.send(JSON.stringify(payload));
    return true;
  }

  disconnect(code = 1000, reason = 'client_disconnect'): void {
    this.disposed = true;
    this.connGen += 1;
    this.attempt = 0;
    this.clearReconnectTimer();

    if (this.ws) {
      const socket = this.ws;
      this.ws = null;
      this.closeSocketCleanly(socket, code, reason);
    }
    this.setStatus('closed');
  }
}
