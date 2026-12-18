import { ReconnectingWebSocket, type WebSocketConstructor } from './ws-base.ts';
import {
  WS_CLOSE_CODES,
  type ClientTerminatingMessage,
  type ControlCommandMessage,
  type DeviceServerMessage,
  type HelloAckMessage,
  type HelloMessage,
  type PingMessage,
  type PolicyAckMessage,
  type PolicyUpdateMessage,
  type PongMessage,
  type RealtimeConnectionStatus,
  type StandbyAckMessage,
  type StateTransitionMessage,
  type TelemetryAckMessage,
  type TelemetryBatchMessage,
  type WSErrorMessage,
} from './types.ts';

export interface DeviceWsClientOptions {
  baseUrl?: string;
  getDeviceToken: () => string | null | Promise<string | null>;
  WebSocketImpl?: WebSocketConstructor;
  baseDelayMs?: number;
  maxDelayMs?: number;
  maxRetries?: number;
}

export interface DeviceServerMessageMap {
  hello_ack: HelloAckMessage;
  pong: PongMessage;
  telemetry_ack: TelemetryAckMessage;
  standby_ack: StandbyAckMessage;
  policy_update: PolicyUpdateMessage;
  control_command: ControlCommandMessage;
  error: WSErrorMessage;
}

type ServerMessageType = keyof DeviceServerMessageMap;
type TypedHandler<T extends ServerMessageType> = (msg: DeviceServerMessageMap[T]) => void;

export class DeviceWsClient {
  private readonly socket: ReconnectingWebSocket;
  private readonly listeners = new Map<ServerMessageType, Set<TypedHandler<ServerMessageType>>>();
  private readonly anyListeners = new Set<(msg: DeviceServerMessage) => void>();
  private readonly closeListeners = new Set<(code: number, reason: string) => void>();
  private readonly statusListeners = new Set<(status: RealtimeConnectionStatus) => void>();

  constructor(options: DeviceWsClientOptions) {
    this.socket = new ReconnectingWebSocket({
      baseUrl: options.baseUrl,
      path: '/api/v1/ws/device',
      getToken: options.getDeviceToken,
      WebSocketImpl: options.WebSocketImpl,
      baseDelayMs: options.baseDelayMs,
      maxDelayMs: options.maxDelayMs,
      maxRetries: options.maxRetries,
      nonRetryableCodes: [
        1000,
        WS_CLOSE_CODES.STANDBY_QUIESCE,
        WS_CLOSE_CODES.SUPERSEDED_CONNECTION,
        WS_CLOSE_CODES.DEVICE_UNPAIRED,
        WS_CLOSE_CODES.AUTH_INVALID,
        WS_CLOSE_CODES.MONITORING_PAUSED,
      ],
      onMessage: (raw) => this.handleMessage(raw),
      onClose: (code, reason) => {
        for (const fn of this.closeListeners) {
          fn(code, reason);
        }
      },
      onStatusChange: (status) => {
        for (const fn of this.statusListeners) {
          fn(status);
        }
      },
    });
  }

  private handleMessage(raw: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== 'object' || typeof (parsed as DeviceServerMessage).type !== 'string') {
      return;
    }
    const msg = parsed as DeviceServerMessage;
    const set = this.listeners.get(msg.type);
    if (set) {
      for (const fn of set) {
        fn(msg as never);
      }
    }
    for (const fn of this.anyListeners) {
      fn(msg);
    }
  }

  connect(): void {
    this.socket.connect();
  }

  disconnect(code = 1000, reason = 'client_disconnect'): void {
    this.socket.disconnect(code, reason);
  }

  /**
   * Immediately closes the device WebSocket with code 4001 (STANDBY_QUIESCE)
   * and aborts all reconnect timers so strictly zero network traffic occurs in standby.
   */
  quiesceForStandby(): void {
    this.socket.disconnect(WS_CLOSE_CODES.STANDBY_QUIESCE, 'STANDBY_QUIESCE');
  }

  getStatus(): RealtimeConnectionStatus {
    return this.socket.getStatus();
  }

  sendHello(msg: Omit<HelloMessage, 'type'>): boolean {
    return this.socket.sendJson({ type: 'hello', ...msg });
  }

  sendPing(seq: number): boolean {
    const msg: PingMessage = { type: 'ping', seq };
    return this.socket.sendJson(msg);
  }

  sendTelemetryBatch(msg: Omit<TelemetryBatchMessage, 'type'>): boolean {
    return this.socket.sendJson({ type: 'telemetry_batch', ...msg });
  }

  sendStateTransition(msg: Omit<StateTransitionMessage, 'type'>): boolean {
    return this.socket.sendJson({ type: 'state_transition', ...msg });
  }

  sendClientTerminating(msg: Omit<ClientTerminatingMessage, 'type'> = {}): boolean {
    return this.socket.sendJson({ type: 'client_terminating', ...msg });
  }

  sendPolicyAck(policyVersion: number): boolean {
    const msg: PolicyAckMessage = { type: 'policy_ack', policy_version: policyVersion };
    return this.socket.sendJson(msg);
  }

  on<T extends ServerMessageType>(type: T, handler: TypedHandler<T>): () => void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    const wrapped = handler as TypedHandler<ServerMessageType>;
    set.add(wrapped);
    return () => {
      set?.delete(wrapped);
    };
  }

  onAny(handler: (msg: DeviceServerMessage) => void): () => void {
    this.anyListeners.add(handler);
    return () => {
      this.anyListeners.delete(handler);
    };
  }

  onClose(handler: (code: number, reason: string) => void): () => void {
    this.closeListeners.add(handler);
    return () => {
      this.closeListeners.delete(handler);
    };
  }

  onStatus(handler: (status: RealtimeConnectionStatus) => void): () => void {
    this.statusListeners.add(handler);
    return () => {
      this.statusListeners.delete(handler);
    };
  }
}
