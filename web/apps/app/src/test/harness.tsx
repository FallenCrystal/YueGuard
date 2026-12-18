import React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { render } from '@testing-library/react';
import {
  LocalStorageTokenStorage,
  MemoryTokenStorage,
  YueGuardApiClient,
  type DeviceServerMessage,
  type RealtimeConnectionStatus,
  type RealtimeEvent,
} from '@yueguard/api-client';
import { M3SnackbarProvider, M3ThemeProvider } from '@yueguard/m3';
import {
  GUARDIAN_TOKEN_STORAGE_KEY,
  NetworkGateController,
  type FetchLike,
} from '../api/clients.ts';
import type {
  GuardianStreamFactory,
  GuardianStreamLike,
} from '../context/GuardianRealtimeContext.tsx';
import type { DeviceWsLike } from '../context/GuardedRuntimeContext.tsx';
import { UnifiedApp } from '../App.tsx';

export class FakeGuardianStream implements GuardianStreamLike {
  status: RealtimeConnectionStatus = 'idle';
  connected = false;
  disconnected = false;
  private eventListeners = new Set<(event: RealtimeEvent) => void>();
  private statusListeners = new Set<(status: RealtimeConnectionStatus) => void>();

  connect(): void {
    this.connected = true;
    this.setStatus('open');
  }

  disconnect(): void {
    this.disconnected = true;
    this.setStatus('closed');
  }

  getStatus(): RealtimeConnectionStatus {
    return this.status;
  }

  onAny(listener: (event: RealtimeEvent) => void): () => void {
    this.eventListeners.add(listener);
    return () => this.eventListeners.delete(listener);
  }

  onStatus(listener: (status: RealtimeConnectionStatus) => void): () => void {
    this.statusListeners.add(listener);
    return () => this.statusListeners.delete(listener);
  }

  setStatus(next: RealtimeConnectionStatus): void {
    this.status = next;
    for (const fn of this.statusListeners) fn(next);
  }

  emit(event: RealtimeEvent): void {
    for (const fn of this.eventListeners) fn(event);
  }
}

export class FakeDeviceWs implements DeviceWsLike {
  status: RealtimeConnectionStatus = 'idle';
  sentMessages: Array<Record<string, unknown>> = [];
  quiesced = false;
  disconnectCount = 0;
  private msgListeners = new Set<(msg: DeviceServerMessage) => void>();
  private closeListeners = new Set<(code: number, reason: string) => void>();
  private statusListeners = new Set<(status: RealtimeConnectionStatus) => void>();
  autoAckStandby = true;

  connect(): void {
    this.quiesced = false;
    this.setStatus('open');
  }

  disconnect(code = 1000, reason = ''): void {
    this.disconnectCount += 1;
    this.setStatus('closed');
    for (const fn of this.closeListeners) fn(code, reason);
  }

  quiesceForStandby(): void {
    this.quiesced = true;
    this.setStatus('closed');
    for (const fn of this.closeListeners) fn(4001, 'STANDBY_QUIESCE');
  }

  getStatus(): RealtimeConnectionStatus {
    return this.status;
  }

  sendHello(msg: Record<string, unknown>): boolean {
    this.sentMessages.push({ type: 'hello', ...msg });
    return true;
  }

  sendPing(seq: number): boolean {
    this.sentMessages.push({ type: 'ping', seq });
    return true;
  }

  sendTelemetryBatch(msg: Record<string, unknown>): boolean {
    this.sentMessages.push({ type: 'telemetry_batch', ...msg });
    return true;
  }

  sendStateTransition(msg: {
    state_seq: number;
    to_state: 'STANDBY' | 'ACTIVE' | 'PERMISSION_REVOKED';
    reason?: string;
    missing_permissions?: string[];
    client_ts?: string;
  }): boolean {
    this.sentMessages.push({ type: 'state_transition', ...msg });
    if (msg.to_state === 'STANDBY' && this.autoAckStandby) {
      queueMicrotask(() => {
        this.emit({
          type: 'standby_ack',
          state_seq: msg.state_seq,
          standby_since: '2026-12-18T12:00:00Z',
        });
      });
    }
    return true;
  }

  sendClientTerminating(msg?: { reason?: string; client_ts?: string }): boolean {
    this.sentMessages.push({ type: 'client_terminating', ...(msg ?? {}) });
    return true;
  }

  sendPolicyAck(policyVersion: number): boolean {
    this.sentMessages.push({ type: 'policy_ack', policy_version: policyVersion });
    return true;
  }

  onAny(listener: (msg: DeviceServerMessage) => void): () => void {
    this.msgListeners.add(listener);
    return () => this.msgListeners.delete(listener);
  }

  onClose(listener: (code: number, reason: string) => void): () => void {
    this.closeListeners.add(listener);
    return () => this.closeListeners.delete(listener);
  }

  onStatus(listener: (status: RealtimeConnectionStatus) => void): () => void {
    this.statusListeners.add(listener);
    return () => this.statusListeners.delete(listener);
  }

  setStatus(next: RealtimeConnectionStatus): void {
    this.status = next;
    for (const fn of this.statusListeners) fn(next);
  }

  emit(msg: DeviceServerMessage): void {
    for (const fn of this.msgListeners) fn(msg);
  }
}

export function jsonResponse(body: unknown, status = 200, headers?: Record<string, string>): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...(headers ?? {}),
    },
  });
}

export interface RenderAppOptions {
  initialRoute: string;
  guardianFetch: FetchLike;
  guardedFetch?: FetchLike;
  seedGuardianTokens?: boolean;
  networkGate?: NetworkGateController;
  strictMode?: boolean;
  createGuardianStream?: GuardianStreamFactory;
}

export function renderUnifiedApp(opts: RenderAppOptions) {
  const guardianStreams: FakeGuardianStream[] = [];
  const deviceSockets: FakeDeviceWs[] = [];
  const networkGate = opts.networkGate ?? new NetworkGateController();

  const guardianStorage = new LocalStorageTokenStorage(GUARDIAN_TOKEN_STORAGE_KEY);
  if (opts.seedGuardianTokens) {
    guardianStorage.setTokens({
      accessToken: 'guardian-access-jwt',
      refreshToken: 'guardian-refresh-jwt',
    });
  }

  const guardianClient = new YueGuardApiClient({
    baseUrl: 'http://127.0.0.1:8080',
    tokenStorage: guardianStorage,
    fetchImpl: opts.guardianFetch,
  });

  const guardedClient = new YueGuardApiClient({
    baseUrl: 'http://127.0.0.1:8080',
    tokenStorage: new MemoryTokenStorage(null),
    fetchImpl: networkGate.wrapFetch(opts.guardedFetch ?? opts.guardianFetch),
  });

  const tree = (
    <M3ThemeProvider defaultMode="light">
      <M3SnackbarProvider>
        <MemoryRouter initialEntries={[opts.initialRoute]}>
          <UnifiedApp
            guardianClient={guardianClient}
            guardedClient={guardedClient}
            networkGate={networkGate}
            createGuardianStream={
              opts.createGuardianStream ??
              (() => {
                const s = new FakeGuardianStream();
                guardianStreams.push(s);
                return s;
              })
            }
            createDeviceWs={() => {
              const ws = new FakeDeviceWs();
              deviceSockets.push(ws);
              return ws;
            }}
          />
        </MemoryRouter>
      </M3SnackbarProvider>
    </M3ThemeProvider>
  );

  const view = render(opts.strictMode ? <React.StrictMode>{tree}</React.StrictMode> : tree);

  return {
    ...view,
    guardianClient,
    guardedClient,
    networkGate,
    guardianStreams,
    deviceSockets,
  };
}
