import React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { render, type RenderResult } from '@testing-library/react';
import {
  MemoryTokenStorage,
  YueGuardApiClient,
  type AuthTokens,
  type RealtimeConnectionStatus,
  type RealtimeEvent,
} from '@yueguard/api-client';
import { M3SnackbarProvider, M3ThemeProvider } from '@yueguard/m3';
import { AdminApp } from '../App.tsx';
import type { RealtimeStreamLike } from '../context/AdminRealtimeContext.tsx';

export class FakeRealtimeStream implements RealtimeStreamLike {
  status: RealtimeConnectionStatus = 'idle';
  connectCalls = 0;
  disconnectCalls = 0;
  private anyListeners = new Set<(event: RealtimeEvent) => void>();
  private statusListeners = new Set<(status: RealtimeConnectionStatus) => void>();

  connect(): void {
    this.connectCalls += 1;
    this.setStatus('open');
  }

  disconnect(): void {
    this.disconnectCalls += 1;
    this.setStatus('closed');
  }

  getStatus(): RealtimeConnectionStatus {
    return this.status;
  }

  onAny(handler: (event: RealtimeEvent) => void): () => void {
    this.anyListeners.add(handler);
    return () => this.anyListeners.delete(handler);
  }

  onStatus(handler: (status: RealtimeConnectionStatus) => void): () => void {
    this.statusListeners.add(handler);
    return () => this.statusListeners.delete(handler);
  }

  setStatus(next: RealtimeConnectionStatus): void {
    this.status = next;
    for (const fn of this.statusListeners) {
      fn(next);
    }
  }

  emit(event: RealtimeEvent): void {
    for (const fn of this.anyListeners) {
      fn(event);
    }
  }
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}

export const ADMIN_ME = {
  user: {
    id: 'usr_admin',
    email: 'admin@yueguard.test',
    display_name: 'System Admin',
    role: 'OWNER' as const,
    is_admin: true,
  },
  group: {
    id: 'grp_admin',
    name: 'Admin Family',
    has_protection_pin: true,
  },
};

export interface RenderAdminOptions {
  initialRoute?: string;
  initialTokens?: AuthTokens | null;
  fetchImpl: typeof fetch;
}

export function renderAdminApp(options: RenderAdminOptions): {
  result: RenderResult;
  client: YueGuardApiClient;
  stream: FakeRealtimeStream;
} {
  const storage = new MemoryTokenStorage(
    options.initialTokens === undefined
      ? { accessToken: 'jwt-admin', refreshToken: 'ref-admin' }
      : options.initialTokens,
  );
  const client = new YueGuardApiClient({
    baseUrl: 'http://127.0.0.1:8080',
    tokenStorage: storage,
    fetchImpl: options.fetchImpl,
  });
  const stream = new FakeRealtimeStream();

  const result = render(
    <M3ThemeProvider>
      <M3SnackbarProvider>
        <MemoryRouter initialEntries={[options.initialRoute ?? '/dashboard']}>
          <AdminApp client={client} createRealtimeClient={() => stream} />
        </MemoryRouter>
      </M3SnackbarProvider>
    </M3ThemeProvider>,
  );

  return { result, client, stream };
}
