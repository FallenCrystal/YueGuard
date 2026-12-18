import {
  LocalStorageTokenStorage,
  MemoryTokenStorage,
  YueGuardApiClient,
} from '@yueguard/api-client';

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export const GUARDIAN_TOKEN_STORAGE_KEY = 'yg_app_guardian_tokens';
export const ADMIN_TOKEN_STORAGE_KEY = 'yg_admin_tokens';
export const DEFAULT_TOKEN_STORAGE_KEY = 'yueguard.tokens';
export const GUARDED_STATE_STORAGE_KEY = 'yg_app_guarded_state';
export const APP_ROLE_STORAGE_KEY = 'yg_app_active_role';

export type NetworkGateState = 'ACTIVE_ONLINE' | 'PRE_STANDBY_FLUSH' | 'STANDBY_SILENT';

export class StandbyNetworkBlockedError extends Error {
  readonly code = 'STANDBY_NETWORK_BLOCKED';
  constructor(message = 'Outbound network requests are strictly blocked during Standby.') {
    super(message);
    this.name = 'StandbyNetworkBlockedError';
  }
}

export function isStandbyNetworkBlockedError(err: unknown): err is StandbyNetworkBlockedError {
  return (
    err instanceof StandbyNetworkBlockedError ||
    (err instanceof Error && (err as { code?: string }).code === 'STANDBY_NETWORK_BLOCKED')
  );
}

export interface NetworkGateSnapshot {
  state: NetworkGateState;
  standbyBlockedAttempts: number;
  networkRequestsSent: number;
}

type GateListener = (snap: NetworkGateSnapshot) => void;

export class NetworkGateController {
  private state: NetworkGateState = 'ACTIVE_ONLINE';
  private standbyBlockedAttempts = 0;
  private networkRequestsSent = 0;
  private readonly listeners = new Set<GateListener>();

  getState(): NetworkGateState {
    return this.state;
  }

  getSnapshot(): NetworkGateSnapshot {
    return {
      state: this.state,
      standbyBlockedAttempts: this.standbyBlockedAttempts,
      networkRequestsSent: this.networkRequestsSent,
    };
  }

  setState(next: NetworkGateState): void {
    if (this.state === next) return;
    this.state = next;
    this.emit();
  }

  assertOnline(): void {
    if (this.state === 'STANDBY_SILENT') {
      this.standbyBlockedAttempts += 1;
      this.emit();
      throw new StandbyNetworkBlockedError();
    }
  }

  recordBlockedAttempt(): void {
    this.standbyBlockedAttempts += 1;
    this.emit();
  }

  resetStats(): void {
    this.standbyBlockedAttempts = 0;
    this.networkRequestsSent = 0;
    this.emit();
  }

  subscribe(listener: GateListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  wrapFetch(baseFetch?: FetchLike): FetchLike {
    return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      this.assertOnline();
      this.networkRequestsSent += 1;
      this.emit();
      const fn: FetchLike = baseFetch ?? ((req, opts) => globalThis.fetch(req, opts));
      return fn(input, init);
    };
  }

  private emit(): void {
    const snap = this.getSnapshot();
    for (const fn of this.listeners) {
      try {
        fn(snap);
      } catch {
        // Isolate subscriber errors.
      }
    }
  }
}

export function resolveApiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL;
  if (configured && configured.trim().length > 0) {
    return configured.trim().replace(/\/+$/, '');
  }
  return '';
}

/**
 * Strictly isolated Guardian API client.
 * Uses its own localStorage key ('yg_app_guardian_tokens', separate from admin's 'yg_admin_tokens')
 * and NEVER attaches device tokens.
 */
export function createGuardianApiClient(baseUrl = resolveApiBaseUrl()): YueGuardApiClient {
  return new YueGuardApiClient({
    baseUrl,
    tokenStorage: new LocalStorageTokenStorage(GUARDIAN_TOKEN_STORAGE_KEY),
  });
}

/**
 * Strictly isolated Guarded API client.
 * Holds zero Guardian JWT storage (MemoryTokenStorage(null)), uses explicit device tokens,
 * and routes every HTTP call through NetworkGateController so STANDBY_SILENT sends 0 requests.
 */
export function createGuardedApiClient(
  getDeviceToken: () => string | null,
  networkGate: NetworkGateController,
  baseUrl = resolveApiBaseUrl(),
  baseFetch?: FetchLike,
): YueGuardApiClient {
  return new YueGuardApiClient({
    baseUrl,
    tokenStorage: new MemoryTokenStorage(null),
    getDeviceToken,
    fetchImpl: networkGate.wrapFetch(baseFetch),
  });
}

/**
 * Synchronously purges all same-origin Guardian & Admin JWT credentials from memory and localStorage.
 * Mandatory before entering or rendering any Guarded Mode route (F12 credential isolation).
 */
export function purgeGuardianCredentials(client: YueGuardApiClient): void {
  client.clearTokens();
  try {
    globalThis.localStorage?.removeItem(GUARDIAN_TOKEN_STORAGE_KEY);
    globalThis.localStorage?.removeItem(ADMIN_TOKEN_STORAGE_KEY);
    globalThis.localStorage?.removeItem(DEFAULT_TOKEN_STORAGE_KEY);
  } catch {
    // Ignore restricted storage.
  }
}
