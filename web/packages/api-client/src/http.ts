import { YueGuardApiError, parseApiErrorResponse } from './errors.ts';
import type { AuthTokens, TokenStorage } from './storage.ts';
import type { TokenPairResponse } from './types.ts';

export type AuthMode = 'user' | 'device' | 'none' | 'auto';

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  path: string;
  query?: Record<string, string | number | boolean | undefined | null>;
  body?: unknown;
  headers?: Record<string, string | undefined>;
  authMode?: AuthMode;
  tokenOverride?: string;
  signal?: AbortSignal;
  alreadyRetried?: boolean;
}

export interface HttpTransportOptions {
  baseUrl?: string;
  tokenStorage: TokenStorage;
  getDeviceToken?: () => string | null;
  onSessionExpired?: () => void;
  onTokensChanged?: (tokens: AuthTokens | null) => void;
  fetchImpl?: typeof fetch;
}

export function normalizeBaseUrl(baseUrl?: string): string {
  if (!baseUrl) return '';
  return baseUrl.replace(/\/+$/, '');
}

export function buildQueryString(
  query?: Record<string, string | number | boolean | undefined | null>,
): string {
  if (!query) return '';
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== null && value !== '') {
      params.set(key, String(value));
    }
  }
  const str = params.toString();
  return str ? `?${str}` : '';
}

const NON_REFRESH_AUTH_PATHS = new Set<string>([
  '/api/v1/auth/login',
  '/api/v1/auth/register',
  '/api/v1/auth/refresh',
  '/api/v1/auth/logout',
]);

export class HttpTransport {
  readonly baseUrl: string;
  readonly tokenStorage: TokenStorage;
  private readonly getDeviceToken?: () => string | null;
  private readonly onSessionExpiredCb?: () => void;
  private readonly sessionExpiredListeners = new Set<() => void>();
  private readonly onTokensChanged?: (tokens: AuthTokens | null) => void;
  private readonly fetchImpl: typeof fetch;
  private refreshInFlight: Promise<AuthTokens> | null = null;

  constructor(options: HttpTransportOptions) {
    this.baseUrl = normalizeBaseUrl(options.baseUrl);
    this.tokenStorage = options.tokenStorage;
    this.getDeviceToken = options.getDeviceToken;
    this.onSessionExpiredCb = options.onSessionExpired;
    this.onTokensChanged = options.onTokensChanged;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  }

  onSessionExpired(listener: () => void): () => void {
    this.sessionExpiredListeners.add(listener);
    return () => {
      this.sessionExpiredListeners.delete(listener);
    };
  }

  private notifySessionExpired(): void {
    this.onSessionExpiredCb?.();
    for (const listener of this.sessionExpiredListeners) {
      listener();
    }
  }

  saveTokens(tokens: AuthTokens): void {
    this.tokenStorage.setTokens(tokens);
    this.onTokensChanged?.(tokens);
  }

  clearTokens(): void {
    this.tokenStorage.clearTokens();
    this.onTokensChanged?.(null);
  }

  getAccessToken(): string | null {
    return this.tokenStorage.getTokens()?.accessToken ?? null;
  }

  private resolveBearerToken(
    authMode: AuthMode,
    tokenOverride?: string,
  ): { token: string | null; effectiveUserAuth: boolean } {
    if (tokenOverride) {
      return { token: tokenOverride, effectiveUserAuth: false };
    }
    if (authMode === 'none') {
      return { token: null, effectiveUserAuth: false };
    }
    if (authMode === 'device') {
      return { token: this.getDeviceToken?.() ?? null, effectiveUserAuth: false };
    }
    if (authMode === 'user') {
      return {
        token: this.tokenStorage.getTokens()?.accessToken ?? null,
        effectiveUserAuth: true,
      };
    }
    // authMode === 'auto': prefer user token, fall back to device token
    const userToken = this.tokenStorage.getTokens()?.accessToken ?? null;
    if (userToken) {
      return { token: userToken, effectiveUserAuth: true };
    }
    return { token: this.getDeviceToken?.() ?? null, effectiveUserAuth: false };
  }

  async refreshTokensSingleFlight(explicitRefreshToken?: string): Promise<AuthTokens> {
    if (!explicitRefreshToken && this.refreshInFlight) {
      return this.refreshInFlight;
    }

    const refreshToken =
      explicitRefreshToken ?? this.tokenStorage.getTokens()?.refreshToken ?? '';
    if (!refreshToken) {
      this.clearTokens();
      this.notifySessionExpired();
      throw new YueGuardApiError({
        status: 401,
        code: 'UNAUTHORIZED',
        message: 'No refresh token available',
      });
    }

    const promise = (async (): Promise<AuthTokens> => {
      const url = `${this.baseUrl}/api/v1/auth/refresh`;
      const res = await this.fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({ refresh_token: refreshToken }),
      });

      if (!res.ok) {
        const err = await parseApiErrorResponse(res);
        if (res.status === 401 || res.status === 403) {
          const cur = this.tokenStorage.getTokens();
          if (!cur || cur.refreshToken === refreshToken) {
            this.clearTokens();
            this.notifySessionExpired();
          }
        }
        throw err;
      }

      const data = (await res.json()) as TokenPairResponse;
      const nextTokens: AuthTokens = {
        accessToken: data.access_token,
        refreshToken: data.refresh_token,
      };
      this.saveTokens(nextTokens);
      return nextTokens;
    })();

    if (!explicitRefreshToken) {
      this.refreshInFlight = promise;
      try {
        return await promise;
      } finally {
        if (this.refreshInFlight === promise) {
          this.refreshInFlight = null;
        }
      }
    }

    return promise;
  }

  async rawRequest(options: RequestOptions): Promise<Response> {
    const authMode: AuthMode = options.authMode ?? 'user';
    const method = options.method ?? 'GET';
    const qs = buildQueryString(options.query);
    const url = `${this.baseUrl}${options.path}${qs}`;

    const headers: Record<string, string> = {
      Accept: 'application/json',
    };

    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    const { token, effectiveUserAuth } = this.resolveBearerToken(
      authMode,
      options.tokenOverride,
    );
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    if (options.headers) {
      for (const [k, v] of Object.entries(options.headers)) {
        if (v !== undefined) {
          headers[k] = v;
        }
      }
    }

    const res = await this.fetchImpl(url, {
      method,
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: options.signal,
    });

    if (res.status === 304 || res.ok) {
      return res;
    }

    const apiError = await parseApiErrorResponse(res);

    // Strictly enforce single-flight refresh eligibility:
    // - HTTP 401 ONLY
    // - effective user auth (NOT device token, NOT explicit tokenOverride)
    // - NOT already retried
    // - error.code === 'UNAUTHORIZED' (NEVER retries INVALID_PIN!)
    // - path is NOT a non-refreshable auth endpoint (/login, /register, /refresh, /logout);
    //   protected /api/v1/auth/me IS eligible for transparent single-flight refresh!
    // - refreshToken exists in storage
    const isUserUnauthorized =
      res.status === 401 &&
      effectiveUserAuth &&
      Boolean(token) &&
      apiError.code === 'UNAUTHORIZED' &&
      !NON_REFRESH_AUTH_PATHS.has(options.path);

    const canAttemptRefresh =
      isUserUnauthorized &&
      !options.alreadyRetried &&
      Boolean(this.tokenStorage.getTokens()?.refreshToken);

    if (canAttemptRefresh) {
      const latestToken = this.tokenStorage.getTokens()?.accessToken;
      if (!latestToken || latestToken === token) {
        await this.refreshTokensSingleFlight();
      }
      return this.rawRequest({
        ...options,
        alreadyRetried: true,
      });
    }

    // Unrecoverable 401 UNAUTHORIZED (blank refreshToken OR post-retry 401):
    // expire session iff storage still holds this exact accessToken (never clobber concurrent newer login!).
    if (isUserUnauthorized && this.tokenStorage.getTokens()?.accessToken === token) {
      this.clearTokens();
      this.notifySessionExpired();
    }

    throw apiError;
  }

  async requestJson<T>(options: RequestOptions): Promise<T> {
    const res = await this.rawRequest(options);
    if (res.status === 204) {
      return undefined as T;
    }
    const text = await res.text();
    if (!text) {
      return undefined as T;
    }
    return JSON.parse(text) as T;
  }
}
