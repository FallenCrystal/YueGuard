export interface AuthTokens {
  accessToken: string;
  refreshToken: string;
}

export interface TokenStorage {
  getTokens(): AuthTokens | null;
  setTokens(tokens: AuthTokens): void;
  clearTokens(): void;
}

export class MemoryTokenStorage implements TokenStorage {
  private tokens: AuthTokens | null;

  constructor(initial: AuthTokens | null = null) {
    this.tokens = initial ? { ...initial } : null;
  }

  getTokens(): AuthTokens | null {
    return this.tokens ? { ...this.tokens } : null;
  }

  setTokens(tokens: AuthTokens): void {
    this.tokens = { ...tokens };
  }

  clearTokens(): void {
    this.tokens = null;
  }
}

export class LocalStorageTokenStorage implements TokenStorage {
  private readonly key: string;
  private memoryFallback: AuthTokens | null = null;

  constructor(key = 'yueguard.tokens') {
    this.key = key;
  }

  getTokens(): AuthTokens | null {
    try {
      if (typeof window === 'undefined' || !window.localStorage) {
        return this.memoryFallback ? { ...this.memoryFallback } : null;
      }
      const raw = window.localStorage.getItem(this.key);
      if (!raw) return null;
      const parsed: unknown = JSON.parse(raw);
      if (
        parsed &&
        typeof parsed === 'object' &&
        typeof (parsed as AuthTokens).accessToken === 'string' &&
        typeof (parsed as AuthTokens).refreshToken === 'string'
      ) {
        const result: AuthTokens = {
          accessToken: (parsed as AuthTokens).accessToken,
          refreshToken: (parsed as AuthTokens).refreshToken,
        };
        this.memoryFallback = result;
        return result;
      }
      return null;
    } catch {
      return this.memoryFallback ? { ...this.memoryFallback } : null;
    }
  }

  setTokens(tokens: AuthTokens): void {
    this.memoryFallback = { ...tokens };
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        window.localStorage.setItem(this.key, JSON.stringify(tokens));
      }
    } catch {
      // Ignore quota / security errors in restricted environments
    }
  }

  clearTokens(): void {
    this.memoryFallback = null;
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        window.localStorage.removeItem(this.key);
      }
    } catch {
      // Ignore storage access errors
    }
  }
}
