import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react';
import {
  isYueGuardApiError,
  type AuthResponse,
  type GroupDTO,
  type LoginRequest,
  type RegisterRequest,
  type UserDTO,
  type YueGuardApiClient,
} from '@yueguard/api-client';
import { defaultAdminApiClient } from '../api/client.ts';

export type AdminAuthStatus =
  | 'loading'
  | 'unauthenticated'
  | 'forbidden_non_admin'
  | 'authenticated';

export interface AdminAuthContextValue {
  client: YueGuardApiClient;
  status: AdminAuthStatus;
  user: UserDTO | null;
  group: GroupDTO | null;
  sessionError: string | null;
  explicitLogout: boolean;
  login: (req: LoginRequest) => Promise<AuthResponse>;
  register: (req: RegisterRequest) => Promise<AuthResponse>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
}

const AdminAuthContext = createContext<AdminAuthContextValue | null>(null);

export interface AdminAuthProviderProps {
  client?: YueGuardApiClient;
  children: React.ReactNode;
}

export function AdminAuthProvider({
  client = defaultAdminApiClient,
  children,
}: AdminAuthProviderProps): React.JSX.Element {
  const [status, setStatus] = useState<AdminAuthStatus>(() =>
    client.getAccessToken() ? 'loading' : 'unauthenticated',
  );
  const [user, setUser] = useState<UserDTO | null>(null);
  const [group, setGroup] = useState<GroupDTO | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);
  const [explicitLogout, setExplicitLogout] = useState(false);

  const applyIdentity = useCallback((nextUser: UserDTO, nextGroup: GroupDTO) => {
    setUser(nextUser);
    setGroup(nextGroup);
    setSessionError(null);
    setExplicitLogout(false);
    setStatus(nextUser.is_admin === true ? 'authenticated' : 'forbidden_non_admin');
  }, []);

  const clearSessionState = useCallback(() => {
    setUser(null);
    setGroup(null);
    setStatus('unauthenticated');
  }, []);

  // Immediately clear React auth state whenever HttpTransport detects unrecoverable session expiry
  useEffect(() => {
    return client.onSessionExpired(() => {
      setExplicitLogout(false);
      setSessionError(null);
      clearSessionState();
    });
  }, [client, clearSessionState]);

  const hydrateSession = useCallback(
    async (isCancelled?: () => boolean) => {
      const tokens = client.getTokens();
      if (!tokens?.accessToken) {
        if (!isCancelled?.()) {
          setSessionError(null);
          clearSessionState();
        }
        return;
      }

      if (!isCancelled?.()) {
        setExplicitLogout(false);
        setSessionError(null);
        setStatus('loading');
      }

      try {
        // GET /api/v1/auth/me transparently single-flight refreshes on 401 UNAUTHORIZED
        const me = await client.getMe();
        if (!isCancelled?.()) {
          applyIdentity(me.user, me.group);
        }
      } catch (err) {
        if (isCancelled?.()) return;
        if (isYueGuardApiError(err) && (err.status === 401 || err.status === 403)) {
          client.clearTokens();
          setSessionError(null);
          clearSessionState();
          return;
        }
        // Transient 5xx or network error: preserve persisted tokens in storage so reload/retry recovers cleanly
        setSessionError(
          err instanceof Error ? err.message : 'Unable to reach YueGuard backend',
        );
        clearSessionState();
      }
    },
    [client, applyIdentity, clearSessionState],
  );

  const refreshSession = useCallback(() => hydrateSession(), [hydrateSession]);

  useEffect(() => {
    let cancelled = false;
    void hydrateSession(() => cancelled);
    return () => {
      cancelled = true;
    };
  }, [hydrateSession]);

  const login = useCallback(
    async (req: LoginRequest): Promise<AuthResponse> => {
      const res = await client.login(req);
      applyIdentity(res.user, res.group);
      return res;
    },
    [client, applyIdentity],
  );

  const register = useCallback(
    async (req: RegisterRequest): Promise<AuthResponse> => {
      const res = await client.register(req);
      applyIdentity(res.user, res.group);
      return res;
    },
    [client, applyIdentity],
  );

  const logout = useCallback(async () => {
    setExplicitLogout(true);
    setSessionError(null);
    clearSessionState();
    await client.logout();
  }, [client, clearSessionState]);

  const value = useMemo<AdminAuthContextValue>(
    () => ({
      client,
      status,
      user,
      group,
      sessionError,
      explicitLogout,
      login,
      register,
      logout,
      refreshSession,
    }),
    [
      client,
      status,
      user,
      group,
      sessionError,
      explicitLogout,
      login,
      register,
      logout,
      refreshSession,
    ],
  );

  return <AdminAuthContext.Provider value={value}>{children}</AdminAuthContext.Provider>;
}

export function useAdminAuth(): AdminAuthContextValue {
  const ctx = useContext(AdminAuthContext);
  if (!ctx) {
    throw new Error('useAdminAuth must be used within AdminAuthProvider');
  }
  return ctx;
}
