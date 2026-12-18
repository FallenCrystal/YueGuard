import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import {
  isYueGuardApiError,
  type GroupDTO,
  type LoginRequest,
  type RegisterRequest,
  type UserDTO,
  type YueGuardApiClient,
} from '@yueguard/api-client';
import { useM3Snackbar } from '@yueguard/m3';
import { APP_ROLE_STORAGE_KEY, purgeGuardianCredentials } from '../api/clients.ts';

export type AppRole = 'guardian' | 'guarded' | null;
export type GuardianAuthStatus = 'loading' | 'authenticated' | 'unauthenticated' | 'error';

export interface AppAuthContextValue {
  client: YueGuardApiClient;
  status: GuardianAuthStatus;
  user: UserDTO | null;
  group: GroupDTO | null;
  errorMessage: string | null;
  activeRole: AppRole;
  setActiveRole: (role: AppRole) => void;
  login: (req: LoginRequest) => Promise<void>;
  register: (req: RegisterRequest) => Promise<void>;
  logout: () => Promise<void>;
  retrySession: () => Promise<void>;
  refreshSession: () => Promise<void>;
  updateGroupLocal: (updater: (prev: GroupDTO | null) => GroupDTO | null) => void;
  purgeGuardianAuthForGuardedMode: () => void;
}

const AppAuthContext = createContext<AppAuthContextValue | null>(null);

function readSavedRole(): AppRole {
  try {
    const raw = globalThis.localStorage?.getItem(APP_ROLE_STORAGE_KEY);
    if (raw === 'guardian' || raw === 'guarded') return raw;
  } catch {
    // Ignore storage error.
  }
  return null;
}

function writeSavedRole(role: AppRole): void {
  try {
    if (!role) {
      globalThis.localStorage?.removeItem(APP_ROLE_STORAGE_KEY);
    } else {
      globalThis.localStorage?.setItem(APP_ROLE_STORAGE_KEY, role);
    }
  } catch {
    // Ignore storage error.
  }
}

export interface AppAuthProviderProps {
  client: YueGuardApiClient;
  children: React.ReactNode;
}

export function AppAuthProvider({ client, children }: AppAuthProviderProps) {
  const { showSnackbar } = useM3Snackbar();
  const snackbarRef = useRef(showSnackbar);
  snackbarRef.current = showSnackbar;

  const [status, setStatus] = useState<GuardianAuthStatus>(() =>
    client.getAccessToken() ? 'loading' : 'unauthenticated',
  );
  const [user, setUser] = useState<UserDTO | null>(null);
  const [group, setGroup] = useState<GroupDTO | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [activeRole, setActiveRoleState] = useState<AppRole>(() => readSavedRole());

  const hydrationSeqRef = useRef(0);

  const setActiveRole = useCallback((role: AppRole) => {
    setActiveRoleState(role);
    writeSavedRole(role);
  }, []);

  const hydrate = useCallback(async () => {
    const seq = ++hydrationSeqRef.current;
    if (!client.getAccessToken()) {
      setUser(null);
      setGroup(null);
      setErrorMessage(null);
      setStatus('unauthenticated');
      return;
    }
    setStatus('loading');
    setErrorMessage(null);
    try {
      const me = await client.getMe();
      if (hydrationSeqRef.current !== seq) return;
      setUser(me.user);
      setGroup(me.group);
      setStatus('authenticated');
    } catch (err) {
      if (hydrationSeqRef.current !== seq) return;
      if (isYueGuardApiError(err) && (err.status === 401 || err.status === 403)) {
        purgeGuardianCredentials(client);
        setUser(null);
        setGroup(null);
        setErrorMessage(null);
        setStatus('unauthenticated');
        return;
      }
      // Preserve tokens on transient 5xx/network failure so user can retry without re-logging in.
      setErrorMessage(err instanceof Error ? err.message : 'Unable to reach YueGuard server.');
      setStatus('error');
    }
  }, [client]);

  useEffect(() => {
    void hydrate();
  }, [hydrate]);

  useEffect(() => {
    return client.onSessionExpired(() => {
      hydrationSeqRef.current += 1;
      setUser(null);
      setGroup(null);
      setErrorMessage(null);
      setStatus('unauthenticated');
      snackbarRef.current({
        message: 'Guardian session expired. Please sign in again.',
        tone: 'warning',
      });
    });
  }, [client]);

  const login = useCallback(
    async (req: LoginRequest) => {
      hydrationSeqRef.current += 1;
      const res = await client.login(req);
      setUser(res.user);
      setGroup(res.group);
      setErrorMessage(null);
      setStatus('authenticated');
    },
    [client],
  );

  const register = useCallback(
    async (req: RegisterRequest) => {
      hydrationSeqRef.current += 1;
      const res = await client.register(req);
      setUser(res.user);
      setGroup(res.group);
      setErrorMessage(null);
      setStatus('authenticated');
    },
    [client],
  );

  const logout = useCallback(async () => {
    // Atomic zero-bounce logout: synchronously clear React state & storage BEFORE awaiting revoke.
    hydrationSeqRef.current += 1;
    setUser(null);
    setGroup(null);
    setErrorMessage(null);
    setStatus('unauthenticated');
    if (activeRole === 'guardian') {
      setActiveRole(null);
    }
    const revokePromise = client.logout();
    purgeGuardianCredentials(client);
    try {
      await revokePromise;
    } catch {
      // Best-effort server revoke; never purge post-await so an immediate re-login cannot be wiped.
    }
  }, [activeRole, client, setActiveRole]);

  const purgeGuardianAuthForGuardedMode = useCallback(() => {
    hydrationSeqRef.current += 1;
    purgeGuardianCredentials(client);
    setUser(null);
    setGroup(null);
    setErrorMessage(null);
    setStatus('unauthenticated');
    setActiveRole('guarded');
  }, [client, setActiveRole]);

  const updateGroupLocal = useCallback((updater: (prev: GroupDTO | null) => GroupDTO | null) => {
    setGroup((prev) => updater(prev));
  }, []);

  const value = useMemo<AppAuthContextValue>(
    () => ({
      client,
      status,
      user,
      group,
      errorMessage,
      activeRole,
      setActiveRole,
      login,
      register,
      logout,
      retrySession: hydrate,
      refreshSession: hydrate,
      updateGroupLocal,
      purgeGuardianAuthForGuardedMode,
    }),
    [
      client,
      status,
      user,
      group,
      errorMessage,
      activeRole,
      setActiveRole,
      login,
      register,
      logout,
      hydrate,
      updateGroupLocal,
      purgeGuardianAuthForGuardedMode,
    ],
  );

  return <AppAuthContext.Provider value={value}>{children}</AppAuthContext.Provider>;
}

export function useAppAuth(): AppAuthContextValue {
  const ctx = useContext(AppAuthContext);
  if (!ctx) {
    throw new Error('useAppAuth must be used inside AppAuthProvider');
  }
  return ctx;
}
