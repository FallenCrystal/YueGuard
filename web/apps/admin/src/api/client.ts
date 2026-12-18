import {
  LocalStorageTokenStorage,
  YueGuardApiClient,
} from '@yueguard/api-client';

export const ADMIN_TOKEN_STORAGE_KEY = 'yg_admin_tokens';

export function createAdminApiClient(): YueGuardApiClient {
  const baseUrl = import.meta.env.VITE_API_BASE_URL ?? '';
  return new YueGuardApiClient({
    baseUrl,
    tokenStorage: new LocalStorageTokenStorage(ADMIN_TOKEN_STORAGE_KEY),
  });
}

export const defaultAdminApiClient = createAdminApiClient();
