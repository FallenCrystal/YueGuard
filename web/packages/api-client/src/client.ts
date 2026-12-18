import { HttpTransport } from './http.ts';
import { LocalStorageTokenStorage, type AuthTokens, type TokenStorage } from './storage.ts';
import type {
  AckAllAlertsResponse,
  AddGroupMemberRequest,
  AdminAuditParams,
  AdminAuditResponse,
  AdminFleetResponse,
  AdminMetricsResponse,
  AdminOverviewResponse,
  AlertEnvelope,
  AppGroup,
  AppInventoryItem,
  AppUsageExportParams,
  AppUsageExportResult,
  AppUsageSummary,
  AppUsageSummaryParams,
  AppUsageTimelineParams,
  AppUsageTimelineResponse,
  AuthResponse,
  CreateAppGroupRequest,
  CreateGrantRequest,
  CreateGrantResponse,
  CreateModuleRequest,
  CreatePolicyRuleRequest,
  CreateUnlockRequestBody,
  DeviceDetail,
  ExtensionConfigResponse,
  GetPolicyResult,
  GroupDetailDTO,
  GroupMemberDetail,
  HealthResponse,
  ListAlertsParams,
  ListAlertsResponse,
  ListAppGroupsResponse,
  ListDeviceAppsResponse,
  ListGroupDevicesResponse,
  ListInterruptionsResponse,
  ListModulesResponse,
  ListUnlockRequestsParams,
  ListUnlockRequestsResponse,
  LoginRequest,
  MeResponse,
  ModuleDescriptor,
  OfflineUnlockCodeResponse,
  OfflineUnlockDurationBucket,
  PairDeviceRequest,
  PairDeviceResponse,
  PairingTokenRequest,
  PairingTokenResponse,
  PatchModuleRequest,
  PauseDeviceRequest,
  PauseDeviceResponse,
  PolicyBundle,
  PolicyConcurrencyOptions,
  PolicyRuleMutationResponse,
  PolicyVersionResponse,
  PostExtensionEventRequest,
  PostExtensionEventResponse,
  ProtectionPINResponse,
  RegisterRequest,
  ResumeDeviceResponse,
  RevokeDeviceResponse,
  SyncDeviceAppsResponse,
  TelemetryBatchRequest,
  TelemetryBatchResponse,
  TokenPairResponse,
  UnlockDecisionRequest,
  UnlockDecisionResponse,
  UnlockRequest,
  UnlockRequestStatus,
  UnpairDeviceRequest,
  UnpairDeviceResponse,
  UpdateAppGroupRequest,
  UpdatePolicyRuleRequest,
  VerifyPinResponse,
} from './types.ts';

export interface YueGuardClientOptions {
  /** Base URL (default '' for same-origin proxy or single-binary embed) */
  baseUrl?: string;
  tokenStorage?: TokenStorage;
  getDeviceToken?: () => string | null;
  onSessionExpired?: () => void;
  onTokensChanged?: (tokens: AuthTokens | null) => void;
  fetchImpl?: typeof fetch;
}

export interface CallAuthOptions {
  token?: string;
  signal?: AbortSignal;
}

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

function buildConcurrencyHeaders(
  concurrency?: PolicyConcurrencyOptions,
): Record<string, string | undefined> | undefined {
  if (!concurrency?.ifMatch) return undefined;
  return { 'If-Match': concurrency.ifMatch };
}

export class YueGuardApiClient {
  readonly transport: HttpTransport;

  constructor(options: YueGuardClientOptions = {}) {
    const tokenStorage = options.tokenStorage ?? new LocalStorageTokenStorage();
    this.transport = new HttpTransport({
      baseUrl: options.baseUrl,
      tokenStorage,
      getDeviceToken: options.getDeviceToken,
      onSessionExpired: options.onSessionExpired,
      onTokensChanged: options.onTokensChanged,
      fetchImpl: options.fetchImpl,
    });
  }

  get baseUrl(): string {
    return this.transport.baseUrl;
  }

  getAccessToken(): string | null {
    return this.transport.getAccessToken();
  }

  getTokens(): AuthTokens | null {
    return this.transport.tokenStorage.getTokens();
  }

  setTokens(tokens: AuthTokens): void {
    this.transport.saveTokens(tokens);
  }

  clearTokens(): void {
    this.transport.clearTokens();
  }

  onSessionExpired(listener: () => void): () => void {
    return this.transport.onSessionExpired(listener);
  }

  // ---- 2.1 System & Health ----

  /** Uses /api/v1/health by default (CORS-enabled on backend). */
  getHealth(signal?: AbortSignal): Promise<HealthResponse> {
    return this.transport.requestJson<HealthResponse>({
      method: 'GET',
      path: '/api/v1/health',
      authMode: 'none',
      signal,
    });
  }

  getHealthz(signal?: AbortSignal): Promise<HealthResponse> {
    return this.transport.requestJson<HealthResponse>({
      method: 'GET',
      path: '/healthz',
      authMode: 'none',
      signal,
    });
  }

  // ---- 2.2 Auth, Guard Groups & Guardian PIN ----

  async register(req: RegisterRequest, signal?: AbortSignal): Promise<AuthResponse> {
    const res = await this.transport.requestJson<AuthResponse>({
      method: 'POST',
      path: '/api/v1/auth/register',
      body: req,
      authMode: 'none',
      signal,
    });
    this.transport.saveTokens({
      accessToken: res.access_token,
      refreshToken: res.refresh_token,
    });
    return res;
  }

  async login(req: LoginRequest, signal?: AbortSignal): Promise<AuthResponse> {
    const res = await this.transport.requestJson<AuthResponse>({
      method: 'POST',
      path: '/api/v1/auth/login',
      body: req,
      authMode: 'none',
      signal,
    });
    this.transport.saveTokens({
      accessToken: res.access_token,
      refreshToken: res.refresh_token,
    });
    return res;
  }

  async refresh(refreshToken?: string): Promise<TokenPairResponse> {
    const tokens = await this.transport.refreshTokensSingleFlight(refreshToken);
    return {
      access_token: tokens.accessToken,
      refresh_token: tokens.refreshToken,
    };
  }

  async logout(refreshToken?: string): Promise<void> {
    const current = this.transport.tokenStorage.getTokens();
    const at = current?.accessToken ?? undefined;
    const rt = refreshToken ?? current?.refreshToken;
    this.transport.clearTokens();
    if (!at && !rt) return;
    try {
      await this.transport.requestJson<void>({
        method: 'POST',
        path: '/api/v1/auth/logout',
        body: rt ? { refresh_token: rt } : {},
        authMode: 'none',
        tokenOverride: at,
      });
    } catch {
      // Best-effort server revoke; local credentials are already cleared
    }
  }

  getMe(signal?: AbortSignal): Promise<MeResponse> {
    return this.transport.requestJson<MeResponse>({
      method: 'GET',
      path: '/api/v1/auth/me',
      authMode: 'user',
      signal,
    });
  }

  getGroup(gid: string, signal?: AbortSignal): Promise<GroupDetailDTO> {
    return this.transport.requestJson<GroupDetailDTO>({
      method: 'GET',
      path: `/api/v1/groups/${enc(gid)}`,
      authMode: 'user',
      signal,
    });
  }

  addGroupMember(
    gid: string,
    req: AddGroupMemberRequest,
    signal?: AbortSignal,
  ): Promise<GroupMemberDetail> {
    return this.transport.requestJson<GroupMemberDetail>({
      method: 'POST',
      path: `/api/v1/groups/${enc(gid)}/members`,
      body: req,
      authMode: 'user',
      signal,
    });
  }

  setProtectionPin(
    gid: string,
    pin: string,
    signal?: AbortSignal,
  ): Promise<ProtectionPINResponse> {
    return this.transport.requestJson<ProtectionPINResponse>({
      method: 'PUT',
      path: `/api/v1/groups/${enc(gid)}/protection-pin`,
      body: { pin },
      authMode: 'user',
      signal,
    });
  }

  // ---- 2.3 Device Pairing & Fleet Management ----

  createPairingToken(
    gid: string,
    req: PairingTokenRequest = {},
    signal?: AbortSignal,
  ): Promise<PairingTokenResponse> {
    return this.transport.requestJson<PairingTokenResponse>({
      method: 'POST',
      path: `/api/v1/groups/${enc(gid)}/pairing-tokens`,
      body: req,
      authMode: 'user',
      signal,
    });
  }

  pairDevice(req: PairDeviceRequest, signal?: AbortSignal): Promise<PairDeviceResponse> {
    return this.transport.requestJson<PairDeviceResponse>({
      method: 'POST',
      path: '/api/v1/devices/pair',
      body: req,
      authMode: 'none',
      signal,
    });
  }

  listGroupDevices(gid: string, signal?: AbortSignal): Promise<ListGroupDevicesResponse> {
    return this.transport.requestJson<ListGroupDevicesResponse>({
      method: 'GET',
      path: `/api/v1/groups/${enc(gid)}/devices`,
      authMode: 'user',
      signal,
    });
  }

  getDevice(id: string, opts?: CallAuthOptions): Promise<DeviceDetail> {
    return this.transport.requestJson<DeviceDetail>({
      method: 'GET',
      path: `/api/v1/devices/${enc(id)}`,
      authMode: 'auto',
      tokenOverride: opts?.token,
      signal: opts?.signal,
    });
  }

  pauseDevice(
    id: string,
    req: PauseDeviceRequest = {},
    signal?: AbortSignal,
  ): Promise<PauseDeviceResponse> {
    return this.transport.requestJson<PauseDeviceResponse>({
      method: 'POST',
      path: `/api/v1/devices/${enc(id)}/pause`,
      body: req,
      authMode: 'user',
      signal,
    });
  }

  resumeDevice(id: string, signal?: AbortSignal): Promise<ResumeDeviceResponse> {
    return this.transport.requestJson<ResumeDeviceResponse>({
      method: 'POST',
      path: `/api/v1/devices/${enc(id)}/resume`,
      authMode: 'user',
      signal,
    });
  }

  unpairDevice(
    id: string,
    req: UnpairDeviceRequest = {},
    opts?: CallAuthOptions,
  ): Promise<UnpairDeviceResponse> {
    return this.transport.requestJson<UnpairDeviceResponse>({
      method: 'POST',
      path: `/api/v1/devices/${enc(id)}/unpair`,
      body: req,
      authMode: 'auto',
      tokenOverride: opts?.token,
      signal: opts?.signal,
    });
  }

  verifyDevicePin(
    id: string,
    pin: string,
    opts?: CallAuthOptions,
  ): Promise<VerifyPinResponse> {
    return this.transport.requestJson<VerifyPinResponse>({
      method: 'POST',
      path: `/api/v1/devices/${enc(id)}/verify-pin`,
      body: { pin },
      authMode: 'auto',
      tokenOverride: opts?.token,
      signal: opts?.signal,
    });
  }

  listDeviceInterruptions(
    id: string,
    limit?: number,
    signal?: AbortSignal,
  ): Promise<ListInterruptionsResponse> {
    return this.transport.requestJson<ListInterruptionsResponse>({
      method: 'GET',
      path: `/api/v1/devices/${enc(id)}/interruptions`,
      query: { limit },
      authMode: 'user',
      signal,
    });
  }

  // ---- 2.4 Generic Versioned Policy & Grants ----

  async getPolicy(
    id: string,
    opts?: CallAuthOptions & { ifNoneMatch?: string },
  ): Promise<GetPolicyResult> {
    const res = await this.transport.rawRequest({
      method: 'GET',
      path: `/api/v1/devices/${enc(id)}/policy`,
      headers: opts?.ifNoneMatch ? { 'If-None-Match': opts.ifNoneMatch } : undefined,
      authMode: 'auto',
      tokenOverride: opts?.token,
      signal: opts?.signal,
    });

    const etagHeader = res.headers.get('ETag') ?? opts?.ifNoneMatch ?? '';
    if (res.status === 304) {
      return { notModified: true, etag: etagHeader };
    }

    const bundle = (await res.json()) as PolicyBundle;
    return {
      notModified: false,
      etag: etagHeader || `"${bundle.policy_hash}"`,
      bundle,
    };
  }

  createPolicyRule(
    id: string,
    req: CreatePolicyRuleRequest,
    concurrency?: PolicyConcurrencyOptions,
    signal?: AbortSignal,
  ): Promise<PolicyRuleMutationResponse> {
    const body: CreatePolicyRuleRequest = {
      ...req,
      ...(concurrency?.expectedPolicyVersion !== undefined &&
      req.expected_policy_version === undefined
        ? { expected_policy_version: concurrency.expectedPolicyVersion }
        : {}),
    };
    return this.transport.requestJson<PolicyRuleMutationResponse>({
      method: 'POST',
      path: `/api/v1/devices/${enc(id)}/policy/rules`,
      body,
      headers: buildConcurrencyHeaders(concurrency),
      authMode: 'user',
      signal,
    });
  }

  updatePolicyRule(
    id: string,
    ruleId: string,
    req: UpdatePolicyRuleRequest,
    concurrency?: PolicyConcurrencyOptions,
    signal?: AbortSignal,
  ): Promise<PolicyRuleMutationResponse> {
    const body: UpdatePolicyRuleRequest = {
      ...req,
      ...(concurrency?.expectedPolicyVersion !== undefined &&
      req.expected_policy_version === undefined
        ? { expected_policy_version: concurrency.expectedPolicyVersion }
        : {}),
    };
    return this.transport.requestJson<PolicyRuleMutationResponse>({
      method: 'PUT',
      path: `/api/v1/devices/${enc(id)}/policy/rules/${enc(ruleId)}`,
      body,
      headers: buildConcurrencyHeaders(concurrency),
      authMode: 'user',
      signal,
    });
  }

  deletePolicyRule(
    id: string,
    ruleId: string,
    concurrency?: PolicyConcurrencyOptions,
    signal?: AbortSignal,
  ): Promise<PolicyVersionResponse> {
    return this.transport.requestJson<PolicyVersionResponse>({
      method: 'DELETE',
      path: `/api/v1/devices/${enc(id)}/policy/rules/${enc(ruleId)}`,
      query:
        concurrency?.expectedPolicyVersion !== undefined
          ? { expected_policy_version: concurrency.expectedPolicyVersion }
          : undefined,
      headers: buildConcurrencyHeaders(concurrency),
      authMode: 'user',
      signal,
    });
  }

  setExtensionConfig(
    id: string,
    moduleId: string,
    config: Record<string, unknown>,
    concurrency?: PolicyConcurrencyOptions,
    signal?: AbortSignal,
  ): Promise<ExtensionConfigResponse> {
    return this.transport.requestJson<ExtensionConfigResponse>({
      method: 'PUT',
      path: `/api/v1/devices/${enc(id)}/extensions/${enc(moduleId)}/config`,
      body: {
        config,
        ...(concurrency?.expectedPolicyVersion !== undefined
          ? { expected_policy_version: concurrency.expectedPolicyVersion }
          : {}),
      },
      headers: buildConcurrencyHeaders(concurrency),
      authMode: 'user',
      signal,
    });
  }

  createGrant(
    id: string,
    req: CreateGrantRequest,
    signal?: AbortSignal,
  ): Promise<CreateGrantResponse> {
    return this.transport.requestJson<CreateGrantResponse>({
      method: 'POST',
      path: `/api/v1/devices/${enc(id)}/grants`,
      body: req,
      authMode: 'user',
      signal,
    });
  }

  deleteGrant(
    id: string,
    grantId: string,
    signal?: AbortSignal,
  ): Promise<PolicyVersionResponse> {
    return this.transport.requestJson<PolicyVersionResponse>({
      method: 'DELETE',
      path: `/api/v1/devices/${enc(id)}/grants/${enc(grantId)}`,
      authMode: 'user',
      signal,
    });
  }

  generateOfflineUnlockCode(
    id: string,
    durationBucketMin: OfflineUnlockDurationBucket,
    signal?: AbortSignal,
  ): Promise<OfflineUnlockCodeResponse> {
    return this.transport.requestJson<OfflineUnlockCodeResponse>({
      method: 'POST',
      path: `/api/v1/devices/${enc(id)}/offline-unlock-code`,
      body: { duration_bucket_min: durationBucketMin },
      authMode: 'user',
      signal,
    });
  }

  // ---- 2.5 Telemetry, Alerts & Dynamic Extension Modules ----

  ingestTelemetry(
    id: string,
    req: TelemetryBatchRequest,
    opts?: CallAuthOptions,
  ): Promise<TelemetryBatchResponse> {
    return this.transport.requestJson<TelemetryBatchResponse>({
      method: 'POST',
      path: `/api/v1/devices/${enc(id)}/telemetry`,
      body: req,
      authMode: 'device',
      tokenOverride: opts?.token,
      signal: opts?.signal,
    });
  }

  listGroupAlerts(
    gid: string,
    params?: ListAlertsParams,
    signal?: AbortSignal,
  ): Promise<ListAlertsResponse> {
    return this.transport.requestJson<ListAlertsResponse>({
      method: 'GET',
      path: `/api/v1/groups/${enc(gid)}/alerts`,
      query: params
        ? {
            severity: params.severity,
            acknowledged: params.acknowledged,
            device_id: params.device_id,
            module_id: params.module_id,
            limit: params.limit,
          }
        : undefined,
      authMode: 'user',
      signal,
    });
  }

  ackAlert(alertId: string, signal?: AbortSignal): Promise<AlertEnvelope> {
    return this.transport.requestJson<AlertEnvelope>({
      method: 'POST',
      path: `/api/v1/alerts/${enc(alertId)}/ack`,
      authMode: 'user',
      signal,
    });
  }

  ackAllGroupAlerts(gid: string, signal?: AbortSignal): Promise<AckAllAlertsResponse> {
    return this.transport.requestJson<AckAllAlertsResponse>({
      method: 'POST',
      path: `/api/v1/groups/${enc(gid)}/alerts/ack-all`,
      authMode: 'user',
      signal,
    });
  }

  listModules(opts?: CallAuthOptions): Promise<ListModulesResponse> {
    return this.transport.requestJson<ListModulesResponse>({
      method: 'GET',
      path: '/api/v1/modules',
      authMode: 'auto',
      tokenOverride: opts?.token,
      signal: opts?.signal,
    });
  }

  registerModule(req: CreateModuleRequest, signal?: AbortSignal): Promise<ModuleDescriptor> {
    return this.transport.requestJson<ModuleDescriptor>({
      method: 'POST',
      path: '/api/v1/modules',
      body: req,
      authMode: 'user',
      signal,
    });
  }

  patchModule(
    moduleId: string,
    req: PatchModuleRequest,
    signal?: AbortSignal,
  ): Promise<ModuleDescriptor> {
    return this.transport.requestJson<ModuleDescriptor>({
      method: 'PATCH',
      path: `/api/v1/modules/${enc(moduleId)}`,
      body: req,
      authMode: 'user',
      signal,
    });
  }

  postExtensionEvent(
    deviceId: string,
    moduleId: string,
    req: PostExtensionEventRequest,
    opts?: CallAuthOptions,
  ): Promise<PostExtensionEventResponse> {
    return this.transport.requestJson<PostExtensionEventResponse>({
      method: 'POST',
      path: `/api/v1/devices/${enc(deviceId)}/extensions/${enc(moduleId)}/events`,
      body: req,
      authMode: 'auto',
      tokenOverride: opts?.token,
      signal: opts?.signal,
    });
  }

  // ---- 2.6 Built-in `app_usage` Module Routes ----

  syncDeviceApps(
    id: string,
    apps: AppInventoryItem[],
    opts?: CallAuthOptions,
  ): Promise<SyncDeviceAppsResponse> {
    return this.transport.requestJson<SyncDeviceAppsResponse>({
      method: 'PUT',
      path: `/api/v1/modules/app_usage/devices/${enc(id)}/apps`,
      body: { apps },
      authMode: 'device',
      tokenOverride: opts?.token,
      signal: opts?.signal,
    });
  }

  listDeviceApps(id: string, opts?: CallAuthOptions): Promise<ListDeviceAppsResponse> {
    return this.transport.requestJson<ListDeviceAppsResponse>({
      method: 'GET',
      path: `/api/v1/modules/app_usage/devices/${enc(id)}/apps`,
      authMode: 'auto',
      tokenOverride: opts?.token,
      signal: opts?.signal,
    });
  }

  setDeviceAppCategory(
    id: string,
    packageId: string,
    category: string,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    return this.transport.requestJson<Record<string, unknown>>({
      method: 'PUT',
      path: `/api/v1/modules/app_usage/devices/${enc(id)}/apps/${enc(packageId)}/category`,
      body: { category },
      authMode: 'user',
      signal,
    });
  }

  listAppGroups(gid: string, signal?: AbortSignal): Promise<ListAppGroupsResponse> {
    return this.transport.requestJson<ListAppGroupsResponse>({
      method: 'GET',
      path: `/api/v1/modules/app_usage/groups/${enc(gid)}/app-groups`,
      authMode: 'user',
      signal,
    });
  }

  createAppGroup(
    gid: string,
    req: CreateAppGroupRequest,
    signal?: AbortSignal,
  ): Promise<AppGroup> {
    return this.transport.requestJson<AppGroup>({
      method: 'POST',
      path: `/api/v1/modules/app_usage/groups/${enc(gid)}/app-groups`,
      body: req,
      authMode: 'user',
      signal,
    });
  }

  updateAppGroup(
    gid: string,
    appGroupId: string,
    req: UpdateAppGroupRequest,
    signal?: AbortSignal,
  ): Promise<AppGroup> {
    return this.transport.requestJson<AppGroup>({
      method: 'PUT',
      path: `/api/v1/modules/app_usage/groups/${enc(gid)}/app-groups/${enc(appGroupId)}`,
      body: req,
      authMode: 'user',
      signal,
    });
  }

  deleteAppGroup(gid: string, appGroupId: string, signal?: AbortSignal): Promise<void> {
    return this.transport.requestJson<void>({
      method: 'DELETE',
      path: `/api/v1/modules/app_usage/groups/${enc(gid)}/app-groups/${enc(appGroupId)}`,
      authMode: 'user',
      signal,
    });
  }

  getAppUsageSummary(
    id: string,
    params: AppUsageSummaryParams,
    opts?: CallAuthOptions,
  ): Promise<AppUsageSummary> {
    return this.transport.requestJson<AppUsageSummary>({
      method: 'GET',
      path: `/api/v1/modules/app_usage/devices/${enc(id)}/summary`,
      query: {
        period: params.period,
        date: params.date,
      },
      authMode: 'auto',
      tokenOverride: opts?.token,
      signal: opts?.signal,
    });
  }

  getAppUsageTimeline(
    id: string,
    params?: AppUsageTimelineParams,
    opts?: CallAuthOptions,
  ): Promise<AppUsageTimelineResponse> {
    return this.transport.requestJson<AppUsageTimelineResponse>({
      method: 'GET',
      path: `/api/v1/modules/app_usage/devices/${enc(id)}/timeline`,
      query: params
        ? {
            from: params.from,
            to: params.to,
            package_id: params.package_id,
            category: params.category,
            cursor: params.cursor,
            limit: params.limit,
          }
        : undefined,
      authMode: 'auto',
      tokenOverride: opts?.token,
      signal: opts?.signal,
    });
  }

  async exportAppUsage(
    id: string,
    params: AppUsageExportParams,
    signal?: AbortSignal,
  ): Promise<AppUsageExportResult> {
    const res = await this.transport.rawRequest({
      method: 'GET',
      path: `/api/v1/modules/app_usage/devices/${enc(id)}/export`,
      query: {
        format: params.format,
        from: params.from,
        to: params.to,
      },
      headers: {
        Accept: params.format === 'csv' ? 'text/csv' : 'application/json',
      },
      authMode: 'user',
      signal,
    });
    const contentType = res.headers.get('Content-Type') ?? '';
    if (params.format === 'csv' || contentType.includes('text/csv')) {
      const csv = await res.text();
      return { format: 'csv', contentType: contentType || 'text/csv', csv };
    }
    const data: unknown = await res.json();
    return { format: 'json', contentType: contentType || 'application/json', data };
  }

  createUnlockRequest(
    id: string,
    req: CreateUnlockRequestBody,
    opts?: CallAuthOptions,
  ): Promise<UnlockRequest> {
    return this.transport.requestJson<UnlockRequest>({
      method: 'POST',
      path: `/api/v1/modules/app_usage/devices/${enc(id)}/unlock-requests`,
      body: req,
      authMode: 'device',
      tokenOverride: opts?.token,
      signal: opts?.signal,
    });
  }

  listGroupUnlockRequests(
    gid: string,
    statusOrParams?: UnlockRequestStatus | ListUnlockRequestsParams,
    signal?: AbortSignal,
  ): Promise<ListUnlockRequestsResponse> {
    const query =
      typeof statusOrParams === 'string'
        ? { status: statusOrParams }
        : statusOrParams
          ? {
              status: statusOrParams.status,
              device_id: statusOrParams.device_id,
              limit: statusOrParams.limit,
            }
          : undefined;
    return this.transport.requestJson<ListUnlockRequestsResponse>({
      method: 'GET',
      path: `/api/v1/modules/app_usage/groups/${enc(gid)}/unlock-requests`,
      query,
      authMode: 'user',
      signal,
    });
  }

  decideUnlockRequest(
    requestId: string,
    req: UnlockDecisionRequest,
    signal?: AbortSignal,
  ): Promise<UnlockDecisionResponse> {
    return this.transport.requestJson<UnlockDecisionResponse>({
      method: 'POST',
      path: `/api/v1/modules/app_usage/unlock-requests/${enc(requestId)}/decision`,
      body: req,
      authMode: 'user',
      signal,
    });
  }

  // ---- 2.7 Backend Management Console Admin API ----

  getAdminOverview(signal?: AbortSignal): Promise<AdminOverviewResponse> {
    return this.transport.requestJson<AdminOverviewResponse>({
      method: 'GET',
      path: '/api/v1/admin/overview',
      authMode: 'user',
      signal,
    });
  }

  getAdminFleet(signal?: AbortSignal): Promise<AdminFleetResponse> {
    return this.transport.requestJson<AdminFleetResponse>({
      method: 'GET',
      path: '/api/v1/admin/fleet',
      authMode: 'user',
      signal,
    });
  }

  getAdminAudit(
    params?: AdminAuditParams,
    signal?: AbortSignal,
  ): Promise<AdminAuditResponse> {
    return this.transport.requestJson<AdminAuditResponse>({
      method: 'GET',
      path: '/api/v1/admin/audit',
      query: params
        ? {
            severity: params.severity,
            module_id: params.module_id,
            device_id: params.device_id,
            limit: params.limit,
          }
        : undefined,
      authMode: 'user',
      signal,
    });
  }

  getAdminMetrics(signal?: AbortSignal): Promise<AdminMetricsResponse> {
    return this.transport.requestJson<AdminMetricsResponse>({
      method: 'GET',
      path: '/api/v1/admin/metrics',
      authMode: 'user',
      signal,
    });
  }

  revokeAdminDevice(id: string, signal?: AbortSignal): Promise<RevokeDeviceResponse> {
    return this.transport.requestJson<RevokeDeviceResponse>({
      method: 'POST',
      path: `/api/v1/admin/devices/${enc(id)}/revoke`,
      authMode: 'user',
      signal,
    });
  }
}
