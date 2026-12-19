// Complete domain DTOs and wire contracts matching PROJECT.md §2–§3 and live Go backend.

export type PresenceState =
  | 'ACTIVE'
  | 'STANDBY'
  | 'DISCONNECT_GRACE'
  | 'INTERRUPTED_KILLED'
  | 'OFFLINE_TIMEOUT'
  | 'PERMISSION_REVOKED'
  | 'PAUSED'
  | 'UNPAIRED';

export const ALL_PRESENCE_STATES: readonly PresenceState[] = [
  'ACTIVE',
  'STANDBY',
  'DISCONNECT_GRACE',
  'INTERRUPTED_KILLED',
  'OFFLINE_TIMEOUT',
  'PERMISSION_REVOKED',
  'PAUSED',
  'UNPAIRED',
] as const;

export type AlertSeverity = 'info' | 'warning' | 'critical';

export type DevicePlatform = 'android' | 'linux' | 'web' | 'ios' | 'sim';

export type GroupRole = 'OWNER' | 'GUARDIAN';

export const WS_CLOSE_CODES = {
  STANDBY_QUIESCE: 4001,
  SUPERSEDED_CONNECTION: 4002,
  DEVICE_UNPAIRED: 4003,
  AUTH_INVALID: 4004,
  MONITORING_PAUSED: 4005,
} as const;

export type DeviceWsCloseCode = (typeof WS_CLOSE_CODES)[keyof typeof WS_CLOSE_CODES];

// ---- 2.1 System & Health ----

export interface HealthResponse {
  status: 'ok' | 'degraded' | string;
  version: string;
  uptime_sec: number;
  db: 'ok' | 'error' | string;
  registered_modules: string[];
  registration_enabled?: boolean;
}

// ---- 2.2 Auth, Guard Groups & Guardian PIN ----

export interface UserDTO {
  id: string;
  email: string;
  display_name: string;
  role: GroupRole | string;
  is_admin: boolean;
}

export interface GroupDTO {
  id: string;
  name: string;
  has_protection_pin: boolean;
  pin_updated_at?: string | null;
}

export interface GroupMemberDetail {
  group_id?: string;
  user_id: string;
  email: string;
  display_name: string;
  role: GroupRole | string;
  joined_at: string;
}

export interface GroupDetailDTO extends GroupDTO {
  members: GroupMemberDetail[];
}

export interface RegisterRequest {
  email: string;
  password: string;
  display_name: string;
  group_name?: string;
}

export interface LoginRequest {
  email: string;
  password: string;
}

export interface AuthResponse {
  user: UserDTO;
  group: GroupDTO;
  access_token: string;
  refresh_token: string;
}

export interface TokenPairResponse {
  access_token: string;
  refresh_token: string;
}

export interface MeResponse {
  user: UserDTO;
  group: GroupDTO;
}

export interface AddGroupMemberRequest {
  email: string;
  role?: GroupRole;
}

export interface ProtectionPINResponse {
  has_protection_pin: boolean;
  pin_updated_at: string;
}

// ---- 2.3 Device Pairing & Fleet Management ----

export interface DevicePermissions {
  usage_stats: boolean;
  overlay: boolean;
  accessibility: boolean;
}

export interface LastExitInfo {
  reason: string;
  exit_ts?: string;
  description?: string;
}

export interface DeviceSummary {
  id: string;
  group_id: string;
  name: string;
  device_name: string;
  platform: DevicePlatform | string;
  app_version: string;
  presence_state: PresenceState;
  policy_version: number;
  capabilities: string[];
  permissions?: DevicePermissions;
  last_seen_at: string | null;
  standby_since: string | null;
  resume_at?: string | null;
  created_at: string;
}

export interface DeviceDetail extends DeviceSummary {
  timezone_offset_min: number;
  active_conn_id: string;
  last_state_change_at: string;
  last_exit_info: LastExitInfo | null;
  policy_hash: string;
  last_synced_version: number;
  last_synced_at: string | null;
  interruption_count: number;
  revoked_at: string | null;
}

export interface PairingTokenRequest {
  ttl_sec?: number;
  label?: string;
}

export interface PairingTokenResponse {
  id?: string;
  code: string;
  qr_uri: string;
  label?: string;
  expires_at: string;
}

export interface PairDeviceRequest {
  code: string;
  device_name: string;
  platform: DevicePlatform;
  app_version?: string;
  capabilities?: string[];
}

export interface PairDeviceResponse {
  device: DeviceSummary;
  device_token: string;
  offline_unlock_secret: string;
  policy_bundle: PolicyBundle;
}

export interface ListGroupDevicesResponse {
  devices: DeviceSummary[];
}

export interface PauseDeviceRequest {
  duration_sec?: number;
  reason?: string;
}

export interface PauseDeviceResponse {
  presence_state: PresenceState;
  resume_at: string | null;
}

export interface ResumeDeviceResponse {
  presence_state: PresenceState;
}

export interface UnpairDeviceRequest {
  pin?: string;
}

export interface UnpairDeviceResponse {
  presence_state: 'UNPAIRED';
}

export interface VerifyPinResponse {
  valid: true;
}

export interface InterruptionLog {
  id: string;
  device_id: string;
  reason: string;
  state_entered: PresenceState;
  started_at: string;
  recovered_at: string | null;
  downtime_ms: number | null;
  last_exit_info: LastExitInfo | null;
  details?: Record<string, unknown>;
}

export interface ListInterruptionsResponse {
  interruptions: InterruptionLog[];
}

// ---- 2.4 Generic Versioned Policy & Grants ----

export interface PolicyRule {
  id: string;
  rule_id: string;
  module_id: string;
  rule_type: string;
  schema_version: number;
  enabled: boolean;
  priority: number;
  payload: Record<string, unknown>;
  created_at?: string;
  updated_at?: string;
}

export interface TemporaryGrant {
  id: string;
  grant_id: string;
  device_id?: string;
  module_id: string;
  grant_type: string;
  duration_sec?: number;
  override_hard_block: boolean;
  expires_at: string;
  created_at?: string;
  payload: Record<string, unknown>;
}

export interface PolicyBundle {
  device_id?: string;
  policy_version: number;
  policy_hash: string;
  updated_at: string;
  rules: PolicyRule[];
  active_grants: TemporaryGrant[];
  extension_configs: Record<string, Record<string, unknown>>;
  guardian_pin_hash?: string;
}

export type GetPolicyResult =
  | { notModified: true; etag: string }
  | { notModified: false; etag: string; bundle: PolicyBundle };

export interface PolicyConcurrencyOptions {
  ifMatch?: string;
  expectedPolicyVersion?: number;
}

export interface CreatePolicyRuleRequest {
  module_id: string;
  rule_type: string;
  schema_version?: number;
  enabled?: boolean;
  priority?: number;
  payload: Record<string, unknown>;
  expected_policy_version?: number;
}

export interface UpdatePolicyRuleRequest {
  module_id?: string;
  rule_type?: string;
  schema_version?: number;
  enabled?: boolean;
  priority?: number;
  payload?: Record<string, unknown>;
  expected_policy_version?: number;
}

export interface PolicyRuleMutationResponse {
  rule: PolicyRule;
  policy_version: number;
  policy_hash: string;
}

export interface PolicyVersionResponse {
  policy_version: number;
  policy_hash: string;
}

export interface ExtensionConfigResponse {
  policy_version: number;
  policy_hash?: string;
  config: Record<string, unknown>;
}

export interface CreateGrantRequest {
  module_id: string;
  grant_type: string;
  duration_sec: number;
  override_hard_block?: boolean;
  payload?: Record<string, unknown>;
}

export interface CreateGrantResponse {
  grant: TemporaryGrant;
  policy_version: number;
  policy_hash?: string;
}

export type OfflineUnlockDurationBucket = 15 | 30 | 60;

export interface OfflineUnlockCodeRequest {
  duration_bucket_min: OfflineUnlockDurationBucket;
}

export interface OfflineUnlockCodeResponse {
  code: string;
  duration_bucket_min: OfflineUnlockDurationBucket;
  valid_until: string;
}

// ---- 2.5 Telemetry, Alerts & Dynamic Extension Modules ----

export interface TelemetryEnvelope {
  event_id: string;
  device_id?: string;
  module_id: string;
  event_type: string;
  schema_version: number;
  occurred_at: string;
  monotonic_ms?: number;
  payload: Record<string, unknown>;
}

export interface TelemetryBatchRequest {
  batch_id: string;
  device_wall_time?: string;
  events: TelemetryEnvelope[];
}

export interface TelemetryBatchResponse {
  batch_id: string;
  accepted: number;
  deduplicated: number;
}

export interface AlertEnvelope {
  id: string;
  alert_id: string;
  group_id: string;
  device_id?: string;
  module_id: string;
  alert_type: string;
  severity: AlertSeverity;
  title: string;
  message: string;
  occurred_at: string;
  acknowledged_at: string | null;
  acknowledged_by?: string;
  payload?: Record<string, unknown>;
}

export interface ListAlertsParams {
  severity?: AlertSeverity;
  acknowledged?: boolean;
  device_id?: string;
  module_id?: string;
  limit?: number;
}

export interface ListAlertsResponse {
  alerts: AlertEnvelope[];
  unacknowledged_count: number;
}

export interface AckAllAlertsResponse {
  acknowledged: number;
}

export type JsonSchemaType =
  | 'object'
  | 'array'
  | 'string'
  | 'number'
  | 'integer'
  | 'boolean'
  | 'null';

export interface JsonSchemaObject {
  type?: JsonSchemaType;
  title?: string;
  description?: string;
  default?: unknown;
  enum?: unknown[];
  required?: string[];
  properties?: Record<string, JsonSchemaObject>;
  additionalProperties?: boolean | JsonSchemaObject;
  items?: JsonSchemaObject;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  [key: string]: unknown;
}

export interface ModuleDescriptor {
  id: string;
  name: string;
  version: string;
  description?: string;
  enabled: boolean;
  builtin: boolean;
  capabilities: string[];
  config_schema?: JsonSchemaObject;
  event_types: string[];
  rule_types?: string[];
  created_at?: string;
  updated_at?: string;
}

export interface ListModulesResponse {
  modules: ModuleDescriptor[];
}

export interface CreateModuleRequest {
  id: string;
  name: string;
  version?: string;
  description?: string;
  enabled?: boolean;
  capabilities?: string[];
  config_schema?: JsonSchemaObject;
  event_types?: string[];
}

export interface PatchModuleRequest {
  enabled?: boolean;
  name?: string;
  version?: string;
  description?: string;
  config_schema?: JsonSchemaObject;
  capabilities?: string[];
  event_types?: string[];
}

export interface PostExtensionEventRequest {
  event_id?: string;
  event_type: string;
  severity?: AlertSeverity;
  title?: string;
  message?: string;
  payload?: Record<string, unknown>;
}

export interface PostExtensionEventResponse {
  event_id: string;
  alert_created: boolean;
}

// ---- 2.6 Built-in `app_usage` Module Routes (Frozen PROJECT.md §2.6) ----

export interface AppInventoryItem {
  package_id: string;
  display_name: string;
  category: string;
  is_system_app: boolean;
  version_name: string;
}

export interface SyncDeviceAppsResponse {
  synced: number;
}

export interface ListDeviceAppsResponse {
  apps: AppInventoryItem[];
  app_groups?: AppGroup[];
}

export interface AppGroup {
  id: string;
  group_id?: string;
  name: string;
  packages: string[];
  created_at?: string;
  updated_at?: string;
}

export interface ListAppGroupsResponse {
  app_groups: AppGroup[];
}

export interface CreateAppGroupRequest {
  name: string;
  packages: string[];
}

export interface UpdateAppGroupRequest {
  name?: string;
  packages?: string[];
}

export type AppUsageSummaryPeriod = 'daily' | 'weekly' | 'monthly';

export interface AppUsageSummaryParams {
  period: AppUsageSummaryPeriod;
  date?: string;
}

export interface AppUsageSummaryAppItem {
  package_id: string;
  display_name: string;
  category: string;
  duration_ms: number;
  launch_count: number;
  daily_limit_sec: number | null;
  utilization_pct: number;
}

export interface AppUsageSummaryCategoryItem {
  category: string;
  duration_ms: number;
  share_pct?: number;
  launch_count?: number;
  app_count?: number;
}

export interface AppUsageDailyBreakdownItem {
  date: string;
  duration_ms: number;
  launch_count?: number;
}

export interface AppUsageSummary {
  period: AppUsageSummaryPeriod;
  date: string;
  start_date?: string;
  end_date?: string;
  total_duration_ms: number;
  prior_period_duration_ms: number;
  delta_ms: number;
  daily_average_ms?: number;
  hourly_ms: number[];
  daily_breakdown: AppUsageDailyBreakdownItem[];
  by_app: AppUsageSummaryAppItem[];
  by_category: AppUsageSummaryCategoryItem[];
}

export interface AppUsageTimelineParams {
  from?: string;
  to?: string;
  package_id?: string;
  category?: string;
  cursor?: string;
  limit?: number;
}

export interface AppUsageTimelineItem {
  id?: string;
  type?: string;
  item_type?: 'session' | 'enforcement' | string;
  event_type?: string;
  rule_id?: string;
  package_id: string;
  display_name?: string;
  category?: string;
  started_at?: string;
  ended_at?: string;
  occurred_at?: string;
  duration_ms?: number;
  decision?: string;
  reason?: string;
  termination_reason?: string;
  payload?: Record<string, unknown>;
}

export interface AppUsageTimelineResponse {
  items: AppUsageTimelineItem[];
  next_cursor: string;
}

export interface AppUsageExportParams {
  format: 'json' | 'csv';
  from?: string;
  to?: string;
}

export type AppUsageExportResult =
  | { format: 'json'; contentType: string; data: unknown }
  | { format: 'csv'; contentType: string; csv: string };

export type UnlockRequestStatus = 'pending' | 'approved' | 'denied' | 'expired';

export interface UnlockRequest {
  id: string;
  device_id: string;
  group_id?: string;
  package_id: string;
  display_name?: string;
  requested_sec: number;
  granted_sec?: number | null;
  grant_id?: string | null;
  reason?: string;
  status: UnlockRequestStatus;
  note?: string;
  decided_by?: string | null;
  decided_at?: string | null;
  created_at: string;
  updated_at?: string;
  expires_at?: string | null;
}

export interface CreateUnlockRequestBody {
  package_id: string;
  requested_sec: number;
  reason?: string;
}

export interface ListUnlockRequestsParams {
  status?: UnlockRequestStatus;
  device_id?: string;
  limit?: number;
}

export interface ListUnlockRequestsResponse {
  unlock_requests: UnlockRequest[];
}

export interface UnlockDecisionRequest {
  decision: 'approve' | 'deny';
  granted_sec?: number;
  override_hard_block?: boolean;
  note?: string;
}

export interface UnlockDecisionResponse {
  unlock_request: UnlockRequest;
  grant: TemporaryGrant | null;
  policy_version: number;
}

// ---- 2.7 Admin Console API ----

export interface AdminOverviewResponse {
  total_devices: number;
  by_state: Record<PresenceState, number>;
  unacknowledged_alerts: number;
  pending_unlock_requests: number;
  registered_modules: number;
  uptime_sec: number;
}

export interface FleetDeviceInspectorItem extends DeviceSummary {
  group_name?: string;
  active_conn_id: string;
  ws_connected: boolean;
  interruption_count: number;
}

export interface AdminFleetResponse {
  devices: FleetDeviceInspectorItem[];
}

export interface AdminAuditParams {
  severity?: AlertSeverity;
  module_id?: string;
  device_id?: string;
  limit?: number;
}

export interface AdminAuditResponse {
  events: AlertEnvelope[];
}

export interface AdminMetricsResponse {
  active_ws_devices: number;
  active_ws_guardians: number;
  active_ws_admins: number;
  total_telemetry_batches: number;
  total_events_ingested: number;
  total_events_deduplicated: number;
  standby_transitions: number;
  kill_detections: number;
  avg_kill_detection_ms: number;
  policy_304_hits: number;
}

export interface RevokeDeviceResponse {
  presence_state: 'UNPAIRED';
}

// ---- 3.1 Device WebSocket Protocol ----

export interface ProtocolConfig {
  heartbeat_interval_sec: number;
  heartbeat_timeout_sec: number;
  grace_window_sec: number;
  batch_flush_interval_sec: number;
  batch_max_events: number;
  standby_debounce_ms: number;
  standby_flush_timeout_ms: number;
}

export interface HelloMessage {
  type: 'hello';
  protocol_version?: number;
  connection_id: string;
  app_version?: string;
  platform?: string;
  capabilities?: string[];
  policy_version: number;
  timezone_offset_min: number;
  device_wall_time?: string;
  monotonic_uptime_ms?: number;
  permissions?: DevicePermissions;
  last_exit_info?: LastExitInfo;
}

export interface PingMessage {
  type: 'ping';
  seq: number;
}

export interface TelemetryBatchMessage {
  type: 'telemetry_batch';
  batch_id: string;
  device_wall_time?: string;
  events: TelemetryEnvelope[];
}

export interface StateTransitionMessage {
  type: 'state_transition';
  state_seq: number;
  to_state: 'STANDBY' | 'ACTIVE' | 'PERMISSION_REVOKED';
  reason?: string;
  missing_permissions?: string[];
  client_ts?: string;
}

export interface ClientTerminatingMessage {
  type: 'client_terminating';
  reason?: string;
  client_ts?: string;
}

export interface PolicyAckMessage {
  type: 'policy_ack';
  policy_version: number;
}

export type DeviceClientMessage =
  | HelloMessage
  | PingMessage
  | TelemetryBatchMessage
  | StateTransitionMessage
  | ClientTerminatingMessage
  | PolicyAckMessage;

export interface HelloAckMessage {
  type: 'hello_ack';
  server_time: string;
  clock_skew_ms: number;
  enabled_capabilities: string[];
  config: ProtocolConfig;
  policy_up_to_date: boolean;
  policy_bundle: PolicyBundle | null;
}

export interface PongMessage {
  type: 'pong';
  seq: number;
  server_time: string;
}

export interface TelemetryAckMessage {
  type: 'telemetry_ack';
  batch_id: string;
  accepted: number;
  deduplicated: number;
}

export interface StandbyAckMessage {
  type: 'standby_ack';
  state_seq: number;
  standby_since: string;
}

export interface PolicyUpdateMessage {
  type: 'policy_update';
  policy_bundle: PolicyBundle;
}

export interface ControlCommandMessage {
  type: 'control_command';
  command_id: string;
  module_id: string;
  command_type: 'pause' | 'resume' | 'unpair' | 'sync_inventory' | string;
  payload?: Record<string, unknown>;
}

export interface WSErrorMessage {
  type: 'error';
  code: string;
  message: string;
}

export type DeviceServerMessage =
  | HelloAckMessage
  | PongMessage
  | TelemetryAckMessage
  | StandbyAckMessage
  | PolicyUpdateMessage
  | ControlCommandMessage
  | WSErrorMessage;

// ---- 3.2 Guardian & Admin Realtime Stream Envelopes ----

export const ALL_REALTIME_EVENT_TYPES = [
  'snapshot',
  'device.presence_changed',
  'alert.created',
  'alert.acknowledged',
  'unlock_request.created',
  'unlock_request.resolved',
  'policy.synced',
  'usage.updated',
  'extension.event',
] as const;

export type RealtimeEventType = (typeof ALL_REALTIME_EVENT_TYPES)[number];

export interface SnapshotPayload {
  devices: DeviceSummary[];
  unacknowledged_alerts: number;
  pending_unlock_requests: number;
}

export interface PresenceChangedPayload {
  device_id: string;
  group_id?: string;
  from_state: PresenceState;
  to_state: PresenceState;
  reason?: string;
  changed_at: string;
  standby_since?: string;
  downtime_ms?: number;
  last_exit_info?: LastExitInfo;
}

export interface AlertAcknowledgedPayload {
  alert_id?: string;
  group_id: string;
  acknowledged_at: string;
  acknowledged_by?: string;
  acknowledged_all?: boolean;
  ack_all?: boolean;
  count?: number;
}

export interface UnlockRequestEventPayload {
  unlock_request: UnlockRequest;
  grant?: TemporaryGrant | null;
  policy_version?: number;
}

export interface PolicySyncedPayload {
  device_id: string;
  policy_version: number;
  synced_at: string;
}

export interface UsageUpdatedPayload {
  device_id: string;
  date: string;
  total_usage_sec: number;
}

export interface ExtensionEventPayload {
  event_id: string;
  device_id: string;
  module_id: string;
  event_type: string;
  severity: AlertSeverity;
  title: string;
  occurred_at: string;
  payload?: Record<string, unknown>;
}

export interface RealtimeEventPayloadMap {
  snapshot: SnapshotPayload;
  'device.presence_changed': PresenceChangedPayload;
  'alert.created': AlertEnvelope;
  'alert.acknowledged': AlertAcknowledgedPayload;
  'unlock_request.created': UnlockRequestEventPayload;
  'unlock_request.resolved': UnlockRequestEventPayload;
  'policy.synced': PolicySyncedPayload;
  'usage.updated': UsageUpdatedPayload;
  'extension.event': ExtensionEventPayload;
}

export interface RealtimeEventEnvelope<T extends RealtimeEventType = RealtimeEventType> {
  type: T;
  group_id?: string;
  timestamp: string;
  payload: RealtimeEventPayloadMap[T];
}

export type RealtimeEvent = {
  [K in RealtimeEventType]: RealtimeEventEnvelope<K>;
}[RealtimeEventType];

export type RealtimeConnectionStatus =
  | 'idle'
  | 'connecting'
  | 'open'
  | 'reconnecting'
  | 'closed';
