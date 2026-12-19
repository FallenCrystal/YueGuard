@file:OptIn(ExperimentalSerializationApi::class)

package com.yueguard.android.net

import java.time.Instant
import java.time.OffsetDateTime
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject

val YueGuardJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    explicitNulls = false
    coerceInputValues = true
}

const val PROTOCOL_VERSION: Int = 1
const val MODULE_ID_APP_USAGE: String = "app_usage"
const val APP_PLATFORM_ANDROID: String = "android"
const val APP_VERSION_NAME: String = "1.0.0"

val DEFAULT_CAPABILITIES: List<String> = listOf(
    "core.presence.v1",
    "core.standby_zero_net.v1",
    "core.policy.v1",
    "core.telemetry.v1",
    "app_usage.recording.v1",
    "app_usage.quota.v1",
    "app_usage.schedule.v1",
    "app_usage.unlock_request.v1",
)

object PresenceStates {
    const val UNPAIRED = "UNPAIRED"
    const val ACTIVE = "ACTIVE"
    const val STANDBY = "STANDBY"
    const val DISCONNECT_GRACE = "DISCONNECT_GRACE"
    const val INTERRUPTED_KILLED = "INTERRUPTED_KILLED"
    const val OFFLINE_TIMEOUT = "OFFLINE_TIMEOUT"
    const val PERMISSION_REVOKED = "PERMISSION_REVOKED"
    const val PAUSED = "PAUSED"

    val ALL: List<String> = listOf(
        ACTIVE,
        STANDBY,
        DISCONNECT_GRACE,
        INTERRUPTED_KILLED,
        OFFLINE_TIMEOUT,
        PERMISSION_REVOKED,
        PAUSED,
        UNPAIRED,
    )
}

object WsCloseCodes {
    const val STANDBY_QUIESCE = 4001
    const val SUPERSEDED_CONNECTION = 4002
    const val DEVICE_UNPAIRED = 4003
    const val AUTH_INVALID = 4004
    const val MONITORING_PAUSED = 4005

    fun reasonFor(code: Int): String = when (code) {
        STANDBY_QUIESCE -> "STANDBY_QUIESCE"
        SUPERSEDED_CONNECTION -> "SUPERSEDED_CONNECTION"
        DEVICE_UNPAIRED -> "DEVICE_UNPAIRED"
        AUTH_INVALID -> "AUTH_INVALID"
        MONITORING_PAUSED -> "MONITORING_PAUSED"
        else -> ""
    }
}

fun formatInstantUtc(epochMs: Long): String = Instant.ofEpochMilli(epochMs).toString()

fun parseInstantUtcMs(rfc3339: String?): Long? {
    val trimmed = rfc3339?.trim()
    if (trimmed.isNullOrEmpty()) return null
    return try {
        OffsetDateTime.parse(trimmed).toInstant().toEpochMilli()
    } catch (_: Exception) {
        try {
            Instant.parse(trimmed).toEpochMilli()
        } catch (_: Exception) {
            null
        }
    }
}

fun deriveWsUrl(serverUrl: String, wsPath: String): String {
    val trimmed = serverUrl.trim().trimEnd('/')
    val schemeConverted = when {
        trimmed.startsWith("https://", ignoreCase = true) -> "wss://" + trimmed.substring(8)
        trimmed.startsWith("http://", ignoreCase = true) -> "ws://" + trimmed.substring(7)
        trimmed.startsWith("wss://", ignoreCase = true) || trimmed.startsWith("ws://", ignoreCase = true) -> trimmed
        else -> "ws://$trimmed"
    }
    val normalizedPath = if (wsPath.startsWith("/")) wsPath else "/$wsPath"
    return schemeConverted + normalizedPath
}

// --- Error Envelope ---

@Serializable
data class ApiErrorDetail(
    val code: String = "UNKNOWN_ERROR",
    val message: String = "",
)

@Serializable
data class ApiErrorEnvelope(
    val error: ApiErrorDetail? = null,
    @SerialName("attempts_remaining") val attemptsRemaining: Int? = null,
    @SerialName("retry_after_sec") val retryAfterSec: Long? = null,
)

class ApiException(
    val statusCode: Int,
    val errorCode: String,
    override val message: String,
    val attemptsRemaining: Int? = null,
    val retryAfterSec: Long? = null,
) : Exception("HTTP $statusCode [$errorCode]: $message")

// --- Health & Auth & Groups ---

@Serializable
data class HealthResponse(
    val status: String = "ok",
    val version: String = "",
    @SerialName("uptime_sec") val uptimeSec: Long = 0,
    val db: String = "ok",
    @SerialName("registered_modules") val registeredModules: List<String> = emptyList(),
    @SerialName("registration_enabled") val registrationEnabled: Boolean = false,
)

@Serializable
data class UserDto(
    val id: String = "",
    val email: String = "",
    @SerialName("display_name") val displayName: String = "",
    val role: String = "OWNER",
    @SerialName("is_admin") val isAdmin: Boolean = false,
)

@Serializable
data class GroupDto(
    val id: String = "",
    val name: String = "",
    @SerialName("has_protection_pin") val hasProtectionPin: Boolean = false,
    @SerialName("pin_updated_at") val pinUpdatedAt: String? = null,
)

@Serializable
data class GroupMemberDetail(
    @SerialName("group_id") val groupId: String = "",
    @SerialName("user_id") val userId: String = "",
    val email: String = "",
    @SerialName("display_name") val displayName: String = "",
    val role: String = "GUARDIAN",
    @SerialName("joined_at") val joinedAt: String = "",
)

@Serializable
data class GroupDetailResponse(
    val id: String = "",
    val name: String = "",
    @SerialName("has_protection_pin") val hasProtectionPin: Boolean = false,
    @SerialName("pin_updated_at") val pinUpdatedAt: String? = null,
    val members: List<GroupMemberDetail> = emptyList(),
)

@Serializable
data class RegisterRequest(
    val email: String,
    val password: String,
    @SerialName("display_name") val displayName: String,
    @SerialName("group_name") val groupName: String? = null,
)

@Serializable
data class LoginRequest(
    val email: String,
    val password: String,
)

@Serializable
data class RefreshRequest(
    @SerialName("refresh_token") val refreshToken: String,
)

@Serializable
data class LogoutRequest(
    @SerialName("refresh_token") val refreshToken: String? = null,
)

@Serializable
data class AuthResponse(
    val user: UserDto,
    val group: GroupDto,
    @SerialName("access_token") val accessToken: String,
    @SerialName("refresh_token") val refreshToken: String,
)

@Serializable
data class RefreshResponse(
    @SerialName("access_token") val accessToken: String,
    @SerialName("refresh_token") val refreshToken: String,
)

@Serializable
data class AuthMeResponse(
    val user: UserDto,
    val group: GroupDto,
)

@Serializable
data class AddGroupMemberRequest(
    val email: String,
    val role: String = "GUARDIAN",
)

@Serializable
data class SetProtectionPinRequest(
    val pin: String,
)

@Serializable
data class ProtectionPinResponse(
    @SerialName("has_protection_pin") val hasProtectionPin: Boolean = true,
    @SerialName("pin_updated_at") val pinUpdatedAt: String = "",
)

// --- Pairing, Devices & Presence ---

@Serializable
data class CreatePairingTokenRequest(
    @SerialName("ttl_sec") val ttlSec: Int? = null,
    val label: String? = null,
)

@Serializable
data class PairingTokenResponse(
    val id: String = "",
    val code: String = "",
    @SerialName("qr_uri") val qrUri: String = "",
    val label: String? = null,
    @SerialName("expires_at") val expiresAt: String = "",
)

@Serializable
data class PairDeviceRequest(
    val code: String,
    @SerialName("device_name") val deviceName: String,
    val platform: String = APP_PLATFORM_ANDROID,
    @SerialName("app_version") val appVersion: String = APP_VERSION_NAME,
    val capabilities: List<String> = DEFAULT_CAPABILITIES,
)

@Serializable
data class DevicePermissions(
    @SerialName("usage_stats") val usageStats: Boolean = true,
    val overlay: Boolean = true,
    val accessibility: Boolean = true,
) {
    fun missingList(): List<String> = buildList {
        if (!usageStats) add("usage_stats")
        if (!overlay) add("overlay")
        if (!accessibility) add("accessibility")
    }

    fun allGranted(): Boolean = usageStats && overlay && accessibility
}

@Serializable
data class LastExitInfo(
    val reason: String,
    @SerialName("exit_ts") val exitTs: String? = null,
    val description: String? = null,
)

@Serializable
data class DeviceSummary(
    val id: String = "",
    @SerialName("group_id") val groupId: String = "",
    val name: String = "",
    @SerialName("device_name") val deviceName: String = "",
    val platform: String = "",
    @SerialName("app_version") val appVersion: String = "",
    @SerialName("presence_state") val presenceState: String = PresenceStates.UNPAIRED,
    @SerialName("policy_version") val policyVersion: Long = 0,
    val capabilities: List<String> = emptyList(),
    val permissions: DevicePermissions? = null,
    @SerialName("last_seen_at") val lastSeenAt: String? = null,
    @SerialName("standby_since") val standbySince: String? = null,
    @SerialName("resume_at") val resumeAt: String? = null,
    @SerialName("created_at") val createdAt: String = "",
) {
    val canonicalName: String
        get() = deviceName.ifBlank { name }.ifBlank { id }
}

@Serializable
data class DeviceDetail(
    val id: String = "",
    @SerialName("group_id") val groupId: String = "",
    val name: String = "",
    @SerialName("device_name") val deviceName: String = "",
    val platform: String = "",
    @SerialName("app_version") val appVersion: String = "",
    @SerialName("presence_state") val presenceState: String = PresenceStates.UNPAIRED,
    @SerialName("policy_version") val policyVersion: Long = 0,
    val capabilities: List<String> = emptyList(),
    val permissions: DevicePermissions? = null,
    @SerialName("last_seen_at") val lastSeenAt: String? = null,
    @SerialName("standby_since") val standbySince: String? = null,
    @SerialName("resume_at") val resumeAt: String? = null,
    @SerialName("created_at") val createdAt: String = "",
    @SerialName("timezone_offset_min") val timezoneOffsetMin: Int = 0,
    @SerialName("active_conn_id") val activeConnId: String = "",
    @SerialName("last_state_change_at") val lastStateChangeAt: String? = null,
    @SerialName("last_exit_info") val lastExitInfo: LastExitInfo? = null,
    @SerialName("policy_hash") val policyHash: String = "",
    @SerialName("last_synced_version") val lastSyncedVersion: Long = 0,
    @SerialName("last_synced_at") val lastSyncedAt: String? = null,
    @SerialName("interruption_count") val interruptionCount: Int = 0,
    @SerialName("revoked_at") val revokedAt: String? = null,
) {
    val canonicalName: String
        get() = deviceName.ifBlank { name }.ifBlank { id }
}

@Serializable
data class DevicesListResponse(
    val devices: List<DeviceSummary> = emptyList(),
)

@Serializable
data class PairDeviceResponse(
    val device: DeviceSummary,
    @SerialName("device_token") val deviceToken: String,
    @SerialName("offline_unlock_secret") val offlineUnlockSecret: String,
    @SerialName("policy_bundle") val policyBundle: PolicyBundle,
)

@Serializable
data class PauseDeviceRequest(
    @SerialName("duration_sec") val durationSec: Long = 1800,
    val reason: String = "",
)

@Serializable
data class PauseDeviceResponse(
    @SerialName("presence_state") val presenceState: String = PresenceStates.PAUSED,
    @SerialName("resume_at") val resumeAt: String? = null,
)

@Serializable
data class ResumeDeviceResponse(
    @SerialName("presence_state") val presenceState: String = PresenceStates.ACTIVE,
)

@Serializable
data class UnpairDeviceRequest(
    val pin: String? = null,
)

@Serializable
data class UnpairDeviceResponse(
    @SerialName("presence_state") val presenceState: String = PresenceStates.UNPAIRED,
)

@Serializable
data class VerifyPinRequest(
    val pin: String,
)

@Serializable
data class VerifyPinResponse(
    val valid: Boolean = false,
)

@Serializable
data class InterruptionLog(
    val id: String = "",
    @SerialName("device_id") val deviceId: String = "",
    val reason: String = "",
    @SerialName("state_entered") val stateEntered: String = "",
    @SerialName("started_at") val startedAt: String = "",
    @SerialName("recovered_at") val recoveredAt: String? = null,
    @SerialName("downtime_ms") val downtimeMs: Long? = null,
    @SerialName("last_exit_info") val lastExitInfo: LastExitInfo? = null,
    val details: JsonObject? = null,
)

@Serializable
data class InterruptionsListResponse(
    val interruptions: List<InterruptionLog> = emptyList(),
)

// --- Policy, Grants & Offline Unlock ---

@Serializable
data class PolicyRule(
    val id: String = "",
    @SerialName("rule_id") val ruleId: String = "",
    @SerialName("module_id") val moduleId: String = MODULE_ID_APP_USAGE,
    @SerialName("rule_type") val ruleType: String = "",
    @SerialName("schema_version") val schemaVersion: Int = 1,
    val enabled: Boolean = true,
    val priority: Int = 100,
    val payload: JsonObject = buildJsonObject {},
    @SerialName("created_at") val createdAt: String? = null,
    @SerialName("updated_at") val updatedAt: String? = null,
) {
    val canonicalId: String
        get() = id.ifBlank { ruleId }
}

@Serializable
data class TemporaryGrant(
    val id: String = "",
    @SerialName("grant_id") val grantId: String = "",
    @SerialName("device_id") val deviceId: String? = null,
    @SerialName("module_id") val moduleId: String = MODULE_ID_APP_USAGE,
    @SerialName("grant_type") val grantType: String = "extra_time",
    @SerialName("duration_sec") val durationSec: Long? = null,
    @SerialName("override_hard_block") val overrideHardBlock: Boolean = false,
    @SerialName("expires_at") val expiresAt: String = "",
    @SerialName("created_at") val createdAt: String? = null,
    val payload: JsonElement? = null,
) {
    val canonicalId: String
        get() = id.ifBlank { grantId }
}

@Serializable
data class PolicyBundle(
    @SerialName("device_id") val deviceId: String? = null,
    @SerialName("policy_version") val policyVersion: Long = 0,
    @SerialName("policy_hash") val policyHash: String = "",
    @SerialName("updated_at") val updatedAt: String = "",
    val rules: List<PolicyRule> = emptyList(),
    @SerialName("active_grants") val activeGrants: List<TemporaryGrant> = emptyList(),
    @SerialName("extension_configs") val extensionConfigs: Map<String, JsonElement> = emptyMap(),
    @SerialName("guardian_pin_hash") val guardianPinHash: String? = null,
)

sealed class PolicyFetchResult {
    data class Updated(val bundle: PolicyBundle, val etag: String?) : PolicyFetchResult()
    data object NotModified : PolicyFetchResult()
}

@Serializable
data class CreatePolicyRuleRequest(
    @SerialName("module_id") val moduleId: String = MODULE_ID_APP_USAGE,
    @SerialName("rule_type") val ruleType: String,
    @SerialName("schema_version") val schemaVersion: Int = 1,
    val enabled: Boolean = true,
    val priority: Int = 100,
    val payload: JsonObject,
    @SerialName("expected_policy_version") val expectedPolicyVersion: Long? = null,
)

@Serializable
data class UpdatePolicyRuleRequest(
    @SerialName("module_id") val moduleId: String? = null,
    @SerialName("rule_type") val ruleType: String? = null,
    @SerialName("schema_version") val schemaVersion: Int? = null,
    val enabled: Boolean? = null,
    val priority: Int? = null,
    val payload: JsonObject? = null,
    @SerialName("expected_policy_version") val expectedPolicyVersion: Long? = null,
)

@Serializable
data class PolicyRuleMutationResponse(
    val rule: PolicyRule,
    @SerialName("policy_version") val policyVersion: Long,
    @SerialName("policy_hash") val policyHash: String = "",
)

@Serializable
data class PolicyVersionResponse(
    @SerialName("policy_version") val policyVersion: Long,
    @SerialName("policy_hash") val policyHash: String = "",
)

@Serializable
data class UpdateExtensionConfigRequest(
    val config: JsonObject,
    @SerialName("expected_policy_version") val expectedPolicyVersion: Long? = null,
)

@Serializable
data class ExtensionConfigResponse(
    @SerialName("policy_version") val policyVersion: Long,
    @SerialName("policy_hash") val policyHash: String = "",
    val config: JsonObject = buildJsonObject {},
)

@Serializable
data class CreateGrantRequest(
    @SerialName("module_id") val moduleId: String = MODULE_ID_APP_USAGE,
    @SerialName("grant_type") val grantType: String = "extra_time",
    @SerialName("duration_sec") val durationSec: Long,
    @SerialName("override_hard_block") val overrideHardBlock: Boolean = false,
    val payload: JsonObject? = null,
)

@Serializable
data class GrantMutationResponse(
    val grant: TemporaryGrant,
    @SerialName("policy_version") val policyVersion: Long,
    @SerialName("policy_hash") val policyHash: String = "",
)

@Serializable
data class OfflineUnlockCodeRequest(
    @SerialName("duration_bucket_min") val durationBucketMin: Int,
)

@Serializable
data class OfflineUnlockCodeResponse(
    val code: String,
    @SerialName("duration_bucket_min") val durationBucketMin: Int,
    @SerialName("valid_until") val validUntil: String,
)

// --- Telemetry, Alerts & Modules ---

@Serializable
data class TelemetryEnvelope(
    @SerialName("event_id") val eventId: String,
    @SerialName("device_id") val deviceId: String,
    @SerialName("module_id") val moduleId: String,
    @SerialName("event_type") val eventType: String,
    @SerialName("schema_version") val schemaVersion: Int = 1,
    @SerialName("occurred_at") val occurredAt: String,
    @SerialName("monotonic_ms") val monotonicMs: Long = 0,
    val payload: JsonObject = buildJsonObject {},
)

@Serializable
data class TelemetryBatchRequest(
    @SerialName("batch_id") val batchId: String,
    @SerialName("device_wall_time") val deviceWallTime: String? = null,
    val events: List<TelemetryEnvelope>,
)

@Serializable
data class TelemetryBatchResponse(
    @SerialName("batch_id") val batchId: String = "",
    val accepted: Int = 0,
    val deduplicated: Int = 0,
)

@Serializable
data class AlertEnvelope(
    val id: String = "",
    @SerialName("alert_id") val alertId: String = "",
    @SerialName("group_id") val groupId: String = "",
    @SerialName("device_id") val deviceId: String? = null,
    @SerialName("module_id") val moduleId: String = "",
    @SerialName("alert_type") val alertType: String = "",
    val severity: String = "info",
    val title: String = "",
    val message: String = "",
    @SerialName("occurred_at") val occurredAt: String = "",
    @SerialName("acknowledged_at") val acknowledgedAt: String? = null,
    @SerialName("acknowledged_by") val acknowledgedBy: String? = null,
    val payload: JsonObject? = null,
) {
    val canonicalId: String
        get() = id.ifBlank { alertId }
}

@Serializable
data class AlertsListResponse(
    val alerts: List<AlertEnvelope> = emptyList(),
    @SerialName("unacknowledged_count") val unacknowledgedCount: Int = 0,
)

@Serializable
data class AckAllResponse(
    val acknowledged: Int = 0,
)

@Serializable
data class DeleteAlertsResponse(
    val deleted: Int = 0,
)

@Serializable
data class ModuleDescriptor(
    val id: String = "",
    val name: String = "",
    val version: String = "1.0.0",
    val description: String = "",
    val enabled: Boolean = true,
    val builtin: Boolean = false,
    val capabilities: List<String> = emptyList(),
    @SerialName("config_schema") val configSchema: JsonObject? = null,
    @SerialName("event_types") val eventTypes: List<String> = emptyList(),
    @SerialName("rule_types") val ruleTypes: List<String> = emptyList(),
)

@Serializable
data class ModulesListResponse(
    val modules: List<ModuleDescriptor> = emptyList(),
)

@Serializable
data class ExtensionEventRequest(
    @SerialName("event_id") val eventId: String? = null,
    @SerialName("event_type") val eventType: String,
    val severity: String = "info",
    val title: String? = null,
    val message: String? = null,
    val payload: JsonObject = buildJsonObject {},
)

@Serializable
data class ExtensionEventResponse(
    @SerialName("event_id") val eventId: String = "",
    @SerialName("alert_created") val alertCreated: Boolean = false,
)

// --- Built-in app_usage Module DTOs ---

@Serializable
data class InstalledAppDto(
    @SerialName("device_id") val deviceId: String? = null,
    @SerialName("package_id") val packageId: String,
    @SerialName("display_name") val displayName: String,
    val category: String = "other",
    @SerialName("category_overridden") val categoryOverridden: Boolean = false,
    @SerialName("is_system_app") val isSystemApp: Boolean = false,
    @SerialName("version_name") val versionName: String = "",
    @SerialName("icon_hash") val iconHash: String? = null,
    @SerialName("updated_at") val updatedAt: String? = null,
)

@Serializable
data class SyncInstalledAppsRequest(
    val apps: List<InstalledAppDto>,
)

@Serializable
data class SyncInstalledAppsResponse(
    val synced: Int = 0,
)

@Serializable
data class AppGroupDto(
    val id: String = "",
    @SerialName("group_id") val groupId: String = "",
    val name: String = "",
    val packages: List<String> = emptyList(),
    @SerialName("created_at") val createdAt: String? = null,
    @SerialName("updated_at") val updatedAt: String? = null,
)

@Serializable
data class DeviceAppsResponse(
    val apps: List<InstalledAppDto> = emptyList(),
    @SerialName("app_groups") val appGroups: List<AppGroupDto> = emptyList(),
)

@Serializable
data class AppGroupsListResponse(
    @SerialName("app_groups") val appGroups: List<AppGroupDto> = emptyList(),
)

@Serializable
data class AppGroupWriteRequest(
    val name: String,
    val packages: List<String>,
)

@Serializable
data class UpdateAppCategoryRequest(
    val category: String,
)

@Serializable
data class DailyBreakdownItem(
    val date: String = "",
    @SerialName("duration_ms") val durationMs: Long = 0,
)

@Serializable
data class AppUsageSummaryItem(
    @SerialName("package_id") val packageId: String = "",
    @SerialName("display_name") val displayName: String = "",
    val category: String = "other",
    @SerialName("duration_ms") val durationMs: Long = 0,
    @SerialName("launch_count") val launchCount: Int = 0,
    @SerialName("daily_limit_sec") val dailyLimitSec: Long? = null,
    @SerialName("utilization_pct") val utilizationPct: Double = 0.0,
)

@Serializable
data class CategoryUsageSummaryItem(
    val category: String = "other",
    @SerialName("duration_ms") val durationMs: Long = 0,
    @SerialName("share_pct") val sharePct: Double = 0.0,
)

@Serializable
data class UsageSummaryResponse(
    val period: String = "daily",
    val date: String = "",
    @SerialName("start_date") val startDate: String = "",
    @SerialName("end_date") val endDate: String = "",
    @SerialName("total_duration_ms") val totalDurationMs: Long = 0,
    @SerialName("prior_period_duration_ms") val priorPeriodDurationMs: Long = 0,
    @SerialName("delta_ms") val deltaMs: Long = 0,
    @SerialName("daily_average_ms") val dailyAverageMs: Long = 0,
    @SerialName("hourly_ms") val hourlyMs: List<Long> = List(24) { 0L },
    @SerialName("daily_breakdown") val dailyBreakdown: List<DailyBreakdownItem> = emptyList(),
    @SerialName("by_app") val byApp: List<AppUsageSummaryItem> = emptyList(),
    @SerialName("by_category") val byCategory: List<CategoryUsageSummaryItem> = emptyList(),
)

@Serializable
data class TimelineItem(
    val id: String = "",
    @SerialName("item_type") val itemType: String = "",
    @SerialName("event_type") val eventType: String = "",
    @SerialName("package_id") val packageId: String = "",
    @SerialName("display_name") val displayName: String = "",
    val category: String = "",
    @SerialName("occurred_at") val occurredAt: String = "",
    @SerialName("started_at") val startedAt: String? = null,
    @SerialName("ended_at") val endedAt: String? = null,
    @SerialName("duration_ms") val durationMs: Long? = null,
    @SerialName("termination_reason") val terminationReason: String? = null,
    @SerialName("rule_id") val ruleId: String? = null,
    val decision: String? = null,
    val reason: String? = null,
    val payload: JsonObject? = null,
)

@Serializable
data class TimelineResponse(
    val items: List<TimelineItem> = emptyList(),
    @SerialName("next_cursor") val nextCursor: String = "",
)

@Serializable
data class CreateUnlockRequestBody(
    @SerialName("package_id") val packageId: String,
    @SerialName("requested_sec") val requestedSec: Long,
    val reason: String = "",
)

@Serializable
data class UnlockRequestDto(
    val id: String = "",
    @SerialName("device_id") val deviceId: String = "",
    @SerialName("group_id") val groupId: String = "",
    @SerialName("package_id") val packageId: String = "",
    @SerialName("requested_sec") val requestedSec: Long = 0,
    val reason: String = "",
    val status: String = "pending",
    @SerialName("granted_sec") val grantedSec: Long? = null,
    @SerialName("grant_id") val grantId: String? = null,
    val note: String = "",
    @SerialName("decided_by") val decidedBy: String? = null,
    @SerialName("decided_at") val decidedAt: String? = null,
    @SerialName("expires_at") val expiresAt: String = "",
    @SerialName("created_at") val createdAt: String = "",
    @SerialName("updated_at") val updatedAt: String = "",
)

@Serializable
data class UnlockRequestsListResponse(
    @SerialName("unlock_requests") val unlockRequests: List<UnlockRequestDto> = emptyList(),
)

@Serializable
data class UnlockDecisionRequest(
    val decision: String, // "approve" | "deny"
    @SerialName("granted_sec") val grantedSec: Long? = null,
    @SerialName("override_hard_block") val overrideHardBlock: Boolean = false,
    val note: String = "",
)

@Serializable
data class UnlockDecisionResponse(
    @SerialName("unlock_request") val unlockRequest: UnlockRequestDto,
    val grant: TemporaryGrant? = null,
    @SerialName("policy_version") val policyVersion: Long = 0,
)

// --- Device WebSocket Flat JSON Frames (NO outer wrapper!) ---

@Serializable
data class ProtocolConfig(
    @SerialName("heartbeat_interval_sec") val heartbeatIntervalSec: Int = 60,
    @SerialName("heartbeat_timeout_sec") val heartbeatTimeoutSec: Int = 135,
    @SerialName("grace_window_sec") val graceWindowSec: Int = 10,
    @SerialName("batch_flush_interval_sec") val batchFlushIntervalSec: Int = 300,
    @SerialName("batch_max_events") val batchMaxEvents: Int = 20,
    @SerialName("standby_debounce_ms") val standbyDebounceMs: Long = 2000L,
    @SerialName("standby_flush_timeout_ms") val standbyFlushTimeoutMs: Long = 2000L,
)

@Serializable
data class HelloMessage(
    val type: String = "hello",
    @SerialName("protocol_version") val protocolVersion: Int = PROTOCOL_VERSION,
    @SerialName("connection_id") val connectionId: String,
    @SerialName("app_version") val appVersion: String = APP_VERSION_NAME,
    val platform: String = APP_PLATFORM_ANDROID,
    val capabilities: List<String> = DEFAULT_CAPABILITIES,
    @SerialName("policy_version") val policyVersion: Long = 0,
    @SerialName("timezone_offset_min") val timezoneOffsetMin: Int = 0,
    @SerialName("device_wall_time") val deviceWallTime: String,
    @SerialName("monotonic_uptime_ms") val monotonicUptimeMs: Long = 0,
    val permissions: DevicePermissions? = null,
    @SerialName("last_exit_info") val lastExitInfo: LastExitInfo? = null,
)

@Serializable
data class HelloAckMessage(
    val type: String = "hello_ack",
    @SerialName("server_time") val serverTime: String = "",
    @SerialName("clock_skew_ms") val clockSkewMs: Long = 0,
    @SerialName("enabled_capabilities") val enabledCapabilities: List<String> = emptyList(),
    val config: ProtocolConfig = ProtocolConfig(),
    @SerialName("policy_up_to_date") val policyUpToDate: Boolean = true,
    @SerialName("policy_bundle") val policyBundle: PolicyBundle? = null,
)

@Serializable
data class PingMessage(
    val type: String = "ping",
    val seq: Long,
)

@Serializable
data class PongMessage(
    val type: String = "pong",
    val seq: Long = 0,
    @SerialName("server_time") val serverTime: String = "",
)

@Serializable
data class TelemetryBatchWsMessage(
    val type: String = "telemetry_batch",
    @SerialName("batch_id") val batchId: String,
    @SerialName("device_wall_time") val deviceWallTime: String,
    val events: List<TelemetryEnvelope>,
)

@Serializable
data class TelemetryAckMessage(
    val type: String = "telemetry_ack",
    @SerialName("batch_id") val batchId: String = "",
    val accepted: Int = 0,
    val deduplicated: Int = 0,
)

@Serializable
data class StateTransitionMessage(
    val type: String = "state_transition",
    @SerialName("state_seq") val stateSeq: Long,
    @SerialName("to_state") val toState: String,
    val reason: String = "",
    @SerialName("missing_permissions") val missingPermissions: List<String>? = null,
    @SerialName("client_ts") val clientTs: String,
)

@Serializable
data class StandbyAckMessage(
    val type: String = "standby_ack",
    @SerialName("state_seq") val stateSeq: Long = 0,
    @SerialName("standby_since") val standbySince: String = "",
)

@Serializable
data class ClientTerminatingMessage(
    val type: String = "client_terminating",
    val reason: String,
    @SerialName("client_ts") val clientTs: String,
)

@Serializable
data class PolicyUpdateMessage(
    val type: String = "policy_update",
    @SerialName("policy_bundle") val policyBundle: PolicyBundle,
)

@Serializable
data class PolicyAckMessage(
    val type: String = "policy_ack",
    @SerialName("policy_version") val policyVersion: Long,
)

@Serializable
data class ControlCommandMessage(
    val type: String = "control_command",
    @SerialName("command_id") val commandId: String = "",
    @SerialName("module_id") val moduleId: String = "core",
    @SerialName("command_type") val commandType: String = "",
    val payload: JsonObject = buildJsonObject {},
)

@Serializable
data class WsErrorMessage(
    val type: String = "error",
    val code: String = "",
    val message: String = "",
)

// --- Guardian Real-Time Stream Envelope ---

@Serializable
data class RealtimeEvent(
    val type: String = "",
    @SerialName("group_id") val groupId: String? = null,
    val timestamp: String = "",
    val payload: JsonObject = buildJsonObject {},
)

@Serializable
data class SnapshotPayload(
    val devices: List<DeviceSummary> = emptyList(),
    @SerialName("unacknowledged_alerts") val unacknowledgedAlerts: Int = 0,
    @SerialName("pending_unlock_requests") val pendingUnlockRequests: Int = 0,
)

@Serializable
data class PresenceChangedPayload(
    @SerialName("device_id") val deviceId: String = "",
    @SerialName("group_id") val groupId: String? = null,
    @SerialName("from_state") val fromState: String = "",
    @SerialName("to_state") val toState: String = "",
    val reason: String? = null,
    @SerialName("changed_at") val changedAt: String = "",
    @SerialName("standby_since") val standbySince: String? = null,
    @SerialName("downtime_ms") val downtimeMs: Long? = null,
    @SerialName("last_exit_info") val lastExitInfo: LastExitInfo? = null,
)

@Serializable
data class AlertAcknowledgedPayload(
    @SerialName("alert_id") val alertId: String? = null,
    @SerialName("group_id") val groupId: String = "",
    @SerialName("acknowledged_at") val acknowledgedAt: String = "",
    @SerialName("acknowledged_by") val acknowledgedBy: String? = null,
    @SerialName("acknowledged_all") val acknowledgedAll: Boolean? = null,
    @SerialName("ack_all") val ackAll: Boolean? = null,
    val count: Int? = null,
) {
    val isAckAll: Boolean
        get() = (acknowledgedAll == true) || (ackAll == true)
}

@Serializable
data class AlertClearedPayload(
    @SerialName("group_id") val groupId: String = "",
    @SerialName("cleared_at") val clearedAt: String = "",
    @SerialName("cleared_by") val clearedBy: String? = null,
    val deleted: Int = 0,
)

@Serializable
data class UnlockRequestCreatedPayload(
    @SerialName("unlock_request") val unlockRequest: UnlockRequestDto,
)

@Serializable
data class UnlockRequestResolvedPayload(
    @SerialName("unlock_request") val unlockRequest: UnlockRequestDto,
    val grant: TemporaryGrant? = null,
    @SerialName("policy_version") val policyVersion: Long? = null,
)

@Serializable
data class PolicySyncedPayload(
    @SerialName("device_id") val deviceId: String = "",
    @SerialName("policy_version") val policyVersion: Long = 0,
    @SerialName("synced_at") val syncedAt: String = "",
)

@Serializable
data class UsageUpdatedPayload(
    @SerialName("device_id") val deviceId: String = "",
    val date: String = "",
    @SerialName("total_usage_sec") val totalUsageSec: Long = 0,
)
