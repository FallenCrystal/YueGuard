package com.yueguard.android.net

import com.yueguard.android.engine.NetworkGate
import com.yueguard.android.engine.RawHttpResponse
import java.io.IOException
import java.net.URLEncoder
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.serialization.KSerializer
import kotlinx.serialization.json.JsonObject
import okhttp3.Call
import okhttp3.Callback
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response

/**
 * Typed REST client covering all frozen YueGuard `/api/v1` endpoints.
 * All Guarded device calls route strictly through [deviceGate] so `STANDBY_SILENT`
 * guarantees 0 outbound packets.
 */
class YueGuardClient(
    private val baseUrlProvider: () -> String,
    private val deviceGate: NetworkGate,
    val guardianHttpClient: OkHttpClient = defaultGuardianHttpClient(),
) {
    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        fun defaultGuardianHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .cache(null)
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .build()
    }

    private fun baseUrl(): String = baseUrlProvider().trim().trimEnd('/')

    private fun encodeSegment(seg: String): String =
        URLEncoder.encode(seg, "UTF-8").replace("+", "%20")

    private fun buildUrl(path: String, query: Map<String, String?> = emptyMap()): String {
        val full = baseUrl() + if (path.startsWith("/")) path else "/$path"
        if (query.isEmpty()) return full
        val builder = full.toHttpUrl().newBuilder()
        for ((k, v) in query) {
            if (!v.isNullOrBlank()) {
                builder.addQueryParameter(k, v)
            }
        }
        return builder.build().toString()
    }

    private fun <T> jsonBody(serializer: KSerializer<T>, payload: T): RequestBody =
        YueGuardJson.encodeToString(serializer, payload).toRequestBody(JSON_MEDIA_TYPE)

    private fun emptyJsonBody(): RequestBody = "{}".toRequestBody(JSON_MEDIA_TYPE)

    private suspend fun executeSuspend(
        request: Request,
        useDeviceGate: Boolean,
        allowPreStandby: Boolean = false,
    ): RawHttpResponse {
        if (useDeviceGate) {
            return deviceGate.executeHttpSuspend(request, allowPreStandby = allowPreStandby)
        }
        return suspendCancellableCoroutine { cont ->
            val call = guardianHttpClient.newCall(request)
            cont.invokeOnCancellation { call.cancel() }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    if (cont.isActive) {
                        cont.resumeWithException(e)
                    }
                }

                override fun onResponse(call: Call, response: Response) {
                    if (!cont.isActive) {
                        try {
                            response.close()
                        } catch (_: Exception) {
                        }
                        return
                    }
                    try {
                        val raw = response.use { resp ->
                            RawHttpResponse(
                                code = resp.code,
                                isSuccessful = resp.isSuccessful,
                                body = resp.body?.string().orEmpty(),
                                etag = resp.header("ETag"),
                            )
                        }
                        if (cont.isActive) {
                            cont.resume(raw)
                        }
                    } catch (t: Throwable) {
                        if (cont.isActive) {
                            cont.resumeWithException(t)
                        }
                    }
                }
            })
        }
    }

    private fun throwApiError(code: Int, rawBody: String): Nothing {
        val env = try {
            if (rawBody.isNotBlank()) {
                YueGuardJson.decodeFromString(ApiErrorEnvelope.serializer(), rawBody)
            } else {
                null
            }
        } catch (_: Exception) {
            null
        }
        val errCode = env?.error?.code?.ifBlank { "HTTP_$code" } ?: "HTTP_$code"
        val errMsg = env?.error?.message?.ifBlank { rawBody.take(256) } ?: "HTTP $code"
        throw ApiException(
            statusCode = code,
            errorCode = errCode,
            message = errMsg,
            attemptsRemaining = env?.attemptsRemaining,
            retryAfterSec = env?.retryAfterSec,
        )
    }

    private suspend fun <R> sendJson(
        method: String,
        url: String,
        token: String? = null,
        body: RequestBody? = null,
        extraHeaders: Map<String, String> = emptyMap(),
        useDeviceGate: Boolean = false,
        allowPreStandby: Boolean = false,
        responseSerializer: KSerializer<R>,
    ): R {
        val reqBuilder = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
            .method(method, body)
        if (!token.isNullOrBlank()) {
            reqBuilder.header("Authorization", "Bearer $token")
        }
        for ((k, v) in extraHeaders) {
            reqBuilder.header(k, v)
        }

        val resp = executeSuspend(reqBuilder.build(), useDeviceGate, allowPreStandby)
        if (!resp.isSuccessful) {
            throwApiError(resp.code, resp.body)
        }
        return YueGuardJson.decodeFromString(responseSerializer, resp.body)
    }

    private suspend fun sendNoContent(
        method: String,
        url: String,
        token: String? = null,
        body: RequestBody? = null,
        useDeviceGate: Boolean = false,
    ) {
        val reqBuilder = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
            .method(method, body)
        if (!token.isNullOrBlank()) {
            reqBuilder.header("Authorization", "Bearer $token")
        }
        val resp = executeSuspend(reqBuilder.build(), useDeviceGate)
        if (!resp.isSuccessful) {
            throwApiError(resp.code, resp.body)
        }
    }

    // --- System & Health ---

    suspend fun health(): HealthResponse = sendJson(
        method = "GET",
        url = buildUrl("/healthz"),
        responseSerializer = HealthResponse.serializer(),
    )

    // --- Auth & Groups ---

    suspend fun register(
        email: String,
        password: String,
        displayName: String? = null,
        groupName: String? = null,
    ): AuthResponse {
        val cleanEmail = email.trim()
        val effectiveDisplayName = displayName?.trim()?.takeIf { it.isNotEmpty() }
            ?: cleanEmail.substringBefore('@').ifBlank { "Guardian" }
        return sendJson(
            method = "POST",
            url = buildUrl("/api/v1/auth/register"),
            body = jsonBody(
                RegisterRequest.serializer(),
                RegisterRequest(cleanEmail, password, effectiveDisplayName, groupName?.trim()?.takeIf { it.isNotEmpty() }),
            ),
            responseSerializer = AuthResponse.serializer(),
        )
    }

    suspend fun login(email: String, password: String): AuthResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/auth/login"),
        body = jsonBody(LoginRequest.serializer(), LoginRequest(email, password)),
        responseSerializer = AuthResponse.serializer(),
    )

    suspend fun refresh(refreshToken: String): RefreshResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/auth/refresh"),
        body = jsonBody(RefreshRequest.serializer(), RefreshRequest(refreshToken)),
        responseSerializer = RefreshResponse.serializer(),
    )

    suspend fun logout(accessToken: String, refreshToken: String? = null) = sendNoContent(
        method = "POST",
        url = buildUrl("/api/v1/auth/logout"),
        token = accessToken,
        body = jsonBody(LogoutRequest.serializer(), LogoutRequest(refreshToken)),
    )

    suspend fun me(accessToken: String): AuthMeResponse = sendJson(
        method = "GET",
        url = buildUrl("/api/v1/auth/me"),
        token = accessToken,
        responseSerializer = AuthMeResponse.serializer(),
    )

    suspend fun getGroup(accessToken: String, groupId: String): GroupDetailResponse = sendJson(
        method = "GET",
        url = buildUrl("/api/v1/groups/${encodeSegment(groupId)}"),
        token = accessToken,
        responseSerializer = GroupDetailResponse.serializer(),
    )

    suspend fun addGroupMember(
        accessToken: String,
        groupId: String,
        email: String,
        role: String = "GUARDIAN",
    ): GroupMemberDetail = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/groups/${encodeSegment(groupId)}/members"),
        token = accessToken,
        body = jsonBody(AddGroupMemberRequest.serializer(), AddGroupMemberRequest(email, role)),
        responseSerializer = GroupMemberDetail.serializer(),
    )

    suspend fun setProtectionPin(
        accessToken: String,
        groupId: String,
        pin: String,
    ): ProtectionPinResponse = sendJson(
        method = "PUT",
        url = buildUrl("/api/v1/groups/${encodeSegment(groupId)}/protection-pin"),
        token = accessToken,
        body = jsonBody(SetProtectionPinRequest.serializer(), SetProtectionPinRequest(pin)),
        responseSerializer = ProtectionPinResponse.serializer(),
    )

    // --- Pairing & Devices ---

    suspend fun createPairingToken(
        accessToken: String,
        groupId: String,
        ttlSec: Int = 600,
        label: String? = null,
    ): PairingTokenResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/groups/${encodeSegment(groupId)}/pairing-tokens"),
        token = accessToken,
        body = jsonBody(CreatePairingTokenRequest.serializer(), CreatePairingTokenRequest(ttlSec, label)),
        responseSerializer = PairingTokenResponse.serializer(),
    )

    suspend fun pairDevice(
        code: String,
        deviceName: String,
        platform: String = APP_PLATFORM_ANDROID,
        appVersion: String = APP_VERSION_NAME,
        capabilities: List<String> = DEFAULT_CAPABILITIES,
        useDeviceGate: Boolean = true,
    ): PairDeviceResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/devices/pair"),
        body = jsonBody(
            PairDeviceRequest.serializer(),
            PairDeviceRequest(code.trim(), deviceName.trim(), platform, appVersion, capabilities),
        ),
        useDeviceGate = useDeviceGate,
        responseSerializer = PairDeviceResponse.serializer(),
    )

    suspend fun listDevices(accessToken: String, groupId: String): List<DeviceSummary> = sendJson(
        method = "GET",
        url = buildUrl("/api/v1/groups/${encodeSegment(groupId)}/devices"),
        token = accessToken,
        responseSerializer = DevicesListResponse.serializer(),
    ).devices

    suspend fun getDevice(
        token: String,
        deviceId: String,
        isDeviceToken: Boolean = false,
    ): DeviceDetail = sendJson(
        method = "GET",
        url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}"),
        token = token,
        useDeviceGate = isDeviceToken,
        responseSerializer = DeviceDetail.serializer(),
    )

    suspend fun pauseDevice(
        accessToken: String,
        deviceId: String,
        durationSec: Long = 1800,
        reason: String = "",
    ): PauseDeviceResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/pause"),
        token = accessToken,
        body = jsonBody(PauseDeviceRequest.serializer(), PauseDeviceRequest(durationSec, reason)),
        responseSerializer = PauseDeviceResponse.serializer(),
    )

    suspend fun resumeDevice(accessToken: String, deviceId: String): ResumeDeviceResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/resume"),
        token = accessToken,
        body = emptyJsonBody(),
        responseSerializer = ResumeDeviceResponse.serializer(),
    )

    suspend fun unpairDevice(
        token: String,
        deviceId: String,
        pin: String? = null,
        isDeviceToken: Boolean = false,
    ): UnpairDeviceResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/unpair"),
        token = token,
        body = jsonBody(UnpairDeviceRequest.serializer(), UnpairDeviceRequest(pin)),
        useDeviceGate = isDeviceToken,
        responseSerializer = UnpairDeviceResponse.serializer(),
    )

    suspend fun verifyPin(
        token: String,
        deviceId: String,
        pin: String,
        isDeviceToken: Boolean = true,
    ): VerifyPinResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/verify-pin"),
        token = token,
        body = jsonBody(VerifyPinRequest.serializer(), VerifyPinRequest(pin)),
        useDeviceGate = isDeviceToken,
        responseSerializer = VerifyPinResponse.serializer(),
    )

    suspend fun listInterruptions(
        accessToken: String,
        deviceId: String,
        limit: Int = 50,
    ): List<InterruptionLog> = sendJson(
        method = "GET",
        url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/interruptions", mapOf("limit" to limit.toString())),
        token = accessToken,
        responseSerializer = InterruptionsListResponse.serializer(),
    ).interruptions

    // --- Policy, Grants & Offline Unlock ---

    suspend fun getPolicy(
        token: String,
        deviceId: String,
        isDeviceToken: Boolean = false,
        ifNoneMatchHashOrEtag: String? = null,
    ): PolicyFetchResult {
        val reqBuilder = Request.Builder()
            .url(buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/policy"))
            .header("Accept", "application/json")
            .header("Authorization", "Bearer $token")
            .get()

        if (!ifNoneMatchHashOrEtag.isNullOrBlank()) {
            val trimmed = ifNoneMatchHashOrEtag.trim()
            val formatted = if (trimmed.startsWith("\"") || trimmed.startsWith("W/")) {
                trimmed
            } else {
                "\"$trimmed\""
            }
            reqBuilder.header("If-None-Match", formatted)
        }

        val resp = executeSuspend(reqBuilder.build(), useDeviceGate = isDeviceToken)
        if (resp.code == 304) {
            return PolicyFetchResult.NotModified
        }
        if (!resp.isSuccessful) {
            throwApiError(resp.code, resp.body)
        }
        val bundle = YueGuardJson.decodeFromString(PolicyBundle.serializer(), resp.body)
        return PolicyFetchResult.Updated(bundle, resp.etag)
    }

    suspend fun createPolicyRule(
        accessToken: String,
        deviceId: String,
        request: CreatePolicyRuleRequest,
        ifMatch: String? = null,
    ): PolicyRuleMutationResponse {
        val headers = if (!ifMatch.isNullOrBlank()) mapOf("If-Match" to ifMatch) else emptyMap()
        return sendJson(
            method = "POST",
            url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/policy/rules"),
            token = accessToken,
            body = jsonBody(CreatePolicyRuleRequest.serializer(), request),
            extraHeaders = headers,
            responseSerializer = PolicyRuleMutationResponse.serializer(),
        )
    }

    suspend fun updatePolicyRule(
        accessToken: String,
        deviceId: String,
        ruleId: String,
        request: UpdatePolicyRuleRequest,
        ifMatch: String? = null,
    ): PolicyRuleMutationResponse {
        val headers = if (!ifMatch.isNullOrBlank()) mapOf("If-Match" to ifMatch) else emptyMap()
        return sendJson(
            method = "PUT",
            url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/policy/rules/${encodeSegment(ruleId)}"),
            token = accessToken,
            body = jsonBody(UpdatePolicyRuleRequest.serializer(), request),
            extraHeaders = headers,
            responseSerializer = PolicyRuleMutationResponse.serializer(),
        )
    }

    suspend fun deletePolicyRule(
        accessToken: String,
        deviceId: String,
        ruleId: String,
        expectedPolicyVersion: Long? = null,
        ifMatch: String? = null,
    ): PolicyVersionResponse {
        val query = if (expectedPolicyVersion != null) {
            mapOf("expected_policy_version" to expectedPolicyVersion.toString())
        } else {
            emptyMap()
        }
        val headers = if (!ifMatch.isNullOrBlank()) mapOf("If-Match" to ifMatch) else emptyMap()
        return sendJson(
            method = "DELETE",
            url = buildUrl(
                "/api/v1/devices/${encodeSegment(deviceId)}/policy/rules/${encodeSegment(ruleId)}",
                query,
            ),
            token = accessToken,
            extraHeaders = headers,
            responseSerializer = PolicyVersionResponse.serializer(),
        )
    }

    suspend fun updateExtensionConfig(
        accessToken: String,
        deviceId: String,
        moduleId: String,
        config: JsonObject,
        expectedPolicyVersion: Long? = null,
    ): ExtensionConfigResponse = sendJson(
        method = "PUT",
        url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/extensions/${encodeSegment(moduleId)}/config"),
        token = accessToken,
        body = jsonBody(
            UpdateExtensionConfigRequest.serializer(),
            UpdateExtensionConfigRequest(config, expectedPolicyVersion),
        ),
        responseSerializer = ExtensionConfigResponse.serializer(),
    )

    suspend fun createGrant(
        accessToken: String,
        deviceId: String,
        request: CreateGrantRequest,
    ): GrantMutationResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/grants"),
        token = accessToken,
        body = jsonBody(CreateGrantRequest.serializer(), request),
        responseSerializer = GrantMutationResponse.serializer(),
    )

    suspend fun deleteGrant(
        accessToken: String,
        deviceId: String,
        grantId: String,
    ): PolicyVersionResponse = sendJson(
        method = "DELETE",
        url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/grants/${encodeSegment(grantId)}"),
        token = accessToken,
        responseSerializer = PolicyVersionResponse.serializer(),
    )

    suspend fun generateOfflineUnlockCode(
        accessToken: String,
        deviceId: String,
        durationBucketMin: Int,
    ): OfflineUnlockCodeResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/offline-unlock-code"),
        token = accessToken,
        body = jsonBody(OfflineUnlockCodeRequest.serializer(), OfflineUnlockCodeRequest(durationBucketMin)),
        responseSerializer = OfflineUnlockCodeResponse.serializer(),
    )

    // --- Telemetry, Alerts & Modules ---

    suspend fun sendTelemetryBatch(
        deviceToken: String,
        deviceId: String,
        batch: TelemetryBatchRequest,
        allowPreStandby: Boolean = false,
    ): TelemetryBatchResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/telemetry"),
        token = deviceToken,
        body = jsonBody(TelemetryBatchRequest.serializer(), batch),
        useDeviceGate = true,
        allowPreStandby = allowPreStandby,
        responseSerializer = TelemetryBatchResponse.serializer(),
    )

    suspend fun listAlerts(
        accessToken: String,
        groupId: String,
        severity: String? = null,
        acknowledged: Boolean? = null,
        deviceId: String? = null,
        moduleId: String? = null,
        limit: Int = 50,
    ): AlertsListResponse = sendJson(
        method = "GET",
        url = buildUrl(
            "/api/v1/groups/${encodeSegment(groupId)}/alerts",
            mapOf(
                "severity" to severity,
                "acknowledged" to acknowledged?.toString(),
                "device_id" to deviceId,
                "module_id" to moduleId,
                "limit" to limit.toString(),
            ),
        ),
        token = accessToken,
        responseSerializer = AlertsListResponse.serializer(),
    )

    suspend fun ackAlert(accessToken: String, alertId: String): AlertEnvelope = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/alerts/${encodeSegment(alertId)}/ack"),
        token = accessToken,
        body = emptyJsonBody(),
        responseSerializer = AlertEnvelope.serializer(),
    )

    suspend fun ackAllAlerts(accessToken: String, groupId: String): AckAllResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/groups/${encodeSegment(groupId)}/alerts/ack-all"),
        token = accessToken,
        body = emptyJsonBody(),
        responseSerializer = AckAllResponse.serializer(),
    )

    suspend fun clearGroupAlerts(accessToken: String, groupId: String): DeleteAlertsResponse = sendJson(
        method = "DELETE",
        url = buildUrl("/api/v1/groups/${encodeSegment(groupId)}/alerts"),
        token = accessToken,
        responseSerializer = DeleteAlertsResponse.serializer(),
    )

    suspend fun listModules(token: String, isDeviceToken: Boolean = false): List<ModuleDescriptor> = sendJson(
        method = "GET",
        url = buildUrl("/api/v1/modules"),
        token = token,
        useDeviceGate = isDeviceToken,
        responseSerializer = ModulesListResponse.serializer(),
    ).modules

    suspend fun sendExtensionEvent(
        token: String,
        deviceId: String,
        moduleId: String,
        request: ExtensionEventRequest,
        isDeviceToken: Boolean = true,
    ): ExtensionEventResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/devices/${encodeSegment(deviceId)}/extensions/${encodeSegment(moduleId)}/events"),
        token = token,
        body = jsonBody(ExtensionEventRequest.serializer(), request),
        useDeviceGate = isDeviceToken,
        responseSerializer = ExtensionEventResponse.serializer(),
    )

    // --- Built-in app_usage Module Routes ---

    suspend fun syncInstalledApps(
        deviceToken: String,
        deviceId: String,
        apps: List<InstalledAppDto>,
    ): SyncInstalledAppsResponse = sendJson(
        method = "PUT",
        url = buildUrl("/api/v1/modules/app_usage/devices/${encodeSegment(deviceId)}/apps"),
        token = deviceToken,
        body = jsonBody(SyncInstalledAppsRequest.serializer(), SyncInstalledAppsRequest(apps)),
        useDeviceGate = true,
        responseSerializer = SyncInstalledAppsResponse.serializer(),
    )

    suspend fun getDeviceApps(
        token: String,
        deviceId: String,
        isDeviceToken: Boolean = false,
    ): DeviceAppsResponse = sendJson(
        method = "GET",
        url = buildUrl("/api/v1/modules/app_usage/devices/${encodeSegment(deviceId)}/apps"),
        token = token,
        useDeviceGate = isDeviceToken,
        responseSerializer = DeviceAppsResponse.serializer(),
    )

    suspend fun updateAppCategory(
        accessToken: String,
        deviceId: String,
        packageId: String,
        category: String,
    ) = sendNoContent(
        method = "PUT",
        url = buildUrl(
            "/api/v1/modules/app_usage/devices/${encodeSegment(deviceId)}/apps/${encodeSegment(packageId)}/category"
        ),
        token = accessToken,
        body = jsonBody(UpdateAppCategoryRequest.serializer(), UpdateAppCategoryRequest(category)),
    )

    suspend fun listAppGroups(accessToken: String, groupId: String): List<AppGroupDto> = sendJson(
        method = "GET",
        url = buildUrl("/api/v1/modules/app_usage/groups/${encodeSegment(groupId)}/app-groups"),
        token = accessToken,
        responseSerializer = AppGroupsListResponse.serializer(),
    ).appGroups

    suspend fun createAppGroup(
        accessToken: String,
        groupId: String,
        name: String,
        packages: List<String>,
    ): AppGroupDto = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/modules/app_usage/groups/${encodeSegment(groupId)}/app-groups"),
        token = accessToken,
        body = jsonBody(AppGroupWriteRequest.serializer(), AppGroupWriteRequest(name, packages)),
        responseSerializer = AppGroupDto.serializer(),
    )

    suspend fun deleteAppGroup(accessToken: String, groupId: String, appGroupId: String) = sendNoContent(
        method = "DELETE",
        url = buildUrl("/api/v1/modules/app_usage/groups/${encodeSegment(groupId)}/app-groups/${encodeSegment(appGroupId)}"),
        token = accessToken,
    )

    suspend fun getUsageSummary(
        token: String,
        deviceId: String,
        period: String = "daily",
        date: String? = null,
        isDeviceToken: Boolean = false,
    ): UsageSummaryResponse = sendJson(
        method = "GET",
        url = buildUrl(
            "/api/v1/modules/app_usage/devices/${encodeSegment(deviceId)}/summary",
            mapOf("period" to period, "date" to date),
        ),
        token = token,
        useDeviceGate = isDeviceToken,
        responseSerializer = UsageSummaryResponse.serializer(),
    )

    suspend fun getTimeline(
        token: String,
        deviceId: String,
        from: String? = null,
        to: String? = null,
        packageId: String? = null,
        category: String? = null,
        cursor: String? = null,
        limit: Int = 50,
        isDeviceToken: Boolean = false,
    ): TimelineResponse = sendJson(
        method = "GET",
        url = buildUrl(
            "/api/v1/modules/app_usage/devices/${encodeSegment(deviceId)}/timeline",
            mapOf(
                "from" to from,
                "to" to to,
                "package_id" to packageId,
                "category" to category,
                "cursor" to cursor,
                "limit" to limit.toString(),
            ),
        ),
        token = token,
        useDeviceGate = isDeviceToken,
        responseSerializer = TimelineResponse.serializer(),
    )

    suspend fun createUnlockRequest(
        deviceToken: String,
        deviceId: String,
        packageId: String,
        requestedSec: Long,
        reason: String = "",
    ): UnlockRequestDto = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/modules/app_usage/devices/${encodeSegment(deviceId)}/unlock-requests"),
        token = deviceToken,
        body = jsonBody(
            CreateUnlockRequestBody.serializer(),
            CreateUnlockRequestBody(packageId, requestedSec, reason),
        ),
        useDeviceGate = true,
        responseSerializer = UnlockRequestDto.serializer(),
    )

    suspend fun listUnlockRequests(
        accessToken: String,
        groupId: String,
        status: String? = null,
        deviceId: String? = null,
        limit: Int = 100,
    ): List<UnlockRequestDto> = sendJson(
        method = "GET",
        url = buildUrl(
            "/api/v1/modules/app_usage/groups/${encodeSegment(groupId)}/unlock-requests",
            mapOf(
                "status" to status,
                "device_id" to deviceId,
                "limit" to limit.toString(),
            ),
        ),
        token = accessToken,
        responseSerializer = UnlockRequestsListResponse.serializer(),
    ).unlockRequests

    suspend fun decideUnlockRequest(
        accessToken: String,
        requestId: String,
        decision: String,
        grantedSec: Long? = null,
        overrideHardBlock: Boolean = false,
        note: String = "",
    ): UnlockDecisionResponse = sendJson(
        method = "POST",
        url = buildUrl("/api/v1/modules/app_usage/unlock-requests/${encodeSegment(requestId)}/decision"),
        token = accessToken,
        body = jsonBody(
            UnlockDecisionRequest.serializer(),
            UnlockDecisionRequest(decision, grantedSec, overrideHardBlock, note),
        ),
        responseSerializer = UnlockDecisionResponse.serializer(),
    )
}
