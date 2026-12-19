package com.yueguard.android.engine

import com.yueguard.android.net.APP_PLATFORM_ANDROID
import com.yueguard.android.net.DevicePermissions
import com.yueguard.android.net.GroupDto
import com.yueguard.android.net.InstalledAppDto
import com.yueguard.android.net.LastExitInfo
import com.yueguard.android.net.PolicyBundle
import com.yueguard.android.net.TelemetryEnvelope
import com.yueguard.android.net.TemporaryGrant
import com.yueguard.android.net.UserDto
import com.yueguard.android.net.YueGuardJson
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class CredentialsFile(
    val paired: Boolean = false,
    @SerialName("device_id") val deviceId: String = "",
    @SerialName("group_id") val groupId: String = "",
    @SerialName("device_name") val deviceName: String = "",
    val platform: String = APP_PLATFORM_ANDROID,
    @SerialName("device_token") val deviceToken: String = "",
    @SerialName("offline_unlock_secret") val offlineUnlockSecret: String = "",
)

@Serializable
data class OutboxFile(
    val events: List<TelemetryEnvelope> = emptyList(),
)

@Serializable
data class RedeemedOfflineCodeRecord(
    val slot: Long,
    val code: String,
    @SerialName("bucket_min") val bucketMin: Int,
    @SerialName("package_id") val packageId: String = "*",
    @SerialName("redeemed_at") val redeemedAt: String = "",
)

@Serializable
data class RedeemedCodesFile(
    val codes: Map<String, RedeemedOfflineCodeRecord> = emptyMap(),
)

@Serializable
data class ActiveSessionRecord(
    @SerialName("session_id") val sessionId: String,
    @SerialName("package_id") val packageId: String,
    @SerialName("display_name") val displayName: String,
    val category: String = "other",
    @SerialName("started_at_utc_ms") val startedAtUtcMs: Long,
    @SerialName("started_mono_ms") val startedMonoMs: Long,
    @SerialName("accumulated_ms") val accumulatedMs: Long = 0L,
    @SerialName("timezone_offset_min") val timezoneOffsetMin: Int = 0,
)

@Serializable
data class UsageStateFile(
    @SerialName("local_date") val localDate: String = "",
    @SerialName("timezone_offset_min") val timezoneOffsetMin: Int = 0,
    @SerialName("state_seq") val stateSeq: Long = 0,
    @SerialName("daily_app_used_ms") val dailyAppUsedMs: Map<String, Long> = emptyMap(),
    @SerialName("daily_category_used_ms") val dailyCategoryUsedMs: Map<String, Long> = emptyMap(),
    @SerialName("daily_global_used_ms") val dailyGlobalUsedMs: Long = 0L,
    @SerialName("fired_warn_thresholds") val firedWarnThresholds: List<String> = emptyList(),
    @SerialName("cooldown_until_by_rule") val cooldownUntilByRule: Map<String, Long> = emptyMap(),
    @SerialName("local_grants") val localGrants: List<TemporaryGrant> = emptyList(),
    @SerialName("active_session") val activeSession: ActiveSessionRecord? = null,
    @SerialName("pin_failed_attempts") val pinFailedAttempts: Int = 0,
    @SerialName("pin_lockout_level") val pinLockoutLevel: Int = 0,
    @SerialName("pin_locked_until_utc_ms") val pinLockedUntilUtcMs: Long? = null,
    @SerialName("pending_last_exit_info") val pendingLastExitInfo: LastExitInfo? = null,
    @SerialName("last_reported_exit_ts_ms") val lastReportedExitTsMs: Long = 0L,
    val permissions: DevicePermissions = DevicePermissions(),
    @SerialName("installed_apps") val installedApps: List<InstalledAppDto> = emptyList(),
    @SerialName("app_groups") val appGroups: Map<String, List<String>> = emptyMap(),
)

@Serializable
data class RuntimeMarkerFile(
    @SerialName("clean_exit") val cleanExit: Boolean = true,
    val pid: Long = 0,
    @SerialName("started_at") val startedAt: String = "",
    @SerialName("last_seen_at") val lastSeenAt: String = "",
    @SerialName("was_standby") val wasStandby: Boolean = false,
    @SerialName("exit_reason") val exitReason: String? = null,
)

@Serializable
data class GuardianSessionFile(
    @SerialName("access_token") val accessToken: String = "",
    @SerialName("refresh_token") val refreshToken: String = "",
    val user: UserDto? = null,
    val group: GroupDto? = null,
) {
    val isAuthenticated: Boolean
        get() = accessToken.isNotBlank() && user != null && group != null
}

@Serializable
data class AppSettingsFile(
    @SerialName("server_url") val serverUrl: String = "http://10.0.2.2:8080",
    @SerialName("app_mode") val appMode: String = "ONBOARDING",
    @SerialName("theme_mode") val themeMode: String = "SYSTEM",
    @SerialName("dynamic_color") val dynamicColor: Boolean = false,
    @SerialName("persistent_notification") val persistentNotification: Boolean = false,
    @SerialName("hide_from_recents") val hideFromRecents: Boolean = false,
)

/**
 * Atomic JSON file persistence (temp + `fd.sync()` + `0600` + atomic rename) mirroring
 * `backend/internal/agent/storage.go` with zero NDK / native SQLite dependencies.
 */
class LocalStore(private val dataDir: File) {
    private val ioLock = Any()

    init {
        if (!dataDir.exists()) {
            dataDir.mkdirs()
        }
    }

    private val credentialsFile = File(dataDir, "credentials.json")
    private val policyBundleFile = File(dataDir, "policy_bundle.json")
    private val outboxFile = File(dataDir, "outbox.json")
    private val redeemedCodesFile = File(dataDir, "redeemed_offline_codes.json")
    private val usageStateFile = File(dataDir, "usage_state.json")
    private val runtimeMarkerFile = File(dataDir, "runtime_marker.json")
    private val guardianSessionFile = File(dataDir, "guardian_session.json")
    private val appSettingsFile = File(dataDir, "app_settings.json")

    fun loadCredentials(): CredentialsFile = readOrDefault(credentialsFile, CredentialsFile.serializer()) {
        CredentialsFile()
    }

    fun saveCredentials(data: CredentialsFile) = writeAtomic(credentialsFile, CredentialsFile.serializer(), data)

    fun clearCredentials() = saveCredentials(CredentialsFile())

    fun loadPolicyBundle(): PolicyBundle = readOrDefault(policyBundleFile, PolicyBundle.serializer()) {
        PolicyBundle()
    }

    fun savePolicyBundle(bundle: PolicyBundle) = writeAtomic(policyBundleFile, PolicyBundle.serializer(), bundle)

    fun loadOutbox(): OutboxFile = readOrDefault(outboxFile, OutboxFile.serializer()) {
        OutboxFile()
    }

    fun saveOutbox(outbox: OutboxFile) = writeAtomic(outboxFile, OutboxFile.serializer(), outbox)

    fun loadRedeemedCodes(): RedeemedCodesFile = readOrDefault(redeemedCodesFile, RedeemedCodesFile.serializer()) {
        RedeemedCodesFile()
    }

    fun saveRedeemedCodes(codes: RedeemedCodesFile) =
        writeAtomic(redeemedCodesFile, RedeemedCodesFile.serializer(), codes)

    fun loadUsageState(): UsageStateFile = readOrDefault(usageStateFile, UsageStateFile.serializer()) {
        UsageStateFile()
    }

    fun saveUsageState(state: UsageStateFile) = writeAtomic(usageStateFile, UsageStateFile.serializer(), state)

    fun loadRuntimeMarker(): RuntimeMarkerFile? = synchronized(ioLock) {
        if (!runtimeMarkerFile.exists()) return null
        try {
            YueGuardJson.decodeFromString(RuntimeMarkerFile.serializer(), runtimeMarkerFile.readText(Charsets.UTF_8))
        } catch (_: Exception) {
            null
        }
    }

    fun saveRuntimeMarker(marker: RuntimeMarkerFile) =
        writeAtomic(runtimeMarkerFile, RuntimeMarkerFile.serializer(), marker)

    fun loadGuardianSession(): GuardianSessionFile =
        readOrDefault(guardianSessionFile, GuardianSessionFile.serializer()) { GuardianSessionFile() }

    fun saveGuardianSession(session: GuardianSessionFile) =
        writeAtomic(guardianSessionFile, GuardianSessionFile.serializer(), session)

    /**
     * Purges local Guardian JWTs immediately (F12 security invariant on switching to Guarded Mode)
     * without disturbing paired Guarded device credentials.
     */
    fun clearGuardianSession() = synchronized(ioLock) {
        if (guardianSessionFile.exists()) {
            guardianSessionFile.delete()
        }
    }

    fun loadAppSettings(): AppSettingsFile =
        readOrDefault(appSettingsFile, AppSettingsFile.serializer()) { AppSettingsFile() }

    fun saveAppSettings(settings: AppSettingsFile) =
        writeAtomic(appSettingsFile, AppSettingsFile.serializer(), settings)

    private fun <T> readOrDefault(file: File, serializer: KSerializer<T>, defaultProvider: () -> T): T =
        synchronized(ioLock) {
            if (!file.exists()) return defaultProvider()
            return try {
                val text = file.readText(Charsets.UTF_8)
                if (text.isBlank()) defaultProvider() else YueGuardJson.decodeFromString(serializer, text)
            } catch (_: Exception) {
                defaultProvider()
            }
        }

    private fun <T> writeAtomic(target: File, serializer: KSerializer<T>, value: T) = synchronized(ioLock) {
        if (!dataDir.exists()) {
            dataDir.mkdirs()
        }
        val bytes = YueGuardJson.encodeToString(serializer, value).toByteArray(Charsets.UTF_8)
        val tmp = File.createTempFile(".tmp-", ".json", dataDir)
        var moved = false
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(bytes)
                fos.flush()
                fos.fd.sync()
            }
            // Enforce owner-only 0600 permissions
            tmp.setReadable(false, false)
            tmp.setReadable(true, true)
            tmp.setWritable(false, false)
            tmp.setWritable(true, true)

            try {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
                moved = true
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
                moved = true
            }
        } finally {
            if (!moved && tmp.exists()) {
                tmp.delete()
            }
        }
    }
}
