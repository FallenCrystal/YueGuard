package com.yueguard.android.guard

import android.app.ActivityManager
import android.content.Context
import android.os.Build
import com.yueguard.android.net.LastExitInfo
import com.yueguard.android.net.formatInstantUtc

data class RawExitRecord(
    val reasonCode: Int,
    val timestampMs: Long,
    val description: String?,
    val processName: String? = null,
)

/**
 * Maps Android API 30+ `ApplicationExitInfo` reason codes to YueGuard's canonical
 * `HELLO.last_exit_info` wire format, with graceful `null` fallback on API 26–29.
 */
object ExitInfoMapper {
    const val MAX_DESCRIPTION_UTF8_BYTES: Int = 8192

    // Verified Android SDK 35 ApplicationExitInfo.REASON_* constants
    const val REASON_UNKNOWN = 0
    const val REASON_EXIT_SELF = 1
    const val REASON_SIGNALED = 2
    const val REASON_LOW_MEMORY = 3
    const val REASON_CRASH = 4
    const val REASON_CRASH_NATIVE = 5
    const val REASON_ANR = 6
    const val REASON_INITIALIZATION_FAILURE = 7
    const val REASON_PERMISSION_CHANGE = 8
    const val REASON_EXCESSIVE_RESOURCE_USAGE = 9
    const val REASON_USER_REQUESTED = 10
    const val REASON_USER_STOPPED = 11
    const val REASON_DEPENDENCY_DIED = 12
    const val REASON_OTHER = 13
    const val REASON_FREEZER = 14
    const val REASON_PACKAGE_STATE_CHANGE = 15
    const val REASON_PACKAGE_UPDATED = 16

    fun mapAndroidExitReason(reasonCode: Int): String = when (reasonCode) {
        REASON_USER_REQUESTED -> "user_requested"
        REASON_USER_STOPPED -> "user_stopped"
        REASON_LOW_MEMORY -> "low_memory"
        REASON_CRASH -> "crash"
        REASON_CRASH_NATIVE -> "crash_native"
        REASON_ANR -> "anr"
        REASON_SIGNALED -> "signaled"
        REASON_EXIT_SELF -> "exit_self"
        REASON_EXCESSIVE_RESOURCE_USAGE -> "excessive_resource_usage"
        REASON_FREEZER -> "freezer"
        REASON_PERMISSION_CHANGE -> "permission_change"
        REASON_INITIALIZATION_FAILURE -> "initialization_failure"
        REASON_DEPENDENCY_DIED -> "dependency_died"
        REASON_PACKAGE_STATE_CHANGE, REASON_PACKAGE_UPDATED -> "package_updated"
        else -> "unknown"
    }

    /**
     * Truncates a string to at most [maxBytes] UTF-8 bytes without ever splitting a multi-byte
     * UTF-8 sequence or UTF-16 surrogate pair.
     */
    fun truncateUtf8Safely(text: String?, maxBytes: Int = MAX_DESCRIPTION_UTF8_BYTES): String? {
        if (text == null) return null
        val bytes = text.toByteArray(Charsets.UTF_8)
        if (bytes.size <= maxBytes) return text

        var byteCount = 0
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            val charCount = Character.charCount(cp)
            val cpBytes = when {
                cp <= 0x7F -> 1
                cp <= 0x7FF -> 2
                cp <= 0xFFFF -> 3
                else -> 4
            }
            if (byteCount + cpBytes > maxBytes) break
            byteCount += cpBytes
            i += charCount
        }
        return text.substring(0, i)
    }

    fun selectAndMapLatestExit(
        records: List<RawExitRecord>,
        lastReportedTimestampMs: Long,
    ): Pair<LastExitInfo, Long>? {
        val newest = records
            .filter { it.timestampMs > lastReportedTimestampMs }
            .maxByOrNull { it.timestampMs }
            ?: return null

        val desc = buildString {
            if (!newest.processName.isNullOrBlank()) {
                append(newest.processName)
                if (!newest.description.isNullOrBlank()) append(": ")
            }
            if (!newest.description.isNullOrBlank()) {
                append(newest.description)
            }
        }.takeIf { it.isNotBlank() }

        val info = LastExitInfo(
            reason = mapAndroidExitReason(newest.reasonCode),
            exitTs = formatInstantUtc(newest.timestampMs),
            description = truncateUtf8Safely(desc),
        )
        return info to newest.timestampMs
    }
}

interface ExitInfoSource {
    fun inspectLatestExit(lastReportedTimestampMs: Long): Pair<LastExitInfo, Long>?
}

class AndroidExitInfoInspector(
    private val context: Context,
    private val sdkIntProvider: () -> Int = { Build.VERSION.SDK_INT },
) : ExitInfoSource {

    override fun inspectLatestExit(lastReportedTimestampMs: Long): Pair<LastExitInfo, Long>? {
        if (sdkIntProvider() < Build.VERSION_CODES.R) {
            return null
        }
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager ?: return null
        val history = try {
            am.getHistoricalProcessExitReasons(context.packageName, 0, 5)
        } catch (_: Exception) {
            return null
        }
        val records = history.map { exit ->
            RawExitRecord(
                reasonCode = exit.reason,
                timestampMs = exit.timestamp,
                description = exit.description,
                processName = exit.processName,
            )
        }
        return ExitInfoMapper.selectAndMapLatestExit(records, lastReportedTimestampMs)
    }
}
