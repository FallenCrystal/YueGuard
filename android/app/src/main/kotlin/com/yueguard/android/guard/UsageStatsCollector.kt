package com.yueguard.android.guard

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import com.yueguard.android.engine.DaySlice
import com.yueguard.android.engine.MidnightSplitter
import com.yueguard.android.net.InstalledAppDto

data class RawUsageEvent(
    val packageName: String,
    val className: String? = null,
    val eventType: Int, // UsageEvents.Event.ACTIVITY_RESUMED (1), ACTIVITY_PAUSED (2), ACTIVITY_STOPPED (23)
    val timestampMs: Long,
)

data class InstalledAppInfo(
    val packageId: String,
    val displayName: String,
    val category: String,
    val isSystemApp: Boolean,
    val versionName: String,
) {
    fun toDto(): InstalledAppDto = InstalledAppDto(
        packageId = packageId,
        displayName = displayName,
        category = category,
        isSystemApp = isSystemApp,
        versionName = versionName,
    )
}

data class ReconciledSession(
    val packageId: String,
    val startedAtUtcMs: Long,
    val endedAtUtcMs: Long,
    val durationMs: Long,
    val daySlices: List<DaySlice>,
)

interface UsageSource {
    fun hasPermission(): Boolean
    fun queryRawEvents(startUtcMs: Long, endUtcMs: Long): List<RawUsageEvent>
    fun listInstalledApps(includeSystemApps: Boolean = false): List<InstalledAppInfo>
}

/**
 * Pure-Kotlin usage session reconciler & app catalog reader backed by [UsageSource].
 * Runs identically on Android devices and JVM unit tests.
 */
class UsageStatsCollector(
    private val source: UsageSource,
    private val selfPackage: String = "com.yueguard.android",
) {
    companion object {
        const val EVENT_ACTIVITY_RESUMED = 1
        const val EVENT_ACTIVITY_PAUSED = 2
        const val EVENT_ACTIVITY_STOPPED = 23

        fun mapAndroidCategory(androidCategory: Int, packageName: String): String {
            return when (androidCategory) {
                ApplicationInfo.CATEGORY_GAME -> "games"
                ApplicationInfo.CATEGORY_SOCIAL -> "social"
                ApplicationInfo.CATEGORY_VIDEO -> "video"
                ApplicationInfo.CATEGORY_PRODUCTIVITY -> "productivity"
                else -> inferCategoryHint(packageName)
            }
        }

        internal fun inferCategoryHint(packageName: String): String {
            val lower = packageName.lowercase()
            return when {
                lower.contains("chrome") || lower.contains("firefox") || lower.contains("browser") -> "browser"
                lower.contains("youtube") || lower.contains("netflix") || lower.contains("bilibili") -> "video"
                lower.contains("game") -> "games"
                lower.contains("whatsapp") || lower.contains("telegram") || lower.contains("wechat") || lower.contains("messaging") -> "communication"
                else -> "other"
            }
        }
    }

    fun hasUsageStatsPermission(): Boolean = source.hasPermission()

    fun collectInstalledApps(includeSystemApps: Boolean = false): List<InstalledAppInfo> =
        source.listInstalledApps(includeSystemApps).sortedBy { it.displayName.lowercase() }

    /**
     * Reconciles raw Android `UsageEvents` (`ACTIVITY_RESUMED`, `ACTIVITY_PAUSED`, `ACTIVITY_STOPPED`)
     * into monotonic foreground sessions with exact local-midnight `DaySlice`s.
     */
    fun reconcileForegroundSessions(
        startUtcMs: Long,
        endUtcMs: Long,
        timezoneOffsetMin: Int,
    ): List<ReconciledSession> {
        if (endUtcMs <= startUtcMs) return emptyList()
        val rawEvents = source.queryRawEvents(startUtcMs, endUtcMs)
            .filter { it.timestampMs in startUtcMs..endUtcMs }
            .sortedBy { it.timestampMs }

        val sessions = mutableListOf<ReconciledSession>()
        var activePkg: String? = null
        var activeStartMs = 0L

        fun closeActive(endMs: Long) {
            val pkg = activePkg ?: return
            val dur = endMs - activeStartMs
            if (dur > 0L) {
                val slices = MidnightSplitter.splitSessionByLocalMidnight(
                    startedAtUtcMs = activeStartMs,
                    durationMs = dur,
                    timezoneOffsetMin = timezoneOffsetMin,
                )
                sessions.add(
                    ReconciledSession(
                        packageId = pkg,
                        startedAtUtcMs = activeStartMs,
                        endedAtUtcMs = endMs,
                        durationMs = dur,
                        daySlices = slices,
                    )
                )
            }
            activePkg = null
            activeStartMs = 0L
        }

        for (ev in rawEvents) {
            val pkg = ev.packageName.trim()
            if (pkg.isEmpty() || pkg == selfPackage) continue

            when (ev.eventType) {
                EVENT_ACTIVITY_RESUMED -> {
                    if (activePkg == pkg) {
                        // Duplicate consecutive resume of same package: keep original start timestamp
                        continue
                    }
                    if (activePkg != null) {
                        closeActive(ev.timestampMs)
                    }
                    activePkg = pkg
                    activeStartMs = ev.timestampMs
                }
                EVENT_ACTIVITY_PAUSED, EVENT_ACTIVITY_STOPPED -> {
                    if (activePkg == pkg) {
                        closeActive(ev.timestampMs)
                    }
                }
            }
        }

        if (activePkg != null && endUtcMs > activeStartMs) {
            closeActive(endUtcMs)
        }

        return sessions
    }
}

/**
 * Genuine Android SDK 26–35 implementation backed by `AppOpsManager`, `UsageStatsManager`,
 * and `PackageManager`.
 */
class AndroidUsageSource(private val context: Context) : UsageSource {

    override fun hasPermission(): Boolean {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager ?: return false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    override fun queryRawEvents(startUtcMs: Long, endUtcMs: Long): List<RawUsageEvent> {
        if (!hasPermission() || endUtcMs <= startUtcMs) return emptyList()
        val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager ?: return emptyList()
        val usageEvents = usm.queryEvents(startUtcMs, endUtcMs) ?: return emptyList()
        val out = mutableListOf<RawUsageEvent>()
        val event = UsageEvents.Event()
        while (usageEvents.hasNextEvent()) {
            usageEvents.getNextEvent(event)
            val type = event.eventType
            if (type == UsageStatsCollector.EVENT_ACTIVITY_RESUMED ||
                type == UsageStatsCollector.EVENT_ACTIVITY_PAUSED ||
                type == UsageStatsCollector.EVENT_ACTIVITY_STOPPED
            ) {
                val pkg = event.packageName ?: continue
                out.add(
                    RawUsageEvent(
                        packageName = pkg,
                        className = event.className,
                        eventType = type,
                        timestampMs = event.timeStamp,
                    )
                )
            }
        }
        return out
    }

    override fun listInstalledApps(includeSystemApps: Boolean): List<InstalledAppInfo> {
        val pm = context.packageManager
        val apps = try {
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
        } catch (_: Exception) {
            emptyList()
        }
        val out = mutableListOf<InstalledAppInfo>()
        for (info in apps) {
            val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (!includeSystemApps && isSystem) continue
            val label = try {
                pm.getApplicationLabel(info)?.toString()?.trim().orEmpty()
            } catch (_: Exception) {
                ""
            }.ifEmpty { info.packageName }

            val versionName = try {
                pm.getPackageInfo(info.packageName, 0)?.versionName ?: ""
            } catch (_: Exception) {
                ""
            }
            val category = UsageStatsCollector.mapAndroidCategory(info.category, info.packageName)
            out.add(
                InstalledAppInfo(
                    packageId = info.packageName,
                    displayName = label,
                    category = category,
                    isSystemApp = isSystem,
                    versionName = versionName,
                )
            )
        }
        return out
    }
}
