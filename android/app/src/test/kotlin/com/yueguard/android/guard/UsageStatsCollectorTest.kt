package com.yueguard.android.guard

import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class UsageStatsCollectorTest {

    private class FakeUsageSource(
        private val events: List<RawUsageEvent>,
        private val apps: List<InstalledAppInfo> = emptyList(),
        private val permitted: Boolean = true,
    ) : UsageSource {
        override fun hasPermission(): Boolean = permitted
        override fun queryRawEvents(startUtcMs: Long, endUtcMs: Long): List<RawUsageEvent> = events
        override fun listInstalledApps(includeSystemApps: Boolean): List<InstalledAppInfo> = apps
    }

    @Test
    fun reconcilesForegroundSessionsIgnoresSelfAndDuplicatesAndClosesOpenWindow() {
        // UTC+8 (+480): 2026-06-15 23:55:00+08:00 == 2026-06-15T15:55:00Z
        val t0 = Instant.parse("2026-06-15T15:55:00Z").toEpochMilli()
        val events = listOf(
            // Self package ignored
            RawUsageEvent("com.yueguard.android", null, UsageStatsCollector.EVENT_ACTIVITY_RESUMED, t0),
            // App A resumes, duplicate resume ignored, pauses after 3 min
            RawUsageEvent("com.game.a", null, UsageStatsCollector.EVENT_ACTIVITY_RESUMED, t0 + 60_000L),
            RawUsageEvent("com.game.a", null, UsageStatsCollector.EVENT_ACTIVITY_RESUMED, t0 + 120_000L),
            RawUsageEvent("com.game.a", null, UsageStatsCollector.EVENT_ACTIVITY_PAUSED, t0 + 240_000L),
            // App B resumes at 23:59:00+08:00, switches directly to App C at 00:02:00+08:00 (crosses midnight!)
            RawUsageEvent("com.video.b", null, UsageStatsCollector.EVENT_ACTIVITY_RESUMED, t0 + 240_000L),
            RawUsageEvent("com.social.c", null, UsageStatsCollector.EVENT_ACTIVITY_RESUMED, t0 + 420_000L),
            // App C remains open until windowEnd (t0 + 600_000L -> 3 min)
        )

        val collector = UsageStatsCollector(FakeUsageSource(events))
        val reconciled = collector.reconcileForegroundSessions(
            startUtcMs = t0,
            endUtcMs = t0 + 600_000L,
            timezoneOffsetMin = 480,
        )

        assertEquals(3, reconciled.size)

        // Session 1: com.game.a = 180s
        assertEquals("com.game.a", reconciled[0].packageId)
        assertEquals(180_000L, reconciled[0].durationMs)
        assertEquals(1, reconciled[0].daySlices.size)

        // Session 2: com.video.b = 180s crossing UTC+8 midnight (60s on 15th, 120s on 16th)
        assertEquals("com.video.b", reconciled[1].packageId)
        assertEquals(180_000L, reconciled[1].durationMs)
        assertEquals(2, reconciled[1].daySlices.size)
        assertEquals("2026-06-15", reconciled[1].daySlices[0].localDate)
        assertEquals(60_000L, reconciled[1].daySlices[0].durationMs)
        assertEquals("2026-06-16", reconciled[1].daySlices[1].localDate)
        assertEquals(120_000L, reconciled[1].daySlices[1].durationMs)

        // Session 3: com.social.c open until windowEnd = 180s
        assertEquals("com.social.c", reconciled[2].packageId)
        assertEquals(180_000L, reconciled[2].durationMs)
    }

    @Test
    fun foregroundWindowFilterDropsNonWindowStateSelfSystemUiImeAndDuplicates() {
        val imes = setOf("com.google.android.inputmethod.latin")

        // Rejects non-TYPE_WINDOW_STATE_CHANGED
        assertNull(
            ForegroundWindowFilter.shouldProcess(
                eventType = 2048, // TYPE_WINDOW_CONTENT_CHANGED
                packageName = "com.game.a",
                imePackages = imes,
                lastPackage = null,
            )
        )
        // Rejects self, SystemUI, IME, blank, and duplicate consecutive
        assertNull(ForegroundWindowFilter.shouldProcess(ForegroundWindowFilter.TYPE_WINDOW_STATE_CHANGED, "com.yueguard.android", imes, null))
        assertNull(ForegroundWindowFilter.shouldProcess(ForegroundWindowFilter.TYPE_WINDOW_STATE_CHANGED, "com.android.systemui", imes, null))
        assertNull(ForegroundWindowFilter.shouldProcess(ForegroundWindowFilter.TYPE_WINDOW_STATE_CHANGED, "com.google.android.inputmethod.latin", imes, null))
        assertNull(ForegroundWindowFilter.shouldProcess(ForegroundWindowFilter.TYPE_WINDOW_STATE_CHANGED, "   ", imes, null))
        assertNull(ForegroundWindowFilter.shouldProcess(ForegroundWindowFilter.TYPE_WINDOW_STATE_CHANGED, "com.game.a", imes, "com.game.a"))

        // Accepts genuine foreground app switch
        assertEquals(
            "com.game.a",
            ForegroundWindowFilter.shouldProcess(
                eventType = ForegroundWindowFilter.TYPE_WINDOW_STATE_CHANGED,
                packageName = "com.game.a",
                imePackages = imes,
                lastPackage = "com.video.b",
            )
        )
    }
}
