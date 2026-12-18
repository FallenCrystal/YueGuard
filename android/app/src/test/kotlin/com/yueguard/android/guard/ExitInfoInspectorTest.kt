package com.yueguard.android.guard

import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ExitInfoInspectorTest {

    @Test
    fun mapsAllAndroidSdk35ExitReasonCodesToCanonicalLowercaseStrings() {
        assertEquals("user_requested", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_USER_REQUESTED))
        assertEquals("user_stopped", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_USER_STOPPED))
        assertEquals("low_memory", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_LOW_MEMORY))
        assertEquals("crash", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_CRASH))
        assertEquals("crash_native", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_CRASH_NATIVE))
        assertEquals("anr", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_ANR))
        assertEquals("signaled", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_SIGNALED))
        assertEquals("exit_self", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_EXIT_SELF))
        assertEquals("excessive_resource_usage", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_EXCESSIVE_RESOURCE_USAGE))
        assertEquals("freezer", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_FREEZER))
        assertEquals("permission_change", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_PERMISSION_CHANGE))
        assertEquals("initialization_failure", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_INITIALIZATION_FAILURE))
        assertEquals("dependency_died", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_DEPENDENCY_DIED))
        assertEquals("package_updated", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_PACKAGE_UPDATED))
        assertEquals("unknown", ExitInfoMapper.mapAndroidExitReason(ExitInfoMapper.REASON_UNKNOWN))
        assertEquals("unknown", ExitInfoMapper.mapAndroidExitReason(999))
    }

    @Test
    fun selectsNewestUnreportedExitAndFormatsRfc3339Utc() {
        val ts1 = Instant.parse("2026-06-15T06:00:00Z").toEpochMilli()
        val ts2 = Instant.parse("2026-06-15T07:30:00Z").toEpochMilli()

        val records = listOf(
            RawExitRecord(ExitInfoMapper.REASON_LOW_MEMORY, ts1, "oom kill", "com.yueguard.android"),
            RawExitRecord(ExitInfoMapper.REASON_USER_REQUESTED, ts2, "force stopped by user", "com.yueguard.android"),
        )

        val selected = ExitInfoMapper.selectAndMapLatestExit(records, lastReportedTimestampMs = ts1)
        assertNotNull(selected)
        val (info, watermark) = selected!!
        assertEquals("user_requested", info.reason)
        assertEquals("2026-06-15T07:30:00Z", info.exitTs)
        assertEquals("com.yueguard.android: force stopped by user", info.description)
        assertEquals(ts2, watermark)

        // Already reported watermark returns null cleanly
        assertNull(ExitInfoMapper.selectAndMapLatestExit(records, lastReportedTimestampMs = ts2))
    }

    @Test
    fun truncatesUtf8DescriptionsSafelyAt8192BytesWithoutSplittingMultiByteChars() {
        // Each CJK char is 3 bytes in UTF-8; 3000 chars = 9000 bytes > 8192 bytes
        val longCjk = "月".repeat(3000)
        val truncated = ExitInfoMapper.truncateUtf8Safely(longCjk, ExitInfoMapper.MAX_DESCRIPTION_UTF8_BYTES)!!
        val bytes = truncated.toByteArray(Charsets.UTF_8)
        assertTrue("Truncated byte length ${bytes.size} exceeded 8192", bytes.size <= 8192)
        // 8192 / 3 = 2730 chars = 8190 bytes (zero broken UTF-8 sequences!)
        assertEquals(2730, truncated.length)
        assertEquals(8190, bytes.size)
        assertEquals("月".repeat(2730), String(bytes, Charsets.UTF_8))
    }
}
