package com.yueguard.android.engine

import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MidnightSplitterTest {

    private fun assertConservationInvariants(slices: List<DaySlice>, expectedTotalMs: Long) {
        assertEquals(expectedTotalMs, slices.sumOf { it.durationMs })
        var prevDate = ""
        for (slice in slices) {
            assertEquals(slice.durationMs, slice.hourlyMs.sum())
            for (h in 0..23) {
                assertTrue("hour $h out of range: ${slice.hourlyMs[h]}", slice.hourlyMs[h] in 0L..3_600_000L)
            }
            if (prevDate.isNotEmpty()) {
                assertTrue("dates must be strictly ascending: $prevDate < ${slice.localDate}", prevDate < slice.localDate)
            }
            prevDate = slice.localDate
        }
    }

    @Test
    fun zeroOrNegativeDurationReturnsEmptyList() {
        val start = Instant.parse("2026-06-15T12:00:00Z").toEpochMilli()
        assertTrue(MidnightSplitter.splitSessionByLocalMidnight(start, 0L, 480).isEmpty())
        assertTrue(MidnightSplitter.splitSessionByLocalMidnight(start, -5000L, 480).isEmpty())
    }

    @Test
    fun positiveOffsetUtcPlus8CrossesLocalMidnight() {
        // 2026-06-15 23:50:00+08:00 == 2026-06-15T15:50:00Z; duration 25 min -> 10m on 15th h23 + 15m on 16th h0
        val start = Instant.parse("2026-06-15T15:50:00Z").toEpochMilli()
        val dur = 25 * 60_000L
        val slices = MidnightSplitter.splitSessionByLocalMidnight(start, dur, 480)

        assertEquals(2, slices.size)
        assertEquals("2026-06-15", slices[0].localDate)
        assertEquals(10 * 60_000L, slices[0].durationMs)
        assertEquals(10 * 60_000L, slices[0].hourlyMs[23])

        assertEquals("2026-06-16", slices[1].localDate)
        assertEquals(15 * 60_000L, slices[1].durationMs)
        assertEquals(15 * 60_000L, slices[1].hourlyMs[0])

        assertConservationInvariants(slices, dur)
    }

    @Test
    fun negativeOffsetUtcMinus5CrossesLocalMidnight() {
        // 2026-06-15 23:30:00-05:00 == 2026-06-16T04:30:00Z; duration 90 min -> 30m on 15th h23 + 60m on 16th h0
        val start = Instant.parse("2026-06-16T04:30:00Z").toEpochMilli()
        val dur = 90 * 60_000L
        val slices = MidnightSplitter.splitSessionByLocalMidnight(start, dur, -300)

        assertEquals(2, slices.size)
        assertEquals("2026-06-15", slices[0].localDate)
        assertEquals(30 * 60_000L, slices[0].durationMs)
        assertEquals(30 * 60_000L, slices[0].hourlyMs[23])

        assertEquals("2026-06-16", slices[1].localDate)
        assertEquals(60 * 60_000L, slices[1].durationMs)
        assertEquals(60 * 60_000L, slices[1].hourlyMs[0])

        assertConservationInvariants(slices, dur)
    }

    @Test
    fun halfHourOffsetUtcPlus530PreservesSingleMillisecondAcrossMidnight() {
        // 2026-06-15 23:59:59.999+05:30 == 2026-06-15T18:29:59.999Z; duration 5001ms -> 1ms + 5000ms
        val start = Instant.parse("2026-06-15T18:29:59.999Z").toEpochMilli()
        val slices = MidnightSplitter.splitSessionByLocalMidnight(start, 5001L, 330)

        assertEquals(2, slices.size)
        assertEquals("2026-06-15", slices[0].localDate)
        assertEquals(1L, slices[0].durationMs)
        assertEquals(1L, slices[0].hourlyMs[23])

        assertEquals("2026-06-16", slices[1].localDate)
        assertEquals(5000L, slices[1].durationMs)
        assertEquals(5000L, slices[1].hourlyMs[0])

        assertConservationInvariants(slices, 5001L)
    }

    @Test
    fun multiDay30HourSessionSpansThreeCalendarDays() {
        // Start 2026-06-15 22:00:00Z, duration 30h -> 2h (15th) + 24h (16th) + 4h (17th)
        val start = Instant.parse("2026-06-15T22:00:00Z").toEpochMilli()
        val dur = 30 * 3_600_000L
        val slices = MidnightSplitter.splitSessionByLocalMidnight(start, dur, 0)

        assertEquals(3, slices.size)
        assertEquals("2026-06-15", slices[0].localDate)
        assertEquals(2 * 3_600_000L, slices[0].durationMs)
        assertEquals("2026-06-16", slices[1].localDate)
        assertEquals(24 * 3_600_000L, slices[1].durationMs)
        assertEquals("2026-06-17", slices[2].localDate)
        assertEquals(4 * 3_600_000L, slices[2].durationMs)

        assertConservationInvariants(slices, dur)
    }
}
