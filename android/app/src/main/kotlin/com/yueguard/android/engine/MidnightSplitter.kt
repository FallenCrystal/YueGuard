package com.yueguard.android.engine

import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit

data class DaySlice(
    val localDate: String,
    val durationMs: Long,
    val hourlyMs: LongArray,
) {
    init {
        require(hourlyMs.size == 24) { "hourlyMs must have length 24" }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DaySlice) return false
        return localDate == other.localDate &&
            durationMs == other.durationMs &&
            hourlyMs.contentEquals(other.hourlyMs)
    }

    override fun hashCode(): Int {
        var result = localDate.hashCode()
        result = 31 * result + durationMs.hashCode()
        result = 31 * result + hourlyMs.contentHashCode()
        return result
    }
}

/**
 * Millisecond-conserving local-midnight boundary splitter matching
 * `backend/internal/modules/appusage/eval/split.go`.
 */
object MidnightSplitter {
    private const val ONE_HOUR_MS: Long = 3_600_000L

    fun splitSessionByLocalMidnight(
        startedAtUtcMs: Long,
        durationMs: Long,
        timezoneOffsetMin: Int,
    ): List<DaySlice> {
        if (durationMs <= 0L) return emptyList()

        val zone = ZoneOffset.ofTotalSeconds(timezoneOffsetMin * 60)
        var cur = Instant.ofEpochMilli(startedAtUtcMs).atOffset(zone)
        var remaining = durationMs

        val dates = mutableListOf<String>()
        val durations = mutableListOf<Long>()
        val hourlies = mutableListOf<LongArray>()

        while (remaining > 0L) {
            val dateStr = cur.toLocalDate().toString()
            val hour = cur.hour
            val nextHour = cur.withMinute(0).withSecond(0).withNano(0).plusHours(1)
            val rawToNextHour = Duration.between(cur, nextHour).toMillis()
            val msToNextHour = if (rawToNextHour <= 0L) ONE_HOUR_MS else rawToNextHour
            val chunk = minOf(remaining, msToNextHour)

            if (dates.isEmpty() || dates.last() != dateStr) {
                dates.add(dateStr)
                durations.add(chunk)
                val arr = LongArray(24)
                arr[hour] = chunk
                hourlies.add(arr)
            } else {
                val idx = dates.lastIndex
                durations[idx] = durations[idx] + chunk
                hourlies[idx][hour] = hourlies[idx][hour] + chunk
            }

            cur = cur.plus(chunk, ChronoUnit.MILLIS)
            remaining -= chunk
        }

        return dates.indices.map { i ->
            DaySlice(
                localDate = dates[i],
                durationMs = durations[i],
                hourlyMs = hourlies[i],
            )
        }
    }
}
