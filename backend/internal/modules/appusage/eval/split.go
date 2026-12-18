package eval

import "time"

// DaySlice represents the portion of a monotonic foreground usage session that falls within
// a single local calendar day (YYYY-MM-DD in the session's timezone_offset_min).
type DaySlice struct {
	LocalDate  string    `json:"local_date"` // YYYY-MM-DD in timezone_offset_min
	DurationMs int64     `json:"duration_ms"`
	HourlyMs   [24]int64 `json:"hourly_ms"`
}

// SplitSessionByLocalMidnight splits a monotonic session starting at startedAtUTC with durationMs
// across local-day and local-hour boundaries in timezoneOffsetMin (-720..+840).
//
// Invariants:
//  1. sum(slice.DurationMs) == durationMs (exact to the millisecond)
//  2. sum(slice.HourlyMs[0..23]) == slice.DurationMs for every slice
//  3. Slices are returned in ascending chronological LocalDate order
//  4. Advances strictly by monotonic durationMs (immune to wall-clock rollbacks)
func SplitSessionByLocalMidnight(startedAtUTC time.Time, durationMs int64, timezoneOffsetMin int) []DaySlice {
	if durationMs <= 0 {
		return nil
	}

	loc := time.FixedZone("local", timezoneOffsetMin*60)
	cur := startedAtUTC.UTC().Truncate(time.Millisecond).In(loc)
	remaining := durationMs

	slices := make([]DaySlice, 0, 2)
	for remaining > 0 {
		dateStr := cur.Format("2006-01-02")
		hour := cur.Hour()

		nextHour := time.Date(cur.Year(), cur.Month(), cur.Day(), hour, 0, 0, 0, loc).Add(time.Hour)
		msToNextHour := nextHour.Sub(cur).Milliseconds()
		if msToNextHour <= 0 {
			msToNextHour = int64(time.Hour / time.Millisecond)
		}

		chunk := remaining
		if chunk > msToNextHour {
			chunk = msToNextHour
		}

		if len(slices) == 0 || slices[len(slices)-1].LocalDate != dateStr {
			slices = append(slices, DaySlice{LocalDate: dateStr})
		}
		last := &slices[len(slices)-1]
		last.DurationMs += chunk
		last.HourlyMs[hour] += chunk

		cur = cur.Add(time.Duration(chunk) * time.Millisecond)
		remaining -= chunk
	}

	return slices
}
