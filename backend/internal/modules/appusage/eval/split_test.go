package eval

import (
	"testing"
	"time"
)

func TestSplitSessionByLocalMidnight(t *testing.T) {
	t.Run("zero and negative durations return nil", func(t *testing.T) {
		if got := SplitSessionByLocalMidnight(time.Now().UTC(), 0, 480); got != nil {
			t.Fatalf("expected nil for 0ms, got %+v", got)
		}
		if got := SplitSessionByLocalMidnight(time.Now().UTC(), -500, 480); got != nil {
			t.Fatalf("expected nil for negative ms, got %+v", got)
		}
	})

	t.Run("UTC+8 crossing midnight 23:50 to 00:15", func(t *testing.T) {
		// 2026-06-15 23:50:00 UTC+8 == 2026-06-15 15:50:00 UTC
		startUTC := time.Date(2026, 6, 15, 15, 50, 0, 0, time.UTC)
		durMs := int64(25 * 60 * 1000) // 25 minutes
		slices := SplitSessionByLocalMidnight(startUTC, durMs, 480)
		if len(slices) != 2 {
			t.Fatalf("expected 2 slices, got %d: %+v", len(slices), slices)
		}
		if slices[0].LocalDate != "2026-06-15" || slices[0].DurationMs != 10*60*1000 {
			t.Fatalf("unexpected day 1 slice: %+v", slices[0])
		}
		if slices[0].HourlyMs[23] != 10*60*1000 {
			t.Fatalf("expected hour 23 to have 600000ms, got %d", slices[0].HourlyMs[23])
		}
		if slices[1].LocalDate != "2026-06-16" || slices[1].DurationMs != 15*60*1000 {
			t.Fatalf("unexpected day 2 slice: %+v", slices[1])
		}
		if slices[1].HourlyMs[0] != 15*60*1000 {
			t.Fatalf("expected hour 0 to have 900000ms, got %d", slices[1].HourlyMs[0])
		}
		assertConservation(t, slices, durMs)
	})

	t.Run("UTC-5 negative offset crossing midnight", func(t *testing.T) {
		// 2026-06-15 23:30:00 UTC-5 == 2026-06-16 04:30:00 UTC
		startUTC := time.Date(2026, 6, 16, 4, 30, 0, 0, time.UTC)
		durMs := int64(90 * 60 * 1000) // 1h30m -> 30m on June 15 (h23), 60m on June 16 (h0)
		slices := SplitSessionByLocalMidnight(startUTC, durMs, -300)
		if len(slices) != 2 {
			t.Fatalf("expected 2 slices, got %d", len(slices))
		}
		if slices[0].LocalDate != "2026-06-15" || slices[0].DurationMs != 30*60*1000 || slices[0].HourlyMs[23] != 30*60*1000 {
			t.Fatalf("unexpected day 1 slice: %+v", slices[0])
		}
		if slices[1].LocalDate != "2026-06-16" || slices[1].DurationMs != 60*60*1000 || slices[1].HourlyMs[0] != 60*60*1000 {
			t.Fatalf("unexpected day 2 slice: %+v", slices[1])
		}
		assertConservation(t, slices, durMs)
	})

	t.Run("UTC+5:30 half-hour offset with millisecond remainder across 23:59:59.999", func(t *testing.T) {
		// 2026-06-15 23:59:59.999 UTC+5:30 == 2026-06-15 18:29:59.999 UTC
		startUTC := time.Date(2026, 6, 15, 18, 29, 59, 999*1_000_000, time.UTC)
		durMs := int64(5001) // 1ms on June 15, 5000ms on June 16
		slices := SplitSessionByLocalMidnight(startUTC, durMs, 330)
		if len(slices) != 2 {
			t.Fatalf("expected 2 slices, got %d", len(slices))
		}
		if slices[0].LocalDate != "2026-06-15" || slices[0].DurationMs != 1 || slices[0].HourlyMs[23] != 1 {
			t.Fatalf("unexpected day 1 slice: %+v", slices[0])
		}
		if slices[1].LocalDate != "2026-06-16" || slices[1].DurationMs != 5000 || slices[1].HourlyMs[0] != 5000 {
			t.Fatalf("unexpected day 2 slice: %+v", slices[1])
		}
		assertConservation(t, slices, durMs)
	})

	t.Run("multi-day 30h session splits across 3 local days", func(t *testing.T) {
		// Starts 2026-06-15 22:00:00 UTC+0, lasts 30 hours -> ends 2026-06-17 04:00:00
		startUTC := time.Date(2026, 6, 15, 22, 0, 0, 0, time.UTC)
		durMs := int64(30 * 3600 * 1000)
		slices := SplitSessionByLocalMidnight(startUTC, durMs, 0)
		if len(slices) != 3 {
			t.Fatalf("expected 3 slices, got %d: %+v", len(slices), slices)
		}
		if slices[0].LocalDate != "2026-06-15" || slices[0].DurationMs != 2*3600*1000 {
			t.Fatalf("unexpected slice 0: %+v", slices[0])
		}
		if slices[1].LocalDate != "2026-06-16" || slices[1].DurationMs != 24*3600*1000 {
			t.Fatalf("unexpected slice 1: %+v", slices[1])
		}
		if slices[2].LocalDate != "2026-06-17" || slices[2].DurationMs != 4*3600*1000 {
			t.Fatalf("unexpected slice 2: %+v", slices[2])
		}
		assertConservation(t, slices, durMs)
	})
}

func assertConservation(t *testing.T, slices []DaySlice, expectedMs int64) {
	t.Helper()
	var total int64
	for i, s := range slices {
		if i > 0 && slices[i-1].LocalDate >= s.LocalDate {
			t.Fatalf("slices not strictly ascending: %s >= %s", slices[i-1].LocalDate, s.LocalDate)
		}
		var hourSum int64
		for h, v := range s.HourlyMs {
			if v < 0 || v > 3_600_000 {
				t.Fatalf("hour %d out of bounds: %d", h, v)
			}
			hourSum += v
		}
		if hourSum != s.DurationMs {
			t.Fatalf("slice %s hourly sum %d != duration %d", s.LocalDate, hourSum, s.DurationMs)
		}
		total += s.DurationMs
	}
	if total != expectedMs {
		t.Fatalf("total conserved ms %d != expected %d", total, expectedMs)
	}
}
