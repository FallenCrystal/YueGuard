package store

import (
	"database/sql"
	"fmt"
	"time"
)

// TimeLayout is fixed-width 27-char UTC RFC3339 with microseconds so SQLite lexicographical
// ordering matches chronological ordering exactly across sub-second boundaries.
const TimeLayout = "2006-01-02T15:04:05.000000Z"

// FormatTime formats t in UTC using TimeLayout.
func FormatTime(t time.Time) string {
	return t.UTC().Format(TimeLayout)
}

// FormatNullTime formats an optional *time.Time into a sql.NullString.
func FormatNullTime(t *time.Time) sql.NullString {
	if t == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: FormatTime(*t), Valid: true}
}

// ParseTime parses a persisted timestamp string (supports RFC3339Nano and RFC3339).
func ParseTime(s string) (time.Time, error) {
	if t, err := time.Parse(TimeLayout, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("parse timestamp %q: invalid format", s)
}

// ParseNullTime parses a nullable timestamp column into *time.Time.
func ParseNullTime(ns sql.NullString) (*time.Time, error) {
	if !ns.Valid || ns.String == "" {
		return nil, nil
	}
	t, err := ParseTime(ns.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}
