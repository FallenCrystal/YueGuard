package appusage

import "testing"

func TestSanitizeCSVCell(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"benign", "Alpha Game", "Alpha Game"},
		{"rfc4180 punctuation", "Game, \"Super\" Edition\nLine2", "Game, \"Super\" Edition\nLine2"},
		{"equals formula", `=CMD|'/C calc'!A0`, `'=CMD|'/C calc'!A0`},
		{"plus formula", "+1+1", "'+1+1"},
		{"minus formula", "-2+3", "'-2+3"},
		{"at formula", "@SUM(A1:A2)", "'@SUM(A1:A2)"},
		{"leading spaces formula", "   =1+1", "'   =1+1"},
		{"leading newline formula", "\n+1+1", "'\n+1+1"},
		{"leading tab benign", "\tbenign", "'\tbenign"},
		{"leading tab formula", "\t=1+1", "'\t=1+1"},
		{"leading cr benign", "\rbenign", "'\rbenign"},
		{"leading cr formula", "\r-2+3", "'\r-2+3"},
		{"numeric timestamp", "2026-12-18T12:00:00Z", "2026-12-18T12:00:00Z"},
		{"non-negative duration", "60000", "60000"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeCSVCell(tc.in); got != tc.want {
				t.Fatalf("sanitizeCSVCell(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
