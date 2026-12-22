package model

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateReason(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"짧은 사유", "짧은 사유"},
		{strings.Repeat("가", 300), strings.Repeat("가", 300)},
		{"a" + strings.Repeat("가", 300), "a" + strings.Repeat("가", 299)},
		{strings.Repeat("a", 301), strings.Repeat("a", 300)},
	} {
		got := TruncateReason(tc.in)
		if got != tc.want || !utf8.ValidString(got) {
			t.Errorf("TruncateReason(%d bytes) = %d bytes, want %d", len(tc.in), len(got), len(tc.want))
		}
	}
}
