package netboot

import (
	"testing"
	"time"
)

// TestFmtDuration checks the format ("Ns" under a minute, "Nm Ns" from a
// minute up): must match cmd/main.go:fmtDuration byte for byte, the same
// text shown in Console on both platforms.
func TestFmtDuration(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want string
	}{
		{0, "0s"},
		{500 * time.Millisecond, "1s"}, // rounds to the nearest second
		{8 * time.Second, "8s"},
		{59 * time.Second, "59s"},
		{60 * time.Second, "1m 0s"},
		{65 * time.Second, "1m 5s"},
		{125 * time.Second, "2m 5s"},
		{3600 * time.Second, "60m 0s"},
	}
	for _, c := range cases {
		if got := fmtDuration(c.in); got != c.want {
			t.Errorf("fmtDuration(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestFmtDurationRoundsToNearestSecond(t *testing.T) {
	// 8.6s must round to 9s, not truncate to 8s.
	if got := fmtDuration(8600 * time.Millisecond); got != "9s" {
		t.Fatalf("fmtDuration(8.6s) = %q, want \"9s\" (rounded, not truncated)", got)
	}
}
