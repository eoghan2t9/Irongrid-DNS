package dnsserver

import (
	"testing"
	"time"
)

// A percentile is reported as the top of its bucket, so it must stay close to
// the measured time: a 1.1s answer is not a 4s one.
func TestLatencyPercentileStaysNearTheMeasuredTime(t *testing.T) {
	for _, tc := range []struct {
		took time.Duration
		want float64
	}{
		{0, 1},
		{12 * time.Millisecond, 16},
		{1100 * time.Millisecond, 2048},
		{3 * time.Second, 4096},
		{5 * time.Second, 8192},
		// Beyond the last bucket only the lower bound is known.
		{time.Minute, 16384},
	} {
		var h latencyHist
		h.record(tc.took)
		if got := h.pct(99); got != tc.want {
			t.Errorf("p99 of %v = %v ms, want %v", tc.took, got, tc.want)
		}
	}
}
