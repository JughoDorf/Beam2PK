package probe

import (
	"context"
	"testing"
)

func TestLimits(t *testing.T) {
	for _, test := range []struct {
		input              string
		cpus, w, max, heap int
		low, known         bool
	}{
		{"MemTotal: 497680 kB\nMemAvailable: 262612 kB", 2, 4, 32, 48, false, true},
		{"MemTotal: 240000 kB\nMemAvailable: 114000 kB", 2, 1, 8, 48, false, true},
		{"MemTotal: 121000 kB\nMemAvailable: 55000 kB", 1, 1, 8, 32, false, true},
		{"MemTotal: 481000 kB\nMemAvailable: 10000 kB", 4, 1, 8, 32, true, true},
		{"MemTotal: 127000 kB\nMemFree: 5000 kB\nCached: 98000 kB\nShmem: 50000 kB", 1, 1, 8, 32, true, true},
		{"MemTotal: invalid", 1, 1, 8, 32, false, false},
	} {
		got := limits([]byte(test.input), test.cpus)
		if got.Known != test.known || got.Workers != test.w || got.Procs != min(test.w, 2) || got.Batch != test.max || got.HeapMiB != test.heap || got.Low != test.low {
			t.Fatalf("limits %+v", got)
		}
	}
}
func TestSerialCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := 0
	parallelLimit(ctx, 8, 1, func(_ int) { n++; cancel() })
	if n != 1 {
		t.Fatal("extra work after cancellation")
	}
}

func TestColdBatch(t *testing.T) {
	if !coldBatch([]int{0}, []Result{{Problem: Failed}}) {
		t.Fatal("cold transport")
	}
	for _, other := range []Result{{MS: 12, HTTPStatus: 204}, {Problem: Timeout}, {Problem: "targetcert"}, {Problem: Unexpected, HTTPStatus: 403}} {
		if coldBatch([]int{0, 1}, []Result{{Problem: Failed}, other}) {
			t.Fatal("must not retry", other)
		}
	}
}
