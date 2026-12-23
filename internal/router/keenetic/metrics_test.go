package keenetic

import (
	"testing"
	"time"
)

func TestMetrics(t *testing.T) {
	if wanName("br0 00000000 00 01 0 0 0 00000000\nppp1 00000000 00 01 0 0 20 00000000\nppp0 00000000 00 01 0 0 10 00000000") != "ppp0" {
		t.Fatal("wan")
	}
	a := parseCounts("cpu  5 5 0 20 2 0 0 0 2 0\n", "ppp0: 100 0 0 0 0 0 0 0 80 0", "ppp0")
	b := parseCounts("cpu  30 5 0 90 7 0 0 0 2 0\n", "ppp0: 600 0 0 0 0 0 0 0 180 0", "ppp0")
	b.at = a.at.Add(500 * time.Millisecond)
	r := interval(a, b, "WAN")
	if r.CPU != 25 || r.Down != 8000 || r.Up != 1600 || r.Source != "WAN" {
		t.Fatal(r)
	}
	if bad := interval(b, a, "WAN"); bad.Source != "" || bad.CPU != -1 {
		t.Fatal(bad)
	}
}
