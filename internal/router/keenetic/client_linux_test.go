//go:build linux

package keenetic

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// Explicit hardware test. Only independent client HTTPS sockets on the
// designated source ports are eligible. No other home connection can match.
func TestOneClient(t *testing.T) {
	raw := os.Getenv("BEAM_LAN_TEST_SOURCE")
	if raw == "" {
		t.Skip("requires explicit test client")
	}
	ip, e := netip.ParseAddr(raw)
	if e != nil || !ip.Is4() || !ip.IsPrivate() {
		t.Fatal("client")
	}
	tr, e := New()
	if e != nil || !netip.MustParsePrefix(tr.scope).Contains(ip) {
		t.Fatal("bridge")
	}
	run := tr.run
	tr.run = func(cmd string) (string, error) {
		if strings.Contains(cmd, "PREROUTING") {
			before := " -i br0 -s " + tr.scope + " "
			if !strings.Contains(cmd, before) {
				return "", ErrConflict
			}
			cmd = strings.Replace(cmd, before, " -i br0 -s "+ip.String()+"/32 -p tcp --sport 46250:46289 --dport 443 ", 1)
		}
		return run(cmd)
	}
	f, e := tr.Forward(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if f.Close() != nil {
			t.Fatal("cleanup")
		}
	}()
	fmt.Println("test-ready")
	time.Sleep(12 * time.Second)
	packets, _, ok := f.Counters()
	if !ok || packets == 0 {
		t.Fatal("no test packets")
	}
	t.Log("tcp packets", packets)
}
