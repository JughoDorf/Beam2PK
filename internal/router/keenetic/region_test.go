package keenetic

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/routing"
)

type shortOutput struct{}

func (shortOutput) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestTProxyRegionalStream(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deployment", "keenetic", "data", "ru-lan.txt")
	ips, source, err := routing.RegionalPlan(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := source.Text()
	if err != nil {
		t.Fatal(err)
	}
	var dst strings.Builder
	if err := directEntries(raw, &dst); err != nil {
		t.Fatal(err)
	}
	rest := dst.String()
	for _, ip := range ips {
		line, tail, ok := strings.Cut(rest, "\n")
		if !ok || line != "add "+ruSet+" "+ip {
			t.Fatal("kernel and Xray prefixes differ", ip)
		}
		rest = tail
	}
	if rest != "" || directEntries(raw, shortOutput{}) == nil || !errors.Is(directEntries("192.0.2.0/24", shortOutput{}), io.ErrShortWrite) {
		t.Fatal("extra output or short write ignored")
	}
}

func TestTProxyRegionalScope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ru-lan.txt")
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deployment", "keenetic", "data", "ru-lan.txt"))
	if err != nil || os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("fixture", err)
	}
	_, src, err := routing.RegionalPlan(path)
	if err != nil {
		t.Fatal(err)
	}
	tr := tproxyFixture(2)
	mem := probe.RouterLimits{Known: true, Available: 64 << 10}
	for _, limit := range []probe.RouterLimits{{}, {Available: 100 << 10}, {Known: true, Available: 20 << 10}, {Known: true, Low: true, Available: 45 << 10}} {
		if tr.withRegion(src, limit) != tr {
			t.Fatal("reserved memory used for optional set")
		}
	}
	if tr.withRegion(routing.RegionSource{}, mem) != tr {
		t.Fatal("offload without a pinned list")
	}
	tr.policy.mode = "tun"
	if tr.withRegion(src, mem) != tr {
		t.Fatal("TUN was changed")
	}
	tr.policy.mode = "tproxy"
	active := tr.withRegion(src, mem)
	if active == tr || active.ruFile != path || tr.ruFile != "" || active.policy != tr.policy {
		t.Fatal("original scope changed")
	}
	if err = os.WriteFile(path, []byte("192.0.2.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := active.loadDirect(t.Context(), path); err != errIPList {
		t.Fatal("changed input accepted", err)
	}
}

// Use only simulated router operations. No ingress may be installed until a
// failed optional set has been removed and the scoped preflight repeated.
func TestTProxyRegionalRollback(t *testing.T) {
	for _, failure := range []string{"none", "create", "load", "return", "residual", "conflict", "cancel", "scope", "short"} {
		t.Run(failure, func(t *testing.T) {
			tr := tproxyFixture(2)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if failure == "short" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 2*time.Second)
				defer stop()
			}
			tr.ruFile = "fixture"
			active, created, loaded, clean, checks, ingress, writes := false, false, false, false, 0, 0, 0
			tr.loadDirect = func(context.Context, string) error {
				if active || !created || loaded {
					t.Fatal("attempt to write to a live, missing or reused set")
				}
				loaded = true
				switch failure {
				case "cancel":
					cancel()
					return errIPList
				case "load", "residual", "scope":
					return errIPList
				}
				return nil
			}
			tr.run = func(cmd string) (string, error) {
				switch {
				case cmd == ruCreate:
					if created || checks != 1 || failure == "short" {
						t.Fatal("unexpected set creation")
					}
					if failure == "create" {
						return "", ErrConflict
					}
					created = true
				case cmd == "ipset destroy "+ruSet:
					if !created {
						t.Fatal("foreign set cleanup")
					}
					clean = true
				case cmd == "ipset list -n":
					if failure == "residual" && clean || failure == "conflict" {
						return ruSet, nil
					}
				case strings.HasSuffix(cmd, " "+ruReturn) && strings.Contains(cmd, " -A "):
					if !loaded || checks != 1 {
						t.Fatal("direct rule without a populated set")
					}
					if failure == "return" {
						return "", ErrConflict
					}
				case strings.Contains(cmd, " -I PREROUTING "):
					if !strings.Contains(cmd, "--mac-source "+tr.policy.sources[ingress]) || failure != "none" && failure != "short" && (checks != 2 || created && !clean) {
						t.Fatal("incorrect scope or unsafe fallback")
					}
					ingress++
					active = true
				case cmd == "iptables -t mangle -nvx -L "+chain:
					return "1 5 TPROXY tcp\n4 1 TPROXY udp", nil
				case cmd == "ip -4 route show table "+table && active:
					return "local default dev lo scope host", nil
				case cmd == "ip -4 rule show" && active:
					return "218: from all fwmark 0x4250 iif br0 lookup 218", nil
				case strings.HasPrefix(cmd, "ipset -exist add "):
					writes++
				case strings.HasPrefix(cmd, "ip -4 route del "):
					active = false
				}
				return "", nil
			}
			f, err := tr.networkForward(ctx, func(curr *Trial) error {
				checks++
				if curr.policy != tr.policy || checks > 2 {
					t.Fatal("changed scope or repeated fallback")
				}
				if failure == "scope" && checks > 1 {
					return ErrConflict
				}
				return nil
			})
			switch failure {
			case "residual", "conflict", "cancel", "scope":
				if err == nil || f != nil || ingress != 0 || writes != 0 {
					t.Fatal("unsafe activation", err, ingress, writes)
				}
			default:
				if err != nil || f == nil || !f.Valid() || ingress != 2 || writes != 2 || (f.t.ruFile != "") != (failure == "none") {
					t.Fatal("failed activation", err, ingress, writes)
				}
				if err := f.Close(); err != nil || active || created && !clean {
					t.Fatal("failed cleanup", err)
				}
			}
		})
	}
}
