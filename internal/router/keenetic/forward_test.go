package keenetic

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/probe"
)

func tproxyFixture(devices int) *Trial {
	tr := &Trial{
		scope: "192.168.9.0/24", profiles: true,
		policy: &networkPolicy{mode: "tproxy", scope: "home", sample: netip.MustParseAddr("192.168.9.21")},
	}
	if devices > 0 {
		tr.policy.scope = "selected"
		for i := 1; i <= devices; i++ {
			tr.policy.sources = append(tr.policy.sources, fmt.Sprintf("02:00:00:00:00:%02x", i))
		}
	}
	return tr
}

func TestDashboardCountersNeedNoCommand(t *testing.T) {
	f := Forward{t: &Trial{}, until: time.Now().Add(LeaseTime)}
	if _, _, ok := f.LastCounters(); ok {
		t.Fatal("fresh gate has no sample")
	}
	f.traffic = tunTraffic{tcp: 3, udp: 7, counted: true}
	if tcp, udp, ok := f.LastCounters(); !ok || tcp != 3 || udp != 7 {
		t.Fatal("wrong dashboard sample")
	}
	f.closed = true
	if _, _, ok := f.LastCounters(); ok {
		t.Fatal("sample from a closed gate")
	}
}

func TestTProxyIngressMatchesInstalledPlan(t *testing.T) {
	for _, scope := range []string{"home", "selected", "client"} {
		t.Run(scope, func(t *testing.T) {
			tr := tproxyFixture(map[string]int{"selected": 32, "client": 1}[scope])
			if scope == "client" {
				tr.client = tr.policy.sample
				tr.policy.scope = "client"
			}
			tr.overlay = []string{"-i br0 -p udp -m udp --dport 51820 -j RETURN"}
			var want, got []string
			for _, op := range tr.plan() {
				if strings.Contains(op.undo, " -D PREROUTING ") {
					want = append(want, strings.Replace(op.undo, " -D ", " -C ", 1))
				}
			}
			if len(want) != max(1, len(tr.policy.sources)) {
				t.Fatal("invalid fixture", want)
			}
			tr.run = func(cmd string) (string, error) {
				got = append(got, cmd)
				return "", nil
			}
			for range 2 {
				got = got[:0]
				if err := tr.checkHooks(); err != nil || !slices.Equal(got, want) {
					t.Fatal("expected every installed entry on each check", err, got)
				}
			}
		})
	}
}

func TestScopedIngressRejectsContradictoryListing(t *testing.T) {
	for _, mode := range []string{"tun", "tproxy"} {
		tr := tproxyFixture(4)
		p := tr.policy
		p.mode = mode
		p.ingress = newIngressIndex(tr.source(), p.sources)
		const header = "-P PREROUTING ACCEPT"
		var rows []string
		for _, mac := range p.sources {
			rows = append(rows, p.ingress.prefix+mac+ingressTarget)
		}
		all := header + "\n" + strings.Join(rows, "\n")
		listing, calls := "", 0
		tr.run = func(cmd string) (string, error) {
			calls++
			if cmd == ingressList {
				return listing, nil
			}
			return "", nil // Even successful individual checks cannot mask a conflict.
		}
		for _, raw := range []string{
			header, all + "\n-A PREROUTING -i br0" + ingressTarget,
			all + "\n" + rows[0], strings.Replace(all, rows[1], rows[0], 1),
			strings.Replace(all, "\n"+rows[0], "", 1),
		} {
			listing, calls = raw, 0
			if tr.checkIngress() != errIngress || calls != 1 {
				t.Fatal(mode, "accepted an inconsistent scope or fell back to -C")
			}
		}
		listing, calls = strings.ReplaceAll(all, " -s "+tr.source()+" -i br0", " -i br0 -s "+tr.source()), 0
		if tr.checkIngress() != nil || calls != 5 {
			t.Fatal(mode, "alternative flag order requires all individual checks")
		}
		listing, calls = all, 0
		if tr.checkIngress() != nil || calls != 1 {
			t.Fatal(mode, "compatible listing should use a single fresh read")
		}
	}
}

func TestTProxyIngressRetriesWholeScope(t *testing.T) {
	tr := tproxyFixture(3)
	var seen []int
	tr.run = func(cmd string) (string, error) {
		for i, mac := range tr.policy.sources {
			if strings.Contains(cmd, "--mac-source "+mac+" ") {
				seen = append(seen, i)
				if len(seen) == 2 {
					return "", ErrConflict
				}
				return "", nil
			}
		}
		t.Fatal("unexpected command", cmd)
		return "", ErrConflict
	}
	if err := tr.verifyHooks(); err != nil || !slices.Equal(seen, []int{0, 1, 0, 1, 2}) {
		t.Fatal("retry must verify all MACs again", err, seen)
	}
}

func TestTProxyCounterLossStopsRenewal(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		tr := tproxyFixture(0)
		want := ErrHooks
		if !scoped {
			tr.policy = nil
			want = ErrConflict
		}
		tr.run = func(cmd string) (string, error) {
			switch {
			case strings.HasPrefix(cmd, "iptables -t mangle -C PREROUTING "):
				return "", nil
			case cmd == "iptables -t mangle -nvx -L "+chain:
				return "1 5 TPROXY tcp", nil // UDP rule lost on firmware refresh
			default:
				t.Fatal("continued after losing counters", cmd)
				return "", ErrConflict
			}
		}
		until := time.Now().Add(LeaseTime)
		f := Forward{t: tr, until: until}
		if err := f.extend(false); !errors.Is(err, want) || f.until != until {
			t.Fatal("wrong recovery path or updated lease", err)
		}
	}
}

func BenchmarkTProxyRouteAndPolicy(b *testing.B) {
	const route = "local default dev lo scope host"
	const rules = "0: from all lookup local\n218:\tfrom all fwmark 0x4250 iif br0 lookup 218\n32766: from all lookup main"
	b.ReportAllocs()
	for b.Loop() {
		if !tproxyRoute(route) || !tproxyPolicy(rules, false) {
			b.Fatal("valid policy refused")
		}
	}
}

// Isolate the Go overhead of generating and checking hooks. No kernel or
// child-process latency is included. Each -C still runs on every pass.
func BenchmarkTProxyIngress(b *testing.B) {
	for _, devices := range []int{0, 32} {
		name := "home"
		if devices > 0 {
			name = "selected32"
		}
		b.Run(name, func(b *testing.B) {
			tr := tproxyFixture(devices)
			checks := 0
			tr.run = func(string) (string, error) { checks++; return "", nil }
			b.ReportAllocs()
			for b.Loop() {
				if err := tr.verifyHooks(); err != nil {
					b.Fatal(err)
				}
			}
			if checks != b.N*max(devices, 1) {
				b.Fatal("incomplete ingress checks", checks)
			}
		})
	}
}

func TestTUNResetAfterMissingHook(t *testing.T) {
	// A temporary hook failure can hide the reset until the retry. Observe
	// entry into the strict check through the session admission callback,
	// without requiring a real interface or allowing any kernel write.
	for _, tc := range []struct {
		name    string
		attempt leaseAttempt
		failure error
		want    error
		checks  int
	}{
		{"retry sees reset", leaseRetry, errReset, context.Canceled, 1},
		{"initial", leaseInitial, errReset, errReset, 0},
		{"first read", leaseNormal, errReset, errReset, 0},
		{"no recursion", leaseAfterReset, errReset, errReset, 0},
		{"missing counters", leaseRetry, errCounters, errCounters, 0},
		{"traffic stalled", leaseRetry, noDelivery, noDelivery, 0},
		{"lost device", leaseRetry, deviceCounters, deviceCounters, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, writes := repairFixture(t, true, 0)
			before := tunTraffic{tcp: 20, udp: 16, counted: true, silent: true}
			until := time.Now().Add(LeaseTime)
			f := Forward{t: tr, until: until, traffic: before}
			checks := 0
			f.admit = func() error { checks++; return context.Canceled }
			err := f.commitTUNSample(tc.attempt, tunTraffic{tcp: 1}, regionCounter{}, tc.failure)
			if err != tc.want || checks != tc.checks || len(*writes) != 0 || f.traffic != before || f.until != until {
				t.Fatal("unexpected reset path or partial commit", err, checks)
			}
		})
	}
}

func TestTUNRetryNeverRearmsExpiredLease(t *testing.T) {
	tr, writes := repairFixture(t, true, 0)
	for _, remaining := range []time.Duration{-time.Second, 2 * time.Second} {
		until := time.Now().Add(remaining)
		f := Forward{t: tr, until: until}
		got := f.commitTUNSample(leaseRetry, tunTraffic{}, regionCounter{}, errReset)
		want := errReset
		if remaining < 0 {
			want = ErrExpired
		}
		if got != want || f.until != until || len(*writes) != 0 {
			t.Fatal("changed expired or short lease", got)
		}
	}
}

func TestTUNRetryWriteFailureDoesNotRecheck(t *testing.T) {
	tr, _ := repairFixture(t, true, 0)
	run := tr.run
	writes := 0
	tr.run = func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "ipset -exist add ") {
			writes++
			if writes == 1 {
				return "", nil
			}
			return "", errReset
		}
		return run(cmd)
	}
	until := time.Now().Add(LeaseTime)
	f := Forward{t: tr, until: until}
	err := f.commitTUNSample(leaseRetry, tunTraffic{tcp: 3}, regionCounter{}, nil)
	if err != ErrLeaseWrite || writes != 2 || f.until != until || f.traffic.tcp != 0 {
		t.Fatal("partial write must be terminal", err, writes)
	}
}

func TestRepairPreservesLossHistory(t *testing.T) {
	tr := &Trial{}
	old := Forward{t: tr, closed: true, traffic: tunTraffic{tx: 25, rx: 9, silent: true}}
	f := Forward{t: tr, traffic: tunTraffic{rx: 9}}
	if f.ResumeTraffic(&old) != nil || f.traffic.observe(1, 9) {
		t.Fatal("unanswered traffic lost at repair")
	}
	f = Forward{t: tr, traffic: tunTraffic{rx: 10}}
	if f.ResumeTraffic(&old) != nil || !f.traffic.observe(1, 10) {
		t.Fatal("recovered flow rejected")
	}
	f = Forward{t: tr, traffic: tunTraffic{rx: 1}}
	if f.ResumeTraffic(&old) != ErrCheck {
		t.Fatal("different TUN counters accepted")
	}
	f = Forward{t: &Trial{}, traffic: tunTraffic{rx: 10}}
	if f.ResumeTraffic(&old) != ErrCheck {
		t.Fatal("new scope inherited old state")
	}
}

func TestForwardCloseVerifiesFailedRemoval(t *testing.T) {
	for _, tc := range []struct {
		name, fail, read, output string
		readErr, want            error
	}{
		{"firmware removed hook", "iptables -t filter -D", "", "", nil, nil},
		{"gate already gone", "ipset flush " + gate, "", "", nil, nil},
		{"TUN hook remains", "ip -4 route del", "iptables -t nat -S POSTROUTING", "-o " + probe.TUNName, nil, ErrCleanup},
		{"rule remains", "iptables -t filter -D", "iptables -t mangle -S", "-j " + chain, nil, ErrCleanup},
		{"set remains", "ipset destroy " + lease, "ipset list -n", lease, nil, ErrCleanup},
		{"read failed", "iptables -t filter -D", "ipset list -n", "", errors.New("read failed"), ErrCleanup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &Trial{scope: "192.168.9.0/24", profiles: true, tunMAC: "02:00:00:00:00:21", client: netip.MustParseAddr("192.168.9.21")}
			removed, checked, failed := false, false, false
			tr.run = func(cmd string) (string, error) {
				if strings.HasPrefix(cmd, tc.fail) {
					failed = true
					return "", errors.New("missing")
				}
				if cmd == "ipset destroy "+gate {
					removed = true
				}
				if cmd == tc.read || cmd == "ipset list -n" {
					if !removed {
						t.Fatal("verified before the last cleanup attempt", cmd)
					}
					checked = true
					return tc.output, tc.readErr
				}
				return "", nil
			}
			f := Forward{t: tr}
			if got := f.Close(); got != tc.want || !failed || !checked || f.Valid() {
				t.Fatal("close", got, "failed", failed, "checked", checked)
			}
			if got := f.Close(); got != tc.want {
				t.Fatal("repeat close", got)
			}
		})
	}
}

func TestForwardSafety(t *testing.T) {
	for _, fail := range []string{"", "ipset -exist add " + gate, "ipset -exist add " + lease, "-nvx"} {
		var seq []string
		tornDown := false
		tr := &Trial{scope: "192.168.9.0/24"}
		tr.run = func(cmd string) (string, error) {
			seq = append(seq, cmd)
			if cmd == "ipset destroy "+gate {
				tornDown = true
			}
			if len(seq) <= 4 || tornDown {
				return "", nil
			}
			if fail != "" && strings.Contains(cmd, fail) {
				return "", errors.New("fail")
			}
			switch {
			case strings.Contains(cmd, "-nvx"):
				return "1 5 TPROXY tcp\n4 1 TPROXY udp", nil
			case strings.Contains(cmd, "-S"):
				return "-j " + chain, nil
			case strings.Contains(cmd, "route show"):
				return "local default dev lo", nil
			case strings.Contains(cmd, "rule show"):
				return "fwmark " + mark + " lookup " + table, nil
			}
			return "", nil
		}
		f, err := tr.forward(context.Background())
		if fail != "" {
			tail := []string{"ipset destroy " + gate, "ip -4 rule show", "ip -4 route show table " + table, "iptables -t mangle -S", "ipset list -n"}
			if err == nil || f != nil || len(seq) < len(tail) || !slices.Equal(seq[len(seq)-len(tail):], tail) {
				t.Fatal("failed rollback", fail)
			}
			continue
		}
		if err != nil || !f.Valid() {
			t.Fatal("not active", err)
		}
		if f.extend(false) != nil {
			t.Fatal("renewal")
		}
		f.until = time.Now().Add(-time.Second)
		if f.Renew() != ErrExpired {
			t.Fatal("reactivated after expiry")
		}
		i := len(seq)
		if f.Close() != nil || seq[i] != "ipset flush "+gate || seq[i+1] != "ipset flush "+lease || !strings.HasPrefix(seq[i+2], "iptables -t mangle -D PREROUTING") {
			t.Fatal("unsafe cleanup order")
		}
		i = len(seq)
		f.Close()
		if len(seq) != i {
			t.Fatal("repeated cleanup")
		}
	}
}

func TestProfileTProxyRenewal(t *testing.T) {
	const rule = "218:\tfrom all fwmark 0x4250 iif br0 lookup 218"
	const route = "local default dev lo scope host"
	for _, tc := range []struct {
		name, policies, routes string
		valid, missingHook     bool
	}{
		{"home", "0: from all lookup local\n" + rule + "\n32766: from all lookup main", route, true, false},
		{"selected", "218: from all iif br0 fwmark 0x4250 lookup 218", "local default dev lo", true, false},
		{"split", "218: from all fwmark 0x4250 iif br0 lookup 217\n219: from all lookup 218", route, false, false},
		{"mark prefix", strings.Replace(rule, mark, mark+"1", 1), route, false, false},
		{"table prefix", rule + "0", route, false, false},
		{"extra selector", rule + " suppress_prefixlength 0", route, false, false},
		{"truncated rule", strings.TrimSuffix(rule, " 218"), route, false, false},
		{"truncated route", rule, "local default dev", false, false},
		{"different bridge", strings.Replace(rule, "br0", "br1", 1), route, false, false},
		{"priority", "1" + rule, route, false, false},
		{"duplicate priority", rule + "\n" + rule, route, false, false},
		{"narrower source", strings.Replace(rule, "from all", "from 192.168.9.21", 1), route, false, false},
		{"missing selector", "fwmark " + mark + " lookup " + table, route, false, false},
		{"different interface", rule, "local default dev lo1", false, false},
		{"additional route", rule, route + "\n192.0.2.0/24 dev br0", false, false},
		{"missing ingress", rule, route, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &Trial{scope: "192.168.9.0/24", profiles: true, policy: &networkPolicy{
				mode: "tproxy", scope: "home", sample: netip.MustParseAddr("192.168.9.21")}}
			hooks := 1
			if tc.name == "selected" || tc.missingHook {
				tr.policy.scope = "selected"
				tr.policy.sources = []string{"02:00:00:00:00:21", "02:00:00:00:00:22"}
				hooks = 2
			}
			var checks, reads, full, writes int
			tr.run = func(cmd string) (string, error) {
				switch {
				case strings.HasPrefix(cmd, "iptables -t mangle -C PREROUTING "):
					checks++
					if tc.missingHook && strings.Contains(cmd, tr.policy.sources[1]) {
						return "", ErrHooks
					}
				case cmd == "iptables -t mangle -nvx -L "+chain:
					return "1 5 TPROXY tcp\n4 1 TPROXY udp", nil
				case cmd == "iptables -t mangle -S":
					full++
					return "-j " + chain, nil
				case cmd == "ip -4 route show table "+table:
					return tc.routes, nil
				case cmd == "ip -4 rule show":
					return tc.policies, nil
				case strings.HasPrefix(cmd, "ipset test "):
					reads++
				case strings.HasPrefix(cmd, "ipset -exist add "):
					writes++
				default:
					t.Fatal(cmd)
				}
				return "", nil
			}
			f := Forward{t: tr, until: time.Now().Add(time.Second)}
			err := f.extend(false)
			if tc.valid {
				if err != nil || checks != hooks || reads != 2 || writes != 2 || full != 0 {
					t.Fatalf("error %v, hooks %d, set reads %d, writes %d, full dumps %d", err, checks, reads, writes, full)
				}
			} else if err == nil || writes != 0 {
				t.Fatal("renewed a broken TProxy path", err, writes)
			}
		})
	}
}

func TestTUNRenewOnlySamePhone(t *testing.T) {
	addr := netip.MustParseAddr("192.168.9.21")
	tr := &Trial{profiles: true, scope: "192.168.9.0/24"}
	if _, e := tr.ForwardTUN(context.Background()); e != ErrConflict {
		t.Fatal("bridge admitted")
	}
	tr.client = addr
	if _, e := tr.ForwardTUN(context.Background()); e != ErrConflict {
		t.Fatal("no MAC")
	}
	tr.tunMAC = "02:00:00:00:00:21"
	var added, checked int
	fail := ""
	tr.run = func(cmd string) (string, error) {
		switch {
		case strings.HasPrefix(cmd, "ipset -exist add "):
			if !strings.HasSuffix(cmd, " 192.168.9.21/32 timeout 32") {
				t.Fatal(cmd)
			}
			added++
		case strings.HasPrefix(cmd, "ipset test "):
			if !strings.HasSuffix(cmd, " 192.168.9.21") {
				t.Fatal(cmd)
			}
			checked++
			if fail != "" && strings.Contains(cmd, fail) {
				return "", ErrExpired
			}
		default:
			t.Fatal(cmd)
		}
		return "", nil
	}
	f := Forward{t: tr}
	if f.renewSets(true, addr) != nil || added != 2 || !f.Valid() {
		t.Fatal("initial")
	}
	if f.renewSets(false, addr) != nil || checked != 2 || added != 4 {
		t.Fatal("renewal")
	}
	if f.renewSets(false, addr.Next()) != ErrConflict {
		t.Fatal("wrong member")
	}
	for _, name := range []string{lease, gate} {
		fail = name
		if f.renewSets(false, addr) != ErrExpired || added != 4 {
			t.Fatal("revived expired gate")
		}
	}
	fail = ""
	f.until = time.Now().Add(-time.Second)
	if f.renewSets(false, addr) != ErrExpired || added != 4 {
		t.Fatal("revived expired lease")
	}
	tr.client = netip.Addr{}
	if f.renewSets(true, addr) != ErrConflict || added != 4 {
		t.Fatal("lost address")
	}
}
