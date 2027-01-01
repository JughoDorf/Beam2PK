package keenetic

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func testOverlayTrial(mode string) *Trial {
	return &Trial{scope: "192.168.9.0/24", profiles: true, policy: &networkPolicy{
		mode: mode, scope: "home", sample: netip.MustParseAddr("192.168.9.2")}}
}

func TestOverlayUDPOnly(t *testing.T) {
	opt := Overlay{Target: "scope", Extra: []string{"udp@203.0.113.11"}}
	rules, e := opt.compile(nil)
	if e != nil || !slices.Equal(rules, []string{"-d 203.0.113.11/32 -i br0 -p udp -j RETURN"}) {
		t.Fatal(e, rules)
	}
	for _, v := range []string{"udp@udp:2134", "udp@203.0.113.11/32", "udp@0.0.0.0/0", "udp@203.0.113.0/24", "udp@example.org"} {
		opt.Extra[0] = v
		if _, e := opt.compile(nil); e == nil {
			t.Fatal(v)
		}
	}
}

func TestOverlayInspectDetached(t *testing.T) {
	tr, err := testOverlayTrial("tun").WithOverlay(&Overlay{Target: "scope", Presets: []string{"tailscale"}})
	if err != nil {
		t.Fatal(err)
	}
	const list = "iptables -t mangle -S"
	m := len(bypassDestinations) + 1
	serialized, args := tr.fragment(m)
	for _, extra := range []string{tr.overlay[0], "-i br0 -p udp -m udp --sport 41642 -j RETURN"} {
		s := residualState()
		s["ipset list -n"] = lease
		s["ipset list "+lease] = "References: 1"
		s[list] = "-N " + chain + "\n-A " + chain + " " + extra + "\n-A " + chain + " " + serialized
		s[list+" "+chain] = s[list]
		s["iptables -t mangle -C "+chain+" "+extra] = ""
		s["iptables -t mangle -C "+chain+" "+args] = ""
		tr.run = func(cmd string) (string, error) {
			if v, ok := s[cmd]; ok {
				return v, nil
			}
			t.Fatal(cmd)
			return "", ErrConflict
		}
		if _, ok := tr.inspectEmpty(); ok != (extra == tr.overlay[0]) {
			t.Fatal(extra)
		}
	}
}

func TestOverlayExcludesOnlyExplicitLANTransports(t *testing.T) {
	for _, mode := range []string{"tun", "tproxy"} {
		base := testOverlayTrial(mode)
		o := &Overlay{Target: "scope", Presets: []string{"radmin", "tailscale", "easytier"}}
		tr, err := base.WithOverlay(o)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{
			"-p tcp -m tcp --dport 17301", "-p udp -m udp --sport 41641",
			"-p udp -m udp --sport 11010:11012", "-p udp -m udp --dport 11010:11012",
			"-p tcp -m tcp --dport 11010:11013",
		}
		o.Presets[0] = "zerotier"
		if len(base.overlay) != 0 || len(tr.overlay) != len(want) {
			t.Fatal("mutated plan")
		}
		var got []string
		seen := false
		for _, op := range tr.plan() {
			if strings.Contains(op.add, " -j MARK ") || strings.Contains(op.add, " -j TPROXY ") {
				seen = true
			}
			if !strings.HasPrefix(op.add, "iptables -t mangle -A "+chain+" -i br0 ") {
				continue
			}
			if seen || !strings.HasSuffix(op.add, " -j RETURN") || op.undo != strings.Replace(op.add, " -A ", " -D ", 1) {
				t.Fatal(op)
			}
			got = append(got, strings.TrimSuffix(strings.TrimPrefix(op.add, "iptables -t mangle -A "+chain+" -i br0 "), " -j RETURN"))
		}
		if !seen || !slices.Equal(got, want) {
			t.Fatal(mode, got)
		}
		target := "MARK"
		if mode == "tproxy" {
			target = "TPROXY"
		}
		basic := "10 200 " + target + " tcp -- * *\n6 200 " + target + " udp -- * *"
		prefix := strings.Repeat("3 90 RETURN udp -- br0 *\n", len(want))
		for i, raw := range []string{prefix + basic, basic, basic + "\n" + prefix} {
			tr.run = func(string) (string, error) { return raw, nil }
			tcp, udp, ok := tr.counts()
			if ok != (i == 0) || tcp != 10 || udp != 6 {
				t.Fatal("incorrect overlay counters", tcp, udp, ok)
			}
		}
	}
}

func TestOverlayLimits(t *testing.T) {
	const mac = "02:00:00:00:00:af"
	for _, line := range []string{"0.0.0.0/0", "26.0.0.0/8", "10.1.1.1/24", "2001:db8::1", "10.0.0.0/15", "224.0.0.1", "127.0.0.1", "test.test", "udp:443", "src-udp:0", "tcp:65536", "udp:4567 -j ACCEPT", "tcp:03000", "udp:4567:5555", "tcp:4096\n", "src-tcp:8080", "", "-j RETURN"} {
		o := Overlay{Target: "scope", Extra: []string{line}}
		if o.Validate(nil, "home", nil) == nil {
			t.Fatal("accepted", line)
		}
	}
	for _, o := range []Overlay{
		{Target: "scope"}, {Target: "", Presets: []string{"radmin"}}, {Target: "--jump", Presets: []string{"radmin"}},
		{Target: "scope", Presets: []string{"x"}}, {Target: "scope", Presets: []string{"radmin", "radmin"}},
		{Target: "scope", Extra: make([]string, 17)}, {Target: "scope", Extra: []string{"192.0.2.0/24", "192.0.2.30"}},
	} {
		if o.Validate(nil, "home", nil) == nil {
			t.Fatal(o)
		}
	}
	o := Overlay{Target: mac, Presets: []string{"wireguard", "zerotier"}, Extra: []string{"192.0.2.0/24", "tcp:21010", "udp:51821", "src-udp:41642"}}
	if o.Validate([]string{"192.0.2.1"}, "home", nil) == nil || o.Validate(nil, "selected", []string{"02:00:00:00:00:11"}) == nil {
		t.Fatal("conflict")
	}
	tr, err := testOverlayTrial("tun").WithOverlay(&o)
	if err != nil || len(tr.overlay) != 7 {
		t.Fatal(err)
	}
	for _, rule := range tr.overlay {
		if !strings.Contains(rule, "-i br0 ") || !strings.HasSuffix(rule, "-m mac --mac-source 02:00:00:00:00:AF -j RETURN") {
			t.Fatal(rule)
		}
	}
	tr.policy.scope = "selected"
	tr.policy.sources = []string{"02:00:00:00:00:11"}
	if _, err := tr.WithOverlay(&o); err == nil {
		t.Fatal("wrong client")
	}
}

func TestOverlayRollbackOnMissingMatch(t *testing.T) {
	tr, err := testOverlayTrial("tun").WithOverlay(&Overlay{Target: "scope", Presets: []string{"tailscale", "easytier"}})
	if err != nil {
		t.Fatal(err)
	}
	var ops []string
	rejected := errors.New("unsupported port")
	tr.run = func(cmd string) (string, error) {
		if strings.Contains(cmd, "--sport 11010:11012") {
			return "", rejected
		}
		if strings.Contains(cmd, " -A PREROUTING") || strings.Contains(cmd, "ipset add") {
			t.Fatal("enabled before validation")
		}
		if strings.Contains(cmd, " -A "+chain) || strings.Contains(cmd, " -D "+chain) {
			ops = append(ops, cmd)
		}
		return "", nil
	}
	if e := tr.apply(context.Background(), false, func() error { t.Fatal("body"); return nil }); !errors.Is(e, rejected) {
		t.Fatal(e)
	}
	if len(ops) == 0 || len(ops)%2 != 0 {
		t.Fatal(ops)
	}
	for i, cmd := range ops[:len(ops)/2] {
		if strings.Replace(cmd, " -A ", " -D ", 1) != ops[len(ops)-1-i] {
			t.Fatal("unbalanced", ops)
		}
	}
}
