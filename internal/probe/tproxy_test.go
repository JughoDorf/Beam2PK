package probe

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"beam2pk/internal/subs"
)

func TestTProxyDetection(t *testing.T) {
	for _, mode := range []string{"ru", "services", "global", "provider", "custom", ""} {
		in := transparentXray(TrialPort, mode)
		settings := in["settings"].(object)
		if settings["network"] != "tcp,udp" || settings["followRedirect"] != true || in["listen"] != "127.0.0.1" {
			t.Fatal("changed TProxy binding", mode)
		}
		if mode == "global" {
			if in["sniffing"] != nil {
				t.Fatal("unnecessary payload inspection")
			}
			r := Runner{Gateway: true, Routing: RouteOptions{Mode: mode}}
			plan, err := r.sessionPolicy(routeFixture(), "exit-0-")
			if err != nil || plan.dns != nil || plan.domainStrategy != "AsIs" {
				t.Fatal("unexpected global domain strategy")
			}
			for _, rule := range plan.rules {
				if rule["domain"] != nil || rule["protocol"] != nil {
					tags, _ := rule["inboundTag"].([]string)
					if !slices.Equal(tags, []string{"local-client"}) {
						t.Fatal("TProxy domain decision needs detection")
					}
				}
			}
			continue
		}
		sniff, ok := in["sniffing"].(object)
		if !ok || sniff["enabled"] != true || sniff["routeOnly"] != true || !slices.Equal(sniff["destOverride"].([]string), []string{"http", "tls", "quic"}) {
			t.Fatal("lost hostname detection", mode)
		}
	}
}

func TestTProxyMeasurementIsolation(t *testing.T) {
	p := routeFixture()
	ins := []object{xInbound(19003, "check-1", &lane{"test", "test"})}
	rules := []object{{"type": "field", "inboundTag": []string{"check-1"}, "outboundTag": "exit-1-"}}
	plan := p.checkConfig(true, p.outs[1:2], ins, rules)
	r := plan["routing"].(object)
	outs := plan["outbounds"].([]object)
	if plan["dns"] != nil || plan["burstObservatory"] != nil || r["balancers"] != nil || r["domainStrategy"] != "AsIs" ||
		len(outs) != 2 || outs[0]["protocol"] != "blackhole" || outs[1]["tag"] != "exit-1-" || len(r["rules"].([]object)) != 1 {
		t.Fatal("measurement loaded unrelated exits, provider rules or an unsafe default")
	}
	if r["rules"].([]object)[0]["outboundTag"] != "exit-1-" {
		t.Fatal("probe went to a different outbound")
	}
	// The production and desktop plans still need the complete profile.
	for _, cfg := range []object{p.config(ins, rules, "exit-1-"), p.checkConfig(false, nil, ins, rules)} {
		if cfg["dns"] == nil || len(cfg["outbounds"].([]object)) != 5 || len(cfg["routing"].(object)["rules"].([]object)) != 3 {
			t.Fatal("measurement changed actual routing")
		}
	}
}

func TestTProxyStartGuard(t *testing.T) {
	for _, r := range []Runner{{}, {Gateway: true, LocalOnly: true}, {Gateway: true, phoneTUN: true}} {
		if _, _, _, err := r.StartTProxy(t.Context(), subs.Profile{}, nil, 0, 0); err != ErrCore {
			t.Fatal("wrong TProxy scope", err)
		}
	}
	for _, name := range []string{"b2xcore", "b2core"} {
		if !routerCore(filepath.Join("lab", name)) || routerCore(name+".exe") || routerCore("xray") {
			t.Fatal("router startup budget not applied correctly")
		}
		p := &process{router: true, done: make(chan struct{})}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if !errors.Is(p.ready(ctx, ""), context.Canceled) {
			t.Fatal("ignored startup cancellation")
		}
		close(p.done)
		if !errors.Is(p.ready(t.Context(), ""), errRejected) {
			t.Fatal("ignored process exit")
		}
	}
}
