package web

import (
	"context"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
)

type reloadProbe struct {
	*fakeGateway
	count int
	check func(context.Context, int) probe.Result
}

func (p *reloadProbe) CheckHealth(ctx context.Context) probe.Result {
	p.count++
	return p.check(ctx, p.count)
}

func TestReloadRecoveryBounded(t *testing.T) {
	for _, mode := range []string{"tun", "tproxy"} {
		for _, step := range []string{"timeout", "lost", "tls", "relay", "manual", "budget", "direct", "stale"} {
			t.Run(mode+"/"+step, func(t *testing.T) {
				a := autoFixture(t)
				s := a.lib.Current()
				old, next := &fakeForward{}, &fakeForward{}
				core := &reloadProbe{fakeGateway: &fakeGateway{make(chan struct{}), true, "PROXY"}}
				v := &homeVPN{jobs: &fakeJobs{}, link: old, profile: s.Selected, subscription: s.ID, reconnect: true,
					network: &networkOptions{Mode: mode, Scope: "home", Reconnect: true},
					direct:  func(context.Context) bool { return true },
					capture: func(context.Context) (forwarding, error) {
						if step != "timeout" || !old.closed || core.count != 2 {
							t.Fatal("unconfirmed restoration")
						}
						return next, nil
					}}
				a.vpn, a.conn = v, connection{core: core, best: "fixed"}
				ctx := t.Context()
				if step == "budget" {
					limited, cancel := context.WithTimeout(ctx, 4*time.Second)
					defer cancel()
					ctx = limited
				}
				core.check = func(ctx context.Context, n int) probe.Result {
					if !old.closed || old.count != 0 || n > 2 {
						t.Fatal("old gate or excess retries")
					}
					if n == 1 {
						switch step {
						case "tls":
							return probe.Result{Problem: "targetcert"}
						case "relay":
							return probe.Result{Problem: probe.Timeout, ViaRelay: true}
						case "manual":
							if a.interruptRetry("stale", false) || a.interruptRetry(a.currentRun(), true) || !a.interruptRetry(a.currentRun(), false) || ctx.Err() == nil {
								t.Fatal("stop did not own exactly one run")
							}
						case "stale":
							s.Selected = "gone"
						}
						return probe.Result{Problem: probe.Timeout}
					}
					if step == "lost" {
						return probe.Result{Problem: probe.Timeout}
					}
					if step == "direct" {
						core.path = "DIRECT"
					}
					return ok204(45)
				}
				err := a.restoreForwarding(ctx, v, s, core)
				again := step == "timeout" || step == "lost" || step == "direct"
				if (core.count == 2) != again || core.count == 0 || a.cancelRetry != nil || a.retryRun != "" || a.retryActive {
					t.Fatal("budget or cancellation registration", core.count, err)
				}
				if step == "timeout" {
					if err != nil || a.conn.core != core || v.link != next || a.conn.best != "fixed" || v.last == 0 {
						t.Fatal("lost original session", err)
					}
				} else if err == nil || v.link != old || !old.closed || v.last != 0 || a.lastConfirmedAt != 0 {
					t.Fatal("published unverified session", err)
				}
				a.stop("")
			})
		}
	}
}

func TestReloadPreservesReason(t *testing.T) {
	a := autoFixture(t)
	s := a.lib.Current()
	core := &fakeGateway{make(chan struct{}), true, "PROXY"}
	old := &firmwareForward{issue: keenetic.ErrHooks}
	a.conn = connection{core: core, best: "fixed"}
	v := &homeVPN{jobs: &fakeJobs{}, link: old, profile: s.Selected, subscription: s.ID, reconnect: true,
		network: &networkOptions{Mode: "tun", Scope: "home", Reconnect: true}, direct: func(context.Context) bool { return true },
		capture: func(context.Context) (forwarding, error) { return &fakeForward{}, nil }}
	a.vpn = v
	a.firewallEvent(t.Context(), v)
	history := a.diagnosticHistory()
	if len(history) != 2 || history[1].Summary != "Событие Keenetic. "+keenetic.HookDiagnostic(keenetic.ErrHooks.Error()) {
		t.Fatal(history)
	}
	a.stop("")
}
