package web

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

// Model capability checks without touching a host interface, an engine or
// a device. Losing TUN alone may suggest TProxy, never another engine.
func TestConnectionPlanConstraints(t *testing.T) {
	for _, engine := range []string{"xray", "mihomo"} {
		for _, tc := range []struct {
			name        string
			installed   bool
			common, tun error
			want        string
		}{
			{"available", true, nil, nil, "tun"},
			{"no-tun", true, nil, probe.ErrTUN, "tproxy"},
			{"missing-core", false, nil, nil, ""},
			{"ipv6", true, keenetic.ErrHomeIPv6, nil, ""},
			{"netfilter", true, keenetic.ErrNetfilter, probe.ErrTUN, ""},
			{"conflict", true, keenetic.ErrConflict, nil, ""},
			{"private-error", true, errors.New("private.invalid"), nil, ""},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				p := chooseConnection(engine == "mihomo", tc.installed, tc.common, tc.tun)
				if p.Engine != engine || p.Mode != tc.want || p.Reason == "" || strings.Contains(p.Reason, "private.invalid") {
					t.Fatal("wrong recommendation or unfiltered reason")
				}
				for _, mode := range []string{"tun", "tproxy"} {
					reason, blocked := p.Blocked[mode]
					if blocked != (tc.want == "" || tc.want == "tproxy" && mode == "tun") || blocked && (reason == "" || reason == nil) {
						t.Fatal("wrong blocked modes", mode)
					}
					// Empty engine follows the format. A fixed engine can
					// only restrict the plan further.
					for _, fixed := range []string{"", "xray", "mihomo"} {
						o := networkOptions{AutoMode: true, Mode: mode, Engine: fixed}
						want := tc.want == mode && (fixed == "" || fixed == engine)
						if (p.accept(o) == nil) != want {
							t.Fatal("accepted a changed plan or rejected a matching one", mode, fixed)
						}
					}
				}
			})
		}
	}
	p := chooseConnection(true, true, nil, probe.ErrTUNRange)
	if p.Mode != "tproxy" || p.Engine != "mihomo" || p.Blocked["tun"] != recoveryHint(probe.ErrTUNRange) {
		t.Fatal("Mihomo TUN range conflict was hidden")
	}
}

func TestConnectionPlanPreservesManualUpgrade(t *testing.T) {
	for _, engine := range []string{"xray", "mihomo"} {
		t.Run(engine, func(t *testing.T) {
			a, _ := recoveryPanel(t, engine)
			s := a.lib.Current()
			o := a.networkSettings()
			if !o.AutoMode || o.Engine != "" || o.Scope != "client" || !o.compatible(s) || o.validatePolicy(true) != nil {
				t.Fatal("new subscription needs a safe format-bound default")
			}
			o.Engine = "invalid"
			if o.validate() == nil || o.compatible(s) {
				t.Fatal("unknown engine accepted")
			}
			o.Engine = "mihomo"
			if engine == "mihomo" {
				o.Engine = "xray"
			}
			if o.compatible(s) {
				t.Fatal("explicit incompatible engine accepted")
			}
			o.Engine = ""
			o.Routing.Mode = "provider"
			if o.compatible(s) != (engine == "xray") {
				t.Fatal("list of servers treated as an Xray routing policy")
			}

			// This file predates both fields. The new recommendation
			// must not upgrade a manual TProxy policy to automatic TUN.
			raw := []byte(`{"mode":"tproxy","scope":"selected","clients":["02:00:00:00:00:31"],"routing":{"mode":"ru"},"reconnect":true,"autoStart":false}`)
			if err := os.WriteFile(a.networkFile(), raw, 0600); err != nil {
				t.Fatal(err)
			}
			next := reopenVPN(t, a, "same")
			defer next.Shutdown()
			got := next.networkSettings()
			want := networkOptions{Mode: "tproxy", Scope: "selected", Clients: []string{"02:00:00:00:00:31"},
				Routing: probe.RouteOptions{Mode: "ru"}, Reconnect: true}
			after, err := os.ReadFile(next.networkFile())
			if err != nil || !bytes.Equal(raw, after) || !reflect.DeepEqual(got, want) {
				t.Fatal("manual settings changed on restart", err)
			}
		})
	}
}

func armPlanFixture(t *testing.T, engine string, o networkOptions) (*app, string) {
	t.Helper()
	a, host := recoveryPanel(t, engine)
	a.boot = &bootIdentity{"before", "bridge"}
	s := a.lib.Current()
	v := &homeVPN{network: &o, subscription: s.ID, profile: s.Selected, memberAtLaunch: s.Member, jobs: &fakeJobs{},
		link: &fakeForward{}, reconnect: o.Reconnect}
	a.vpn = v
	if !o.compatible(s) || a.storeOptions(o) != nil || a.armBoot(s, v) != nil {
		t.Fatal("cannot arm connection plan")
	}
	next := reopenVPN(t, a, "after")
	next.fetch = a.fetch
	return next, host
}

func TestConnectionPlanResumeAndRetryKeepPair(t *testing.T) {
	for _, engine := range []string{"xray", "mihomo"} {
		for _, mode := range []string{"tun", "tproxy"} {
			for _, policy := range []struct {
				name, fixed string
				autoMode    bool
			}{
				{"automatic", "", true},
				{"fixed-engine", engine, true},
				{"fixed-mode", "", false},
				{"manual", engine, false},
			} {
				t.Run(engine+"/"+mode+"/"+policy.name, func(t *testing.T) {
					o := networkOptions{Mode: mode, AutoMode: policy.autoMode, Engine: policy.fixed,
						Scope: "selected", Clients: []string{"02:00:00:00:00:31"},
						Routing: probe.RouteOptions{Mode: "ru"}, Reconnect: true, AutoStart: true}
					a, host := armPlanFixture(t, engine, o)
					defer a.Shutdown()
					a.mu.Lock()
					defer a.mu.Unlock()
					jobs := &fakeJobs{}
					v := queueIsolatedBoot(t, a, jobs)
					if !reflect.DeepEqual(*v.network, o) || !v.ownsSelection(a.lib.Current()) {
						t.Fatal("boot changed approval")
					}
					binds, opens, captures := 0, 0, 0
					link := &fakeForward{}
					core := &fakeGateway{make(chan struct{}), true, "PROXY"}
					v.direct = func(context.Context) bool { return true }
					a.bindRetry = func(_ context.Context, current *homeVPN) error {
						binds++
						if v != current || !reflect.DeepEqual(*current.network, o) {
							t.Fatal("unexpected renegotiation during boot")
						}
						v.capture = func(context.Context) (forwarding, error) {
							captures++
							if opens != 2 || a.conn.core != core {
								t.Fatal("opened packet gates before successful retry")
							}
							return link, nil
						}
						return nil
					}
					a.openNetwork = func(ctx context.Context, s *subs.Subscription, opts networkOptions, exclude string, short bool, p subs.Profile, nodes []subs.Node) (probe.Session, probe.Result, string, error) {
						opens++
						if ctx.Value(endpointKey{}) != &v.endpointDNS {
							t.Fatal("address preferences lost across retry")
						}
						want := o
						want.Routing.CheckSelection = true
						if !reflect.DeepEqual(opts, want) || s.NativeXray != (engine == "xray") || p.ID != v.profile ||
							!v.ownsSelection(s) || !recoveryExitMatches(p, nodes, host) || short || exclude != "" {
							t.Fatal("changed engine, policy, transport or selected server")
						}
						if opens == 1 {
							return nil, probe.Result{}, "", probe.ErrCoreSlow
						}
						return core, ok204(15), p.Pinned, nil
					}
					a.checkHome(t.Context(), v, false)
					if opens != 1 || captures != 0 || a.vpn != v || v.link != nil || !v.retryAt.After(time.Now()) {
						t.Fatal("missing bounded retry after temporary startup error")
					}
					v.retryAt = time.Time{}
					a.checkHome(t.Context(), v, false)
					if opens != 2 || captures != 1 || binds != 1 || a.vpn != v || v.link != link || a.conn.core != core ||
						!reflect.DeepEqual(*v.network, o) || a.connectionState()["confirmed"] != true {
						t.Fatal("retry lost the confirmed pair")
					}
					requireBootMarker(t, a, "after", nil)
					a.stop("")
					requireNoBootMarker(t, a)
					if jobs.Alive() || core.Alive() || link.Valid() {
						t.Fatal("stop retained resources")
					}
				})
			}
		}
	}
}

func TestConnectionPlanRejectsChangeBeforeBoot(t *testing.T) {
	for _, change := range []string{"mode", "fixed", "mismatch", "automatic", "format"} {
		t.Run(change, func(t *testing.T) {
			o := networkOptions{AutoMode: true, Mode: "tproxy", Scope: "home", Routing: probe.RouteOptions{Mode: "ru"},
				Reconnect: true, AutoStart: true}
			a, _ := armPlanFixture(t, "xray", o)
			defer a.Shutdown()
			switch change {
			case "mode":
				o.Mode = "tun"
			case "fixed":
				o.Engine = "xray"
			case "mismatch":
				o.Engine = "mihomo"
			case "automatic":
				o.AutoMode = false
			case "format":
				s := a.lib.Current()
				s.NativeXray, s.ProviderRules, s.SplitRU, s.Format = false, false, true, "VLESS"
			}
			if err := a.storeOptions(o); err != nil {
				t.Fatal(err)
			}
			err := a.queueBoot(func(*homeVPN) (checks, error) {
				t.Fatal("scheduled a different pair after reboot")
				return nil, nil
			})
			if err == nil || a.vpn != nil || a.conn.core != nil {
				t.Fatal("accepted a stale restart marker")
			}
			requireNoBootMarker(t, a)
		})
	}
}
