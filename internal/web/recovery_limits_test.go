package web

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

// No real clock sleeps or cron schedule. Each step represents one watchdog
// invocation. The fixture has no launcher, DNS client or network adapter.
func TestRecoveryLimits(t *testing.T) {
	for _, engine := range []string{"mihomo", "xray"} {
		for _, mode := range []string{"tun", "tproxy"} {
			for _, cause := range []string{"wan", "core", "stop", "other-exit", "conflict", "denied"} {
				t.Run(engine+"/"+mode+"/"+cause, func(t *testing.T) {
					if cause == "wan" {
						checkWANWait(t, engine, mode)
						return
					}
					checkRecoveryLimit(t, engine, mode, cause)
				})
			}
		}
	}
}

type standbyJobs struct {
	fakeJobs
	standby, failEnter, failLeave bool
	enters, leaves                int
}

func (j *standbyJobs) SetWANStandby(on bool) error {
	if on {
		j.enters++
		if j.failEnter {
			return errors.New("cannot defer")
		}
	} else {
		j.leaves++
		if j.failLeave {
			return errors.New("cannot resume")
		}
	}
	j.standby = on
	return nil
}

// Keep the WAN wait independent of both finite budgets, including when
// the gate has already been released after several failed launches.
func checkWANWait(t *testing.T, engine, mode string) {
	t.Helper()
	a, _ := recoveryPanel(t, engine)
	defer a.Shutdown()
	s := a.lib.Current()
	member := s.Member
	j := &standbyJobs{}
	direct, provider := 0, 0
	v := &homeVPN{
		network: &networkOptions{Mode: mode, Scope: "home", Routing: probe.RouteOptions{Mode: "ru"}, Reconnect: true},
		jobs:    j, profile: s.Selected, subscription: s.ID, memberAtLaunch: member, reconnect: true,
		failures: 4, waits: 9,
		direct: func(context.Context) bool { direct++; return false },
		capture: func(context.Context) (forwarding, error) {
			t.Fatal("no interception before the selected exit passes")
			return nil, nil
		},
	}
	a.vpn = v
	fetch := a.fetch
	a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
		provider++
		if j.standby || j.leaves != 1 || !v.wanWait.since.IsZero() {
			t.Fatal("short watchdog cadence was not restored before the request")
		}
		return subs.Subscription{}, subs.ErrNetwork
	}
	steps := 16 // exceeds both budgets even in the short suite
	if os.Getenv("BEAM2PK_SOAK") == "1" {
		steps = 3 + 72*60
	}
	for i := 1; i <= steps; i++ {
		v.retryAt = time.Time{}
		before := time.Now()
		a.checkHome(t.Context(), v, false)
		after := time.Now()
		state := a.connectionState()
		if a.vpn != v || !j.Alive() || v.link != nil || a.conn.core != nil || v.waitSaved ||
			state["confirmed"] != false || state["route"] != "DIRECT" || state["wanSlow"] != (i >= 3) ||
			v.waits != 9 || v.failures != 4 || provider != 0 || direct != i || s.Member != member || s.Selected != v.profile {
			t.Fatal("changed session or spent a launch while offline", i)
		}
		if i <= 2 {
			delay := time.Duration(i) * 15 * time.Second
			if v.retryAt.Before(before.Add(delay)) || v.retryAt.After(after.Add(delay)) || j.enters != 0 {
				t.Fatal("wrong initial delay", i)
			}
		} else if !j.standby || j.enters != 1 || j.leaves != 0 || v.retryAt.Before(before.Add(10*time.Second)) ||
			v.retryAt.After(after.Add(70*time.Second)) || !v.retryAt.Equal(v.retryAt.Truncate(time.Minute)) {
			t.Fatal("minute pacing lost", i)
		}
		next := v.retryAt
		a.checkHome(t.Context(), v, true)
		a.checkHome(t.Context(), v, false)
		if direct != i || !v.retryAt.Equal(next) || provider != 0 {
			t.Fatal("cooldown bypassed by manual or early check")
		}
	}
	if a.lastFault == nil || a.lastFault.Stage != "WAN" || a.lastFault.At <= 0 {
		t.Fatal("missing WAN diagnostic")
	}
	requireNoBootMarker(t, a)
	v.direct = func(context.Context) bool { return true }
	v.retryAt = time.Time{}
	a.checkHome(t.Context(), v, false)
	if provider != 1 || v.failures != 4 || v.catalogFailures != 1 || v.waits != 9 || !j.Alive() || a.vpn != v || a.conn.core != nil {
		t.Fatal("catalog outage consumed the last launch")
	}
	a.fetch = fetch
	opens := 0
	a.openNetwork = func(context.Context, *subs.Subscription, networkOptions, string, bool, subs.Profile, []subs.Node) (probe.Session, probe.Result, string, error) {
		opens++
		// The same cause returned by the launcher must NOT count as
		// another catalog outage.
		return nil, probe.Result{}, "", subs.ErrNetwork
	}
	v.retryAt = time.Time{}
	a.checkHome(t.Context(), v, false)
	if opens != 1 || v.catalogFailures != 0 || v.failures != 5 || v.waits != 9 || j.Alive() || a.vpn != nil || a.conn.core != nil {
		t.Fatal("the last launch must consume exactly the remaining budget")
	}
}

func TestWANStandbyFailureIsSafe(t *testing.T) {
	for _, failEnter := range []bool{false, true} {
		a, _ := recoveryPanel(t, "mihomo")
		s := a.lib.Current()
		j := &standbyJobs{failEnter: failEnter, failLeave: true}
		calls := 0
		v := &homeVPN{network: &networkOptions{Mode: "tun", Scope: "home", Reconnect: true},
			profile: s.Selected, subscription: s.ID, jobs: j, reconnect: true, memberAtLaunch: s.Member,
			direct: func(context.Context) bool { calls++; return calls > 3 }}
		a.vpn = v
		a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
			t.Fatal("provider contacted without a working schedule")
			return subs.Subscription{}, subs.ErrNetwork
		}
		for range 3 {
			v.retryAt = time.Time{}
			a.checkHome(t.Context(), v, false)
		}
		a.checkHome(t.Context(), v, false)
		if j.enters != 1 || j.standby == failEnter || calls != 3 || a.vpn != v {
			t.Fatal("standby failure bypassed WAN rate limit")
		}
		v.retryAt = time.Time{}
		a.checkHome(t.Context(), v, false)
		if j.leaves != 1 || j.Alive() || calls != 4 || a.vpn != nil || a.conn.core != nil || v.link != nil {
			t.Fatal("failed cadence restoration retained a launch")
		}
	}
}

func TestRetryRequiresOriginalPhoneBeforeEachLaunch(t *testing.T) {
	for _, engine := range []string{"mihomo", "xray"} {
		for _, mode := range []string{"tun", "tproxy"} {
			t.Run(engine+"/"+mode, func(t *testing.T) {
				a, _ := recoveryPanel(t, engine)
				defer a.Shutdown()
				s := a.lib.Current()
				v := &homeVPN{network: &networkOptions{Mode: mode, Scope: "client", Reconnect: true},
					jobs: &fakeJobs{}, profile: s.Selected, subscription: s.ID, memberAtLaunch: s.Member, reconnect: true,
					tunClient: netip.MustParseAddr("192.168.9.11"), clientMAC: "02:00:00:00:00:11",
					direct: func(context.Context) bool { return true },
					capture: func(context.Context) (forwarding, error) {
						t.Fatal("used the previous device binding")
						return nil, nil
					}}
				a.vpn = v
				checks := 0
				a.bindRetry = func(_ context.Context, current *homeVPN) error {
					checks++
					if current != v || v.network.Scope != "client" || v.tunClient.String() != "192.168.9.11" ||
						v.clientMAC != "02:00:00:00:00:11" || len(v.network.Clients) != 0 {
						t.Fatal("retried with a different device or scope")
					}
					return keenetic.ErrPeer
				}
				a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
					t.Fatal("provider request before confirming the device")
					return subs.Subscription{}, subs.ErrNetwork
				}
				for i := 1; i <= 10; i++ {
					v.retryAt = time.Time{}
					a.checkHome(t.Context(), v, false)
					if checks != i || v.waits != i || v.failures != 0 || v.link != nil || a.conn.core != nil {
						t.Fatal("incorrect device budget", i)
					}
					if i < 10 && (a.vpn != v || !v.jobs.Alive() || !v.retryAt.After(time.Now())) {
						t.Fatal("lost waiting session", i)
					}
				}
				if v.jobs.Alive() || a.vpn != nil || a.lastFault == nil || a.lastFault.Stage != "Устройства" {
					t.Fatal("device checks failed to terminate safely")
				}
			})
		}
	}
}

func checkRecoveryLimit(t *testing.T, engine, mode, cause string) {
	t.Helper()
	a, host := recoveryPanel(t, engine)
	defer a.Shutdown()
	s := a.lib.Current()
	member := s.Member
	jobs := &fakeJobs{}
	v := &homeVPN{
		network: &networkOptions{Mode: mode, Scope: "home", Routing: probe.RouteOptions{Mode: "ru"}, Reconnect: true},
		jobs:    jobs, profile: s.Selected, subscription: s.ID, reconnect: true, memberAtLaunch: member,
		direct: func(context.Context) bool { return true },
		capture: func(context.Context) (forwarding, error) {
			t.Fatal("enabled interception without a confirmed exit")
			return nil, nil
		},
	}
	a.vpn = v
	if cause == "conflict" {
		v.network.Routing = probe.RouteOptions{Mode: "custom", VPN: []string{"ok.invalid", "192.168.9.9"}}
	}
	requests, starts := 0, 0
	fetch := a.fetch
	a.fetch = func(ctx context.Context, src subs.Source) (subs.Subscription, error) {
		requests++
		if cause == "denied" {
			return subs.Subscription{}, subs.ErrDenied
		}
		return fetch(ctx, src)
	}
	var last *fakeGateway
	a.openNetwork = func(_ context.Context, sub *subs.Subscription, opts networkOptions, exclude string, short bool, p subs.Profile, nodes []subs.Node) (probe.Session, probe.Result, string, error) {
		starts++
		if !recoveryExitMatches(p, nodes, host) || sub.Member != member ||
			exclude != "" || short || opts.Mode != mode || sub.ID != s.ID || p.ID != v.profile || last != nil && last.Alive() {
			t.Fatal("retry changed server, mode or session ownership")
		}
		last = &fakeGateway{make(chan struct{}), true, "PROXY"}
		if cause == "other-exit" {
			return last, ok204(1), "different-exit", nil
		}
		return last, probe.Result{}, "", probe.ErrCoreSlow
	}

	// Deliberately independent of the production constants.
	steps, wantRequests, wantStarts := 1, 1, 1
	switch cause {
	case "core":
		steps, wantRequests, wantStarts = 5, 5, 5
	case "conflict":
		wantRequests, wantStarts = 0, 0
	case "denied":
		wantStarts = 0
	}
	for i := 1; i <= steps; i++ {
		v.retryAt = time.Time{}
		before := time.Now()
		a.checkHome(t.Context(), v, false)
		if v.link != nil || a.conn.core != nil || last != nil && last.Alive() ||
			s.Selected != v.profile || s.Member != member || a.connectionState()["confirmed"] != false {
			t.Fatal("unsafe failed attempt", i)
		}
		if i == steps && cause != "stop" {
			break
		}
		if a.vpn != v || !jobs.Alive() || v.retryAt.Before(before.Add(retryDelay(i))) ||
			a.connectionState()["route"] != "DIRECT" {
			t.Fatal("missing backoff or premature stop", i)
		}
		requestCount, startCount, deadline := requests, starts, v.retryAt
		a.checkHome(t.Context(), v, true)
		if requests != requestCount || starts != startCount || !v.retryAt.Equal(deadline) {
			t.Fatal("manual recheck bypassed the cooldown")
		}
		if cause == "stop" {
			if _, _, err := a.sessionAction(t.Context(), s, command{Action: "stop"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if a.vpn != nil || jobs.Alive() || a.lastFault == nil || a.lastFault.At <= 0 {
		t.Fatal("missing failure record or pending job after terminal event")
	}
	v.retryAt = time.Time{}
	a.checkHome(t.Context(), v, false)
	if requests != wantRequests || starts != wantStarts || a.vpn != nil || a.conn.core != nil {
		t.Fatal("wrong budget or stale callback", requests, starts)
	}
	switch cause {
	case "denied":
		if !s.Revoked || a.lastFault.Stage != "Подписка" {
			t.Fatal("provider refusal hidden")
		}
	case "conflict":
		err := v.network.Routing.ValidateSelection()
		var row *probe.RouteIssue
		if !errors.Is(err, probe.ErrRoutes) || !errors.As(err, &row) || row.Row != 2 ||
			a.lastFault.Reason != row.Error() || strings.Contains(a.lastFault.Reason, "192.168.9.9") {
			t.Fatal("missing or unsafe routing diagnostic")
		}
	}
}
