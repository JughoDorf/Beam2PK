package web

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
)

func requireCatalogReservation(t *testing.T, a *app, failures, waits, attempt int) int64 {
	t.Helper()
	raw, err := os.ReadFile(a.bootPath())
	var saved bootRecord
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.Wait == nil || saved.Bound || saved.Wait.CatalogRetryAt <= time.Now().Unix() {
		t.Fatal("missing bounded catalog reservation", err)
	}
	due := saved.Wait.CatalogRetryAt
	requireBootMarker(t, a, a.boot.id, &bootWait{Failures: failures, Waits: waits, CatalogFailures: attempt, CatalogRetryAt: due})
	return due
}

func TestCatalogDelayRespectsProvider(t *testing.T) {
	for i, sec := range []int{30, 60, 120, 240, 480, 900, 900, 900, 900} {
		want := time.Duration(sec) * time.Second
		if catalogDelay(i+1, 0) != want || catalogDelay(i+1, 2*time.Second) != want ||
			catalogDelay(i+1, 24*time.Hour) != 24*time.Hour {
			t.Fatal("bad provider or local deadline", i+1)
		}
	}
}

func TestCatalogBudgetPreservesServer(t *testing.T) {
	for _, engine := range []string{"xray", "mihomo"} {
		for _, mode := range []string{"tun", "tproxy"} {
			t.Run(engine+"/"+mode, func(t *testing.T) {
				settings := networkOptions{Mode: mode, Scope: "home", AutoStart: true, Reconnect: true, Routing: probe.RouteOptions{Mode: "ru"}}
				a, host := armPlanFixture(t, engine, settings)
				defer a.Shutdown()
				j := &standbyJobs{}
				v := queueIsolatedBoot(t, a, j)
				v.failures, v.waits = 4, 3
				v.direct = func(context.Context) bool { return true }
				fetch := a.fetch
				requests, opens, captures := 0, 0, 0
				temporary := []error{subs.ErrNetwork, subs.ErrDNS, subs.ErrRateLimit, subs.ErrTimeout, subs.ErrNetwork, subs.ErrRateLimit}
				v.capture = func(context.Context) (forwarding, error) {
					captures++
					if opens != 1 || j.standby || v.waitSaved || requests != len(temporary)+1 {
						t.Fatal("premature capture")
					}
					return &fakeForward{}, nil
				}
				a.fetch = func(ctx context.Context, src subs.Source) (subs.Subscription, error) {
					requests++
					if j.standby {
						t.Fatal("missing fast schedule")
					}
					requireCatalogReservation(t, a, 4, 3, requests)
					if requests <= len(temporary) {
						return subs.Subscription{}, temporary[requests-1]
					}
					return fetch(ctx, src)
				}
				a.openNetwork = func(_ context.Context, s *subs.Subscription, o networkOptions, exclude string, short bool, p subs.Profile, nodes []subs.Node) (probe.Session, probe.Result, string, error) {
					opens++
					requireNoBootMarker(t, a)
					if j.standby || !v.ownsSelection(s) || !recoveryExitMatches(p, nodes, host) || exclude != "" || o.Mode != mode || o.Scope != "home" || short {
						t.Fatal("unexpected launch")
					}
					return &fakeGateway{make(chan struct{}), true, "PROXY"}, ok204(5), p.Pinned, nil
				}
				a.mu.Lock()
				defer a.mu.Unlock()
				for i := range temporary {
					v.retryAt = time.Time{}
					before := time.Now()
					a.checkHome(t.Context(), v, false)
					after := time.Now()
					d := catalogDelay(i+1, 0)
					status := a.connectionState()
					if a.vpn != v || !v.waitSaved || v.failures != 4 || v.waits != 3 || v.catalogFailures != i+1 || v.retryAt.Before(before.Add(d)) || v.retryAt.After(after.Add(d)) ||
						status["catalogFailures"] != i+1 || status["catalogLimit"] != 10 || status["attempt"] != 4 || status["route"] != "DIRECT" || status["confirmed"] != false ||
						v.link != nil || a.conn.core != nil || opens != 0 || captures != 0 || !j.Alive() || j.standby != (i >= 1) {
						t.Fatal("catalog wait leaked or changed the authorized run", i, a.conn.message)
					}
					due := requireCatalogReservation(t, a, 4, 3, i+1)
					if due != v.retryAt.Unix()+1 {
						t.Fatal("deadline lost on disk")
					}
					stored, err := os.Stat(a.bootPath())
					if err != nil {
						t.Fatal(err)
					}
					for range 5 {
						a.checkHome(t.Context(), v, false)
						a.checkHome(t.Context(), v, true)
					}
					current, err := os.Stat(a.bootPath())
					if err != nil || !os.SameFile(stored, current) || !current.ModTime().Equal(stored.ModTime()) || requests != i+1 {
						t.Fatal("cooldown wrote files or contacted the provider")
					}
				}
				v.retryAt = time.Time{}
				a.checkHome(t.Context(), v, false)
				if opens != 1 || captures != 1 || v.catalogFailures != 0 || v.failures != 5 || v.waits != 3 || v.waitSaved || a.connectionState()["confirmed"] != true || j.enters != j.leaves {
					t.Fatal("fresh catalog was not used for the last permitted launch", a.conn.message)
				}
				requireBootMarker(t, a, a.boot.id, nil)
			})
		}
	}
}

func TestCatalogWaitAcrossReboots(t *testing.T) {
	a := reopenVPN(t, savedVPN(t, "tun", "home", true), "second")
	defer func() { a.Shutdown() }()
	for i := 1; i <= 10; i++ {
		j := &standbyJobs{}
		v := queueIsolatedBoot(t, a, j)
		if v.catalogFailures != i-1 || v.failures != 0 || !v.waitSaved || j.standby != (i >= 3) {
			t.Fatal("boot lost wait", i)
		}
		if i > 1 {
			if time.Until(v.retryAt) < catalogDelay(i-1, 0)-5*time.Second {
				t.Fatal("reboot bypassed delay", i)
			}
			v.direct = func(context.Context) bool { t.Fatal("WAN check before cooldown elapsed"); return false }
			a.checkHome(t.Context(), v, false)
		}
		v.direct = func(context.Context) bool { return true }
		v.capture = func(context.Context) (forwarding, error) { t.Fatal("cached credentials used"); return nil, nil }
		checks := 0
		a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
			checks++
			if i == 10 {
				requireNoBootMarker(t, a)
			} else {
				requireCatalogReservation(t, a, 0, 0, i)
			}
			return subs.Subscription{}, subs.ErrRateLimit
		}
		v.retryAt = time.Time{}
		a.checkHome(t.Context(), v, false)
		if checks != 1 || v.failures != 0 || a.conn.core != nil || v.link != nil {
			t.Fatal("wrong budget", i)
		}
		if i < 10 {
			if a.vpn != v || !j.Alive() || v.catalogFailures != i {
				t.Fatal("premature stop", i)
			}
			id := "second"
			if i%2 == 0 {
				id = "third"
			}
			a = reopenVPN(t, a, id)
		} else {
			if a.vpn != nil || j.Alive() || a.conn.message != catalogStop {
				t.Fatal("retry budget reset on restart")
			}
			requireNoBootMarker(t, a)
		}
	}
}

func TestCatalogStopAfterRestart(t *testing.T) {
	for _, reason := range []string{"stop", "denied", "lost cadence", "moved server"} {
		t.Run(reason, func(t *testing.T) {
			a := reopenVPN(t, savedVPN(t, "tproxy", "selected", true), "second")
			v := queueIsolatedBoot(t, a, &fakeJobs{})
			// Simulate a shutdown immediately after atomically reserving
			// an in-flight catalog lookup. No result or credentials on disk.
			v.catalogFailures = 1
			if err := a.reserveCatalog(v, a.lib.Current()); err != nil {
				t.Fatal(err)
			}
			until := requireCatalogReservation(t, a, 0, 0, 2)
			a = reopenVPN(t, a, "second")
			defer a.Shutdown()
			j := &standbyJobs{failLeave: reason == "lost cadence"}
			v = queueIsolatedBoot(t, a, j)
			if v.retryAt.Unix() != until || !j.standby || v.catalogFailures != 2 {
				t.Fatal("in-flight request not charged")
			}
			v.direct = func(context.Context) bool { return true }
			v.capture = func(context.Context) (forwarding, error) { t.Fatal("unexpected capture"); return nil, nil }
			switch reason {
			case "stop":
				if _, _, err := a.sessionAction(t.Context(), a.lib.Current(), command{Action: "stop"}); err != nil {
					t.Fatal(err)
				}
			case "denied":
				a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
					return subs.Subscription{}, subs.ErrDenied
				}
			case "moved server":
				a.lib.Current().Member++
			}
			v.retryAt = time.Time{}
			a.checkHome(t.Context(), v, false)
			if a.vpn != nil || j.Alive() || v.link != nil || a.conn.core != nil || (reason == "denied") != a.lib.Current().Revoked {
				t.Fatal("unsafe or stale callback", reason)
			}
			requireNoBootMarker(t, a)
		})
	}
}
