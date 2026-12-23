package web

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

type fakeForward struct {
	closed bool
	count  int
}

func (l *fakeForward) Valid() bool                      { return !l.closed }
func (l *fakeForward) Renew() error                     { l.count++; return nil }
func (l *fakeForward) Close() error                     { l.closed = true; return nil }
func (l *fakeForward) Counters() (uint64, uint64, bool) { return 1, 2, true }

type fakeJobs struct{ closed bool }

func (j *fakeJobs) Alive() bool { return !j.closed }
func (j *fakeJobs) Close()      { j.closed = true }

type fakeGateway struct {
	done  chan struct{}
	valid bool
	path  string
}

func (g *fakeGateway) Alive() bool {
	select {
	case <-g.done:
		return false
	default:
		return true
	}
}
func (g *fakeGateway) Stop() {
	if g.Alive() {
		close(g.done)
	}
}
func (g *fakeGateway) Check(context.Context) probe.Result {
	if g.valid {
		return ok204(50)
	}
	return probe.Result{Problem: probe.Timeout}
}
func (g *fakeGateway) Path(context.Context) (string, error) { return g.path, nil }
func (g *fakeGateway) Done() <-chan struct{}                { return g.done }

func TestDeviceTUNFailOpen(t *testing.T) {
	for _, failure := range []string{"exit", "wan", "core", "cron", "stop", "expired"} {
		t.Run(failure, func(t *testing.T) {
			a := autoFixture(t)
			ctx := context.Background()
			core := &fakeGateway{make(chan struct{}), true, "PROXY"}
			f, j := &fakeForward{}, &fakeJobs{}
			up := true
			a.conn = connection{core: core}
			v := &homeVPN{link: f, jobs: j, tunClient: netip.MustParseAddr("192.168.9.21"), direct: func(context.Context) bool { return up }}
			a.vpn = v
			a.checkHome(ctx, v, false)
			state := a.connectionState()
			if f.count != 1 || state["home"] != false || state["tunClient"] != "192.168.9.21" || state["reconnect"] != false {
				t.Fatal(state)
			}
			switch failure {
			case "exit":
				core.valid = false
			case "wan":
				up = false
			case "core":
				core.Stop()
			case "cron":
				j.Close()
			case "stop":
				a.stop("")
			case "expired":
				a.lib.Current().Expires = time.Now().Unix() - 10
			}
			a.checkHome(ctx, v, false)
			if a.vpn != nil || !f.closed || !j.closed || core.Alive() || f.count != 1 {
				t.Fatal("not stopped")
			}
			if state := a.connectionState(); state["running"] != false || state["tunClient"] != nil || state["retryAt"] != nil {
				t.Fatal(state)
			}
		})
	}
}

func TestTUNPeerBoundaries(t *testing.T) {
	a := app{trial: &keenetic.Trial{}, dir: t.TempDir()}
	for _, text := range []string{"client-tun", "br0-home", "admin-tun-once", "client-tun-35s", "192.168.9.21"} {
		for _, url := range []string{"http://127.0.0.1/api/action", "https://router/api/action"} {
			r := httptest.NewRequest("POST", url, nil)
			r.RemoteAddr = "127.0.0.1:8088"
			r.Header.Set("X-Forwarded-For", "192.168.9.21")
			r.Header.Set("Origin", "http://127.0.0.1")
			if tr, e := a.tunPeer(r, text); e == nil || tr != nil {
				t.Fatal("unbound activation", text)
			}
		}
	}
}

func TestHomeDisconnectAndRecover(t *testing.T) {
	for _, failure := range []string{"exit", "direct", "fallback", "process", "manual", "cancel", "revoked", "limit"} {
		t.Run(failure, func(t *testing.T) {
			a := autoFixture(t)
			a.mu.Lock()
			defer a.mu.Unlock()
			s := a.lib.Current()
			s.SplitRU = true
			selected := s.Selected
			a.trial = &keenetic.Trial{}
			ctx := context.Background()
			link := &fakeForward{}
			job := &fakeJobs{}
			core := &fakeGateway{make(chan struct{}), true, "PROXY"}
			a.conn = connection{core: core}
			up := true
			v := &homeVPN{link: link, jobs: job, reconnect: failure != "manual", direct: func(context.Context) bool { return up }}
			v.capture = func(context.Context) (forwarding, error) {
				if !link.closed || core.Alive() {
					t.Fatal("old state still active")
				}
				return &fakeForward{}, nil
			}
			a.vpn = v
			a.checkHome(ctx, v, false)
			if link.count != 1 || a.conn.checked == 0 {
				t.Fatal("no renewal")
			}
			switch failure {
			case "direct":
				up = false
			case "fallback":
				core.path = "DIRECT"
			case "process":
				core.Stop()
			default:
				core.valid = false
			}
			a.checkHome(ctx, v, false)
			if !link.closed || core.Alive() || a.active() || link.count != 1 {
				t.Fatal("not fail-open")
			}
			if failure == "manual" {
				if !job.closed || a.vpn != nil {
					t.Fatal("retry without consent")
				}
				return
			}
			if a.vpn == nil || v.link != nil || job.closed || a.connectionState()["route"] != "DIRECT" {
				t.Fatal("not awaiting reconnect")
			}
			tries := 0
			a.start = func(_ context.Context, n subs.Node, _ int, _ int64) (probe.Session, probe.Result, error) {
				tries++
				if n.Host != "north.invalid" {
					t.Fatal("wrong profile")
				}
				if failure == "limit" {
					return nil, probe.Result{Problem: probe.Timeout}, probe.ErrAccess
				}
				return &fakeGateway{make(chan struct{}), true, "PROXY"}, ok204(21), nil
			}
			a.retryHome(ctx, v)
			if tries != 0 {
				t.Fatal("no backoff")
			}
			if failure == "cancel" {
				a.stop("")
			}
			if failure == "revoked" {
				s.Revoked = true
			}
			v.retryAt = time.Time{}
			a.retryHome(ctx, v)
			if failure == "cancel" || failure == "revoked" {
				if tries != 0 || !job.closed || a.vpn != nil {
					t.Fatal("retried after cancellation")
				}
				return
			}
			if failure == "limit" {
				for i := 0; i < 5; i++ {
					v.retryAt = time.Time{}
					a.retryHome(ctx, v)
				}
				if tries != 5 || !job.closed || a.active() {
					t.Fatal("retry bound", tries)
				}
				return
			}
			if failure == "direct" {
				if tries != 0 || a.vpn == nil || v.link != nil {
					t.Fatal("retry during outage")
				}
				up = true
				v.retryAt = time.Time{}
				a.retryHome(ctx, v)
			}
			if !a.active() || s.Selected != selected || v.link == nil || tries != 1 || a.connectionState()["home"] != true {
				t.Fatal("failed to restore", tries)
			}
			a.stop("")
			if !job.closed || a.active() {
				t.Fatal("manual stop")
			}
		})
	}
}
