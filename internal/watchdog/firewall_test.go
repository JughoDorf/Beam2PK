package watchdog

import (
	"context"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestFirewallAckBeforeWorkAndNoExtraChecks(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var ticks, events atomic.Int32
	busy, release := make(chan struct{}), make(chan struct{})
	trailing := make(chan struct{})
	h := control(ctx, func(context.Context) { ticks.Add(1) }, func(context.Context) {
		switch events.Add(1) {
		case 1:
			close(busy)
			<-release
		case 2:
			close(trailing)
		}
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	client := srv.Client()
	client.Timeout = 2 * time.Second
	run := func(path string, code int) {
		t.Helper()
		resp, err := client.Post(srv.URL+path, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != code {
			t.Fatal(resp.StatusCode)
		}
	}
	run("/firewall", 204)
	select {
	case <-busy:
	case <-time.After(time.Second):
		t.Fatal("missing notification")
	}
	for range 6 {
		run("/firewall", 204)
	}
	run("/invalid", 404)
	if ticks.Load() != 0 || events.Load() != 1 {
		t.Fatal("duplicate event or unsolicited check")
	}
	run("/watchdog", 204)
	if ticks.Load() != 1 {
		t.Fatal("watchdog blocked")
	}
	close(release)
	select {
	case <-trailing:
	case <-time.After(time.Second):
		t.Fatal("lost the final table update")
	}
	srv.Close()
	if events.Load() != 2 {
		t.Fatal("unbounded event queue", events.Load())
	}
}

func TestStoppedFirewall(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	fail := func(context.Context) { t.Fatal("stale schedule") }
	h := control(ctx, fail, fail)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/firewall", nil))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/watchdog", nil))
	if w.Code != 503 {
		t.Fatal("stopped schedule accepted a tick")
	}
}

func TestTickOutlivesCallerButNotSchedule(t *testing.T) {
	schedule, stop := context.WithCancel(t.Context())
	defer stop()
	client, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	calls := 0
	var granted context.Context
	w := httptest.NewRecorder()
	var duplicate func()
	h := control(schedule, func(check context.Context) {
		calls++
		if calls > 1 {
			t.Fatal("overlapping checks")
		}
		granted = check
		if !w.Flushed || w.Code != 204 {
			t.Fatal("caller still waiting during VPN check")
		}
		disconnect()
		if check.Err() != nil {
			t.Fatal("cron exit cancelled the check")
		}
		if deadline, ok := check.Deadline(); !ok || time.Until(deadline) > time.Minute {
			t.Fatal("missing or unbounded check deadline")
		}
		duplicate()
		stop()
		if check.Err() == nil {
			t.Fatal("schedule shutdown did not cancel its check")
		}
	}, nil)
	duplicate = func() {
		next := httptest.NewRecorder()
		h.ServeHTTP(next, httptest.NewRequest("POST", "/watchdog", nil))
		if !next.Flushed || next.Code != 204 {
			t.Fatal("duplicate did not return promptly")
		}
	}
	h.ServeHTTP(w, httptest.NewRequestWithContext(client, "POST", "/watchdog", nil))
	if calls != 1 || granted == nil || granted.Err() == nil {
		t.Fatal("tick lifecycle", calls)
	}
}
