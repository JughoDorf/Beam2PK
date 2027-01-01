//go:build go1.25

package web

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestHopperNDMDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := new(app)
		v := new(homeVPN)
		a.mu.Lock()
		defer a.mu.Unlock()
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if a.dispatchTUN(ctx, v, nil) || time.Since(start) != 2*time.Second {
			t.Fatal("lock wait exceeded NDM budget")
		}
		if !v.filterPending() || a.ndm.Events != 0 {
			t.Fatal("missing warning or access outside owner lock")
		}
		a.noteMissedNDM(v)
		a.noteMissedNDM(v)
		if !v.unverifiedFilter || a.ndm.Events != 1 || a.ndm.Unconfirmed != 1 || a.ndm.Cause != "busy" {
			t.Fatal("miss not folded exactly once", a.ndm)
		}
		v.ndmMissed.Add(1)
		v.unverifiedFilter = false
		if !v.filterPending() || new(homeVPN).filterPending() {
			t.Fatal("newer miss lost or affected next run")
		}
	})
}

func TestHopperLateInbox(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := new(app)
		v := new(homeVPN)
		a.mu.Lock()
		defer a.mu.Unlock()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		in := make(chan ndmRequest)
		out := make(chan bool, 1)
		go func() { out <- a.dispatchTUN(ctx, v, in) }()
		time.Sleep(125 * time.Millisecond)
		select {
		case req := <-in:
			req.done <- true
		case <-ctx.Done():
			t.Fatal("handler left the inbox after 5ms")
		}
		if !<-out || v.filterPending() {
			t.Fatal("owner acknowledgment lost")
		}
	})
}
