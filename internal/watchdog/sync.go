package watchdog

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// At most one active check and one trailing snapshot. All callers for a
// trailing snapshot wait for that snapshot, not an earlier table's result.
func withSyncFirewall(ctx context.Context, next http.Handler, repair func(context.Context) bool) http.Handler {
	type batch struct {
		done     chan struct{}
		ok       bool
		deadline time.Time
	}
	var mu sync.Mutex
	var current, pending *batch
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/firewall-sync" {
			next.ServeHTTP(w, r)
			return
		}
		if ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		mu.Lock()
		var b, prev *batch
		leader := pending == nil
		if leader {
			b = &batch{done: make(chan struct{}), deadline: time.Now().Add(2 * time.Second)}
			prev = current
			if prev == nil {
				current = b
			} else {
				pending = b
			}
		} else {
			b = pending
		}
		mu.Unlock()
		if leader {
			if prev != nil {
				<-prev.done
			}
			// Queueing consumes the same budget as inspecting the tables.
			// Pass an expired context to the owner to flag a missed event,
			// never to start a new repair after the NDM callback ended.
			if ctx.Err() == nil {
				check, cancel := context.WithDeadline(ctx, b.deadline)
				b.ok = repair(check) && check.Err() == nil && time.Now().Before(b.deadline)
				cancel()
			}
			mu.Lock()
			current, pending = pending, nil
			close(b.done)
			mu.Unlock()
		} else {
			select {
			case <-b.done:
			case <-r.Context().Done():
				return
			}
		}
		if !b.ok || ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		acknowledge(w)
	})
}
