//go:build go1.25

package watchdog

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestHopperReloadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var calls atomic.Int32
		h := withSyncFirewall(t.Context(), http.NotFoundHandler(), func(ctx context.Context) bool {
			if calls.Add(1) == 1 {
				time.Sleep(1500 * time.Millisecond)
				return true
			}
			<-ctx.Done()
			return true // a late result must never be acknowledged
		})
		status := make(chan int, 4)
		request := func() {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("POST", "/firewall-sync", nil))
			status <- w.Code
		}
		go request()
		synctest.Wait()
		time.Sleep(100 * time.Millisecond)
		for range 3 {
			go request()
		}
		synctest.Wait()
		if <-status != 204 {
			t.Fatal("first request failed")
		}
		for range 3 {
			if <-status != 503 {
				t.Fatal("late repair reported success")
			}
		}
		if calls.Load() != 2 || time.Since(start) != 2100*time.Millisecond {
			t.Fatal("queue reset deadline or duplicated snapshots", calls.Load(), time.Since(start))
		}
	})
}
