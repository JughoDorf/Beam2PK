//go:build go1.25

package probe

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// Model the observed slow start without delaying every test run or assuming
// that a particular machine, scheduler or disk reproduces the same timing.
func TestColdCoreStartup(t *testing.T) {
	for _, router := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			p := &process{router: router, done: make(chan struct{}), startBy: start.Add(startupLimit)}
			bound := start.Add(7430 * time.Millisecond)
			reply := start.Add(8290 * time.Millisecond)
			tries := 0
			err := p.waitListener(t.Context(), func(ctx context.Context) (bool, bool) {
				tries++
				if time.Now().Before(bound) {
					return false, false
				}
				time.Sleep(time.Until(reply))
				return true, ctx.Err() == nil
			})
			if err != nil || time.Now() != reply || tries > 40 {
				t.Fatalf("router=%v tries=%d elapsed=%v err=%v", router, tries, time.Since(start), err)
			}
		})
	}
}

func TestCoreStartupSharesOneDeadline(t *testing.T) {
	for _, reason := range []error{ErrCoreSlow, ErrCoreHandshake, context.DeadlineExceeded, errRejected} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			p := &process{done: make(chan struct{}), startBy: start.Add(startupLimit)}
			time.Sleep(4 * time.Second) // Spawning and feeding stdin used part of the budget.
			ctx := t.Context()
			want := 15 * time.Second
			switch reason {
			case context.DeadlineExceeded:
				short, cancel := context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				ctx = short
				want = 6 * time.Second
			case errRejected:
				time.AfterFunc(2*time.Second, func() { close(p.done) })
				want = 6 * time.Second
			}
			tries := 0
			err := p.waitListener(ctx, func(context.Context) (bool, bool) {
				tries++
				return reason == ErrCoreHandshake, false
			})
			if !errors.Is(err, reason) || time.Since(start) != want || tries > 50 {
				t.Fatalf("want %v after %v, got %v after %v (%d attempts)", reason, want, err, time.Since(start), tries)
			}
		})
	}
}
