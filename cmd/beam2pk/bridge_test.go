package main

import (
	"testing"
	"time"

	"beam2pk/internal/router/keenetic"
)

func TestHomeBridgeStartupBudget(t *testing.T) {
	for _, tc := range []struct {
		name      string
		server    bool
		failure   error
		ready     int
		wantWait  time.Duration
		wantCalls int
	}{
		{"ready", true, nil, 1, 0, 1},
		{"late", true, keenetic.ErrConflict, 7, time.Minute, 7},
		{"missing", true, keenetic.ErrConflict, 0, 2 * time.Minute, 9},
		{"manual", false, keenetic.ErrConflict, 0, 0, 1},
		{"incompatible", true, keenetic.ErrHomeIPv6, 0, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			var waited time.Duration
			got, err := openAdapter(func() (*keenetic.Trial, error) {
				calls++
				if calls == tc.ready {
					return keenetic.Local(), nil
				}
				return nil, tc.failure
			}, tc.server, func(d time.Duration) { waited += d })
			if calls != tc.wantCalls || waited != tc.wantWait ||
				(got != nil) != (tc.ready > 0) || (err == nil) != (tc.ready > 0) {
				t.Fatalf("calls=%d waited=%s err=%v", calls, waited, err)
			}
		})
	}
}
