package main

import (
	"encoding/json"
	"io"
	"net/http"
	"time"
)

// Only an authenticated installer with its maintenance gate held should
// rely on this check. A full local state snapshot waits for any launch
// already accepted before the gate appeared. Never request brief status.
func checkLiveIdle() bool {
	client := http.Client{
		Timeout:       4 * time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get("http://127.0.0.1:8088/api/state")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK && idleSnapshot(resp.Body)
}

func idleSnapshot(r io.Reader) bool {
	// No subscription fields are decoded, logged, cached or written.
	var state struct {
		Router, LocalOnly, PendingBoot, WaitingForClock, ClockStopped, Updating bool
		Version                                                                 string
		Proxy                                                                   struct {
			RunID, Route, CaptureID                                                                               string
			Running, Home, Confirmed                                                                              *bool
			CleanupPending, BootStopPending, LocalProbe, Restoring, Booting, ScheduleLost, CheckOutage, WaitSaved bool
			RetryAt, WanSince, CatalogFailures                                                                    int64
		}
	}
	const limit = 2 << 20
	reader := io.LimitedReader{R: r, N: limit + 1}
	dec := json.NewDecoder(&reader)
	if dec.Decode(&state) != nil || dec.Decode(new(any)) != io.EOF || reader.N <= 0 {
		return false
	}
	p := state.Proxy
	off := func(v *bool) bool { return v != nil && !*v }
	return state.Router && !state.LocalOnly && state.Version != "" && !state.PendingBoot && !state.WaitingForClock && !state.ClockStopped && !state.Updating &&
		p.RunID == "idle" && p.Route == "" && p.CaptureID == "" && off(p.Running) && off(p.Home) && off(p.Confirmed) &&
		!p.CleanupPending && !p.BootStopPending && !p.LocalProbe && !p.Restoring && !p.Booting && !p.ScheduleLost && !p.CheckOutage && !p.WaitSaved &&
		p.RetryAt == 0 && p.WanSince == 0 && p.CatalogFailures == 0
}
