package web

import (
	"context"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
)

type ndmRequest struct {
	ctx  context.Context
	done chan bool
}

// The firmware's deadline includes waiting for the owner. A blocking Lock
// here can outlive the hook and miss the moment watchedPaths starts reading.
// Wait on the inbox throughout contention. Only a single, short-lived timer
// is used, and only for a contended notification.
func (a *app) dispatchTUN(ctx context.Context, v *homeVPN, inbox chan<- ndmRequest) bool {
	if ctx.Err() == nil && a.mu.TryLock() {
		defer a.mu.Unlock()
		return a.syncTUN(ctx, v)
	}
	req := ndmRequest{ctx: ctx, done: make(chan bool, 1)}
	delay := 5 * time.Millisecond
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for ctx.Err() == nil {
		select {
		case inbox <- req:
			// The session owner now accounts for the event, even on timeout.
			select {
			case ok := <-req.done:
				return ok && ctx.Err() == nil
			case <-ctx.Done():
				return false
			}
		case <-ctx.Done():
		case <-timer.C:
			if a.mu.TryLock() {
				defer a.mu.Unlock()
				return a.syncTUN(ctx, v)
			}
			delay = min(80*time.Millisecond, delay*2)
			timer.Reset(delay)
		}
	}
	// No lock or recipient. Do not touch a newer VPN or replay expired work.
	v.ndmMissed.Add(1)
	return false
}

func (v *homeVPN) filterPending() bool {
	return v.unverifiedFilter || v.ndmMissed.Load() != 0
}

// Called under a.mu. Another timeout during a successful repair must remain
// visible until its own verification. A missed notification is not an outage.
func (a *app) noteMissedNDM(v *homeVPN) {
	missed := v.ndmMissed.Swap(0)
	if missed == 0 {
		return
	}
	a.ndm.Events += uint64(missed)
	a.ndm.Unconfirmed += uint64(missed)
	a.ndm.At = time.Now().Unix()
	a.ndm.Cause = "busy"
	a.ndm.Duration = 0
	if !v.unverifiedFilter {
		a.record(ndmUnverified)
	}
	v.unverifiedFilter = true
}

// The session owner keeps its lock while checking WAN and the exit.
// Service firmware events on that same owner while HTTPS is pending.
// No worker stays alive between already scheduled health checks.
func (a *app) watchedPaths(ctx context.Context, v *homeVPN, core probe.GatewaySession) (probe.Result, bool) {
	if v.ndmInbox == nil || v.network == nil || v.network.Mode != "tun" {
		return healthyPaths(ctx, core, v.direct)
	}
	type result struct {
		sample probe.Result
		ok     bool
	}
	ready := make(chan result, 1)
	direct := v.direct
	go func() {
		s, ok := healthyPaths(ctx, core, direct)
		ready <- result{s, ok}
	}()
	for {
		select {
		case answer := <-ready:
			return answer.sample, answer.ok
		case req := <-v.ndmInbox:
			req.done <- a.syncTUN(req.ctx, v)
		}
	}
}

const ndmFixed = "Событие Keenetic. Правила TUN дополнены без снятия перехвата."
const ndmUnverified = "Событие Keenetic. Перехват не подтверждён. Ожидается проверка защиты."

// Counters cover this panel process only. No addresses, command output,
// traffic contents or persistent writes. This is not a WAN health sample.
type ndmStats struct {
	Events      uint64 `json:"events"`
	Repairs     uint64 `json:"repairs"`
	Unconfirmed uint64 `json:"unconfirmed"`
	At          int64  `json:"at"`
	Duration    int64  `json:"ms"`
	Cause       string `json:"cause,omitempty"`
	LastRepair  int64  `json:"lastRepair,omitempty"`
	UDP         *int   `json:"udpSample,omitempty"`
}

func (a *app) syncTUN(ctx context.Context, v *homeVPN) bool {
	if a.closing || v == nil || a.vpn != v || v.network == nil || v.network.Mode != "tun" || v.link == nil {
		return false
	}
	if ctx.Err() != nil {
		v.ndmMissed.Add(1)
		return false
	}
	a.noteMissedNDM(v)
	f, ok := v.link.(*keenetic.Forward)
	core := a.conn.core
	start := time.Now()
	n, why := 0, "owner"
	if ok && f != nil && a.captureReady(v, core) == nil {
		n, why = f.SyncTUN(ctx, func() bool { return a.captureReady(v, core) == nil })
	}
	if ctx.Err() != nil {
		why = "timeout"
	}
	stats := &a.ndm
	stats.Events++
	stats.At = start.Unix()
	stats.Cause = why
	if n > 0 {
		v.clearUDP()
	}
	if why != "" {
		stats.Unconfirmed++
		if !v.unverifiedFilter {
			a.record(ndmUnverified)
		}
		v.unverifiedFilter = true
	} else {
		v.unverifiedFilter = false
		if n > 0 {
			stats.Repairs++
			stats.LastRepair = stats.At
			stats.UDP = nil
			// A sample must never keep NDM waiting for a long table scan.
			audit, cancel := context.WithTimeout(ctx, 35*time.Millisecond)
			if count, ok := f.UnansweredVideo(audit); ok {
				stats.UDP = &count
			}
			cancel()
			a.record(ndmFixed)
		}
	}
	stats.Duration = time.Since(start).Milliseconds()
	return why == ""
}
