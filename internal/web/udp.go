package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

// Each capture has its own counter baseline. Even a repair that preserves
// the core and the public run ID can replace the kernel counters.
type udpWindow struct {
	capture string
	epoch   uint32
	tcp     uint64
	udp     uint64
	at      int64
	counted bool
	window  udpActivity
	cancel  context.CancelFunc
	result  *probe.UDPReport
}

type udpActivity struct {
	Known   bool   `json:"known"`
	Packets uint64 `json:"packets"`
	From    int64  `json:"from"`
	At      int64  `json:"at"`
}

// Called only under app.mu. LastCounters reads the successful renewal
// already in RAM. No extra commands, traffic capture or sampling timer.
func (v *homeVPN) sampleUDP(reset bool) {
	if v.network == nil || v.link == nil {
		return
	}
	tcp, udp, ok := v.link.LastCounters()
	var epoch uint32
	if f, concrete := v.link.(*keenetic.Forward); concrete {
		epoch = f.CounterEpoch()
	}
	now := time.Now().Unix()
	u := &v.udp
	if reset || u.capture == "" || u.epoch != epoch || !ok || tcp < u.tcp || udp < u.udp || now < u.at {
		v.clearUDP()
		u.capture = subs.ID()
		u.epoch = epoch
	}
	if ok && u.counted {
		if now == u.at {
			return // Keep the entire interval on a same-second manual check.
		}
		u.window = udpActivity{Known: true, Packets: udp - u.udp, From: u.at, At: now}
	}
	u.tcp, u.udp, u.at, u.counted = tcp, udp, now, ok
}

func (v *homeVPN) clearUDP() {
	if v.udp.cancel != nil {
		v.udp.cancel()
	}
	v.udp = udpWindow{}
}

type udpSession interface {
	probe.Session
	UDPAvailable() bool
	CheckUDP(context.Context) (probe.UDPReport, error)
}

// Under a.mu. Never call active(), health checks or any recovery action
// here. A diagnostic request has no authority to operate the gateway.
func (a *app) udpTarget(key string, margin int64) (udpSession, bool) {
	v := a.vpn
	if a.closing || a.trial == nil || v == nil || v.network == nil || v.link == nil ||
		(v.network.Mode != "tun" && v.network.Mode != "tproxy") || key == "" || v.udp.capture != key ||
		v.jobs == nil || !v.jobs.Alive() || !v.link.Valid() || a.conn.viaRelay {
		return nil, false
	}
	now := time.Now().Unix()
	until := now + margin
	gate, ok := v.link.(interface{ ValidUntil() int64 })
	if !ok || gate.ValidUntil() <= until || v.last <= 0 || v.last > now ||
		a.conn.checked <= 0 || a.conn.checked > now ||
		min(v.last, a.conn.checked)+int64(keenetic.LeaseTime/time.Second) <= until {
		return nil, false
	}
	s := a.lib.Current()
	if !canProbe(s) || s.ID != v.subscription || s.Selected == "" || s.Selected != v.profile ||
		s.Member != v.memberAtLaunch || a.conn.best == "" || s.RelayID != "" ||
		s.Expires != a.conn.expires || (s.Expires > 0 && s.Expires <= until) {
		return nil, false
	}
	core, ok := a.conn.core.(udpSession)
	return core, ok && core.UDPAvailable()
}

const udpMargin = int64(probe.UDPBudget/time.Second) + 1

// Snapshot of a single interval and at most one manual measurement.
// The browser cannot supply a destination, port, profile or packet.
func (a *app) udpSnapshot() obj {
	u := &a.vpn.udp
	core, ok := a.conn.core.(udpSession)
	_, ready := a.udpTarget(u.capture, udpMargin)
	out := obj{"activity": u.window, "capture": u.capture, "ready": ready, "supported": ok && core.UDPAvailable()}
	if wait := time.Until(a.udpNext); wait > 0 {
		out["retryAfter"] = int((wait + time.Second - 1) / time.Second)
	}
	if u.result != nil {
		out["result"] = *u.result
	}
	return out
}

// Called only by the authenticated HTTPS home gate.
func (a *app) serveUDP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Capture string `json:"capture"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || req.Capture == "" || dec.Decode(new(any)) != io.EOF {
		send(w, 400, obj{"error": "Обновите сводку и повторите проверку UDP."})
		return
	}
	code, body := a.measureUDP(r.Context(), req.Capture)
	send(w, code, body)
}

func (a *app) measureUDP(parent context.Context, key string) (int, obj) {
	const refresh = "Состояние VPN изменилось или проверяется. Обновите сводку."
	if !a.udpMu.TryLock() {
		return 409, obj{"error": "На роутере уже идёт проверка UDP."}
	}
	defer a.udpMu.Unlock()
	if !a.mu.TryLock() {
		return 409, obj{"error": refresh}
	}
	core, ok := a.udpTarget(key, udpMargin)
	if !ok || parent.Err() != nil {
		a.mu.Unlock()
		return 409, obj{"error": refresh}
	}
	if time.Now().Before(a.udpNext) {
		a.mu.Unlock()
		return 429, obj{"error": "Проверять UDP можно раз в 30 секунд на весь роутер."}
	}
	v := a.vpn
	// Do not retain an HTTP request if the final TryLock loses to renewal.
	ctx, cancel := context.WithTimeout(context.Background(), probe.UDPBudget)
	detach := context.AfterFunc(parent, cancel)
	defer detach()
	v.udp.cancel, v.udp.result = cancel, nil
	a.udpNext = time.Now().Add(30 * time.Second)
	a.mu.Unlock()

	report, err := core.CheckUDP(ctx)
	expired := ctx.Err() != nil
	cancel()

	// Never queue behind a watchdog or delay a manual stop for this result.
	if !a.mu.TryLock() {
		return 409, obj{"error": refresh}
	}
	defer a.mu.Unlock()
	if a.vpn != v || v.udp.capture != key {
		return 409, obj{"error": refresh}
	}
	v.udp.cancel = nil
	if current, ok := a.udpTarget(key, 0); !ok || current != core || parent.Err() != nil {
		return 409, obj{"error": refresh}
	}
	if err != nil || expired {
		msg := probe.ErrUDPRead
		switch {
		case expired:
			return 408, obj{"error": "Время проверки UDP истекло. Доступность не определена."}
		case errors.Is(err, probe.ErrUDPRelay):
			msg = probe.ErrUDPRelay
		case errors.Is(err, probe.ErrUDPPath):
			msg = probe.ErrUDPPath
		}
		return 409, obj{"error": msg.Error()}
	}
	v.udp.result = &report
	return 200, obj{"udp": a.udpSnapshot(), "time": time.Now().Unix()}
}
