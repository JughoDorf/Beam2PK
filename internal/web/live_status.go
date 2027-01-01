package web

import (
	"net/http"
	"strconv"
	"time"
)

// A browser refresh must not invoke active(), consume NDM notices, renew
// gates, probe a provider, or queue behind a long-running operation.
func (a *app) serveLiveStatus(w http.ResponseWriter, r *http.Request) {
	if !a.mu.TryLock() {
		send(w, http.StatusConflict, obj{"busy": true})
		return
	}
	view := a.liveStatus(r.Header.Get("X-Beam2PK-View"), time.Now().Unix())
	a.mu.Unlock()
	if view == nil {
		send(w, http.StatusConflict, obj{"busy": true})
		return
	}
	send(w, http.StatusOK, view)
}

// Called under a.mu. Let the watchdog settle a transition. Until then the
// browser must expire its previous confirmation at the original deadline.
func (a *app) liveStatus(key string, now int64) obj {
	v := a.vpn
	running := a.conn.core != nil
	if a.closing || a.updating || running && !a.conn.core.Alive() ||
		v != nil && (v.link != nil && (!running || !v.link.Valid() || v.jobs == nil || !v.jobs.Alive()) || v.link == nil && running) {
		return nil
	}
	p := a.connectionView(running, now)
	run := p["runID"].(string)
	// A different launch (including a reconnect in the same run), updated
	// subscription or initial load needs the entire coherent selection.
	want := a.lib.Revision + "/" + run + "/" + strconv.FormatBool(running) + "/" + strconv.FormatInt(a.conn.since, 10)
	if key != want {
		return a.stateWithConnection(p)
	}
	// The scope and network plan are immutable for this launch. Avoid
	// sending addresses, optional rule lists and profile arrays every tick.
	delete(p, "network")
	delete(p, "tunClient")
	data := obj{"live": true, "version": Version, "revision": a.lib.Revision, "now": now, "proxy": p}
	if s := a.lib.Current(); s != nil {
		data["status"] = s.Status()
		data["probe"] = canProbe(s)
	}
	if a.clockJob != nil {
		data["waitingForClock"] = true
		data["pendingBoot"] = a.clockRun != ""
		data["clockStopped"] = !a.clockJob.Alive()
	}
	return data
}
