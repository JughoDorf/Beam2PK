package web

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
	"beam2pk/internal/update"
)

// Only this request owns the temporary local listener. The caller holds
// a.mu; never hand it to a gateway, a second request or a stale browser.
func (a *app) localDiagnostic(ctx context.Context, s *subs.Subscription, c command) (bool, string, error) {
	if a.trial == nil || a.vpn != nil || a.conn.core != nil || c.Options != nil || c.Text != "" || c.Reconnect || !canProbe(s) {
		return false, "", errAction
	}
	if c.Action != "diagnose" || c.ID == "" || c.ID != s.Selected {
		return false, "", errAction
	}
	a.checkOnly = true
	defer func() {
		a.checkOnly = false
		if a.conn.core != nil {
			a.stop("")
			if result, ok := a.live[s.Selected]; ok {
				result.Session = false
				result.Partial = true
				a.live[s.Selected] = result
			}
		}
	}()
	return a.sessionAction(ctx, s, command{Action: "start", ID: c.ID})
}

// At most one explicit sample, independent of the watchdog lock. Obtain the
// status after sampling so a reconnect cannot leave a stale green indicator.
func (a *app) diagnosticSnapshot(ctx context.Context) (int, obj) {
	if !a.metricsMu.TryLock() {
		return 409, obj{"error": "Уже идёт замер нагрузки. Обновите сводку через секунду."}
	}
	defer a.metricsMu.Unlock()
	if !a.mu.TryLock() {
		return 409, obj{"error": "Идёт проверка VPN. Обновите сводку после её завершения."}
	}
	if a.trial == nil {
		defer a.mu.Unlock()
		return 200, a.diagnostics()
	}
	v, core := a.vpn, a.conn.core
	var capture string
	if v != nil {
		capture = v.udp.capture
	}
	tun := v != nil && v.link != nil && (v.network != nil && v.network.Mode == "tun" || v.network == nil && v.tunClient.IsValid())
	a.mu.Unlock()
	m := keenetic.Sample(ctx, tun)
	ipv6 := keenetic.IPv6Audit()
	day, month := a.usage.Read()
	if !a.mu.TryLock() {
		return 409, obj{"error": "Идёт проверка VPN. Обновите сводку после её завершения."}
	}
	defer a.mu.Unlock()
	result := a.diagnostics()
	result["ipv6Audit"] = ipv6
	result["wanDay"], result["wanMonth"] = day, month
	if m.CPU >= 0 {
		result["cpu"] = m.CPU
	}
	// A replacement TUN can reuse the same device name with new counters.
	if m.Source != "" && v == a.vpn && core == a.conn.core && (v == nil || capture == v.udp.capture) {
		result["downloadBps"] = m.Down
		result["uploadBps"] = m.Up
		result["speedSource"] = m.Source
	}
	return 200, result
}

// Summarize the local installation without starting Mihomo, reading node secrets,
// resolving any names or contacting the provider.
func (a *app) diagnostics() obj {
	conn := a.connectionState()
	samples := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(samples)
	footprint := samples[0].Value.Uint64() - samples[1].Value.Uint64()
	count, passed, failed := 0, 0, 0
	now := time.Now().Unix()
	files := true
	saved, distinct := 0, 0
	var unique [1000]bool // Maximum number of nodes accepted by subs.Stage.
	if s := a.lib.Current(); s != nil {
		recent := a.recentSamples(s, now)
		count = len(s.Profiles)
		for _, p := range s.Profiles {
			for _, i := range p.Members {
				if i < 0 || i >= len(unique) {
					files = false
				} else if !unique[i] {
					unique[i] = true
					distinct++
				}
			}
			v := recent[p.ID]
			if v.MS > 0 {
				passed++
			} else if v.Problem != "" {
				failed++
			}
		}
	}
	for _, item := range a.lib.Items {
		var id [12]byte
		if len(item.Provider) != hex.EncodedLen(len(id)) {
			continue
		}
		if _, e := hex.Decode(id[:], []byte(item.Provider)); e != nil {
			continue
		}
		f, e := os.Stat(filepath.Join(a.dir, item.Provider, "sub_main.yaml"))
		if e == nil && f.Mode().IsRegular() && f.Size() > 0 {
			saved++
		}
	}
	files = files && saved == len(a.lib.Items)
	core := probe.Local()
	if a.trial != nil {
		core = probe.GatewayRunner()
	}
	name := "Mihomo"
	if s := a.lib.Current(); s != nil && s.NativeXray {
		core = probe.Xray()
		if a.trial.Profiles() {
			core = probe.ProfileRunner(false)
		}
		name = "Xray"
	}
	result := obj{"engine": name, "version": Version, "os": runtime.GOOS, "arch": runtime.GOARCH, "core": core.Installed(), "files": files, "running": conn["running"], "since": conn["since"], "confirmed": conn["confirmed"], "checked": conn["checked"], "viaRelay": conn["viaRelay"],
		"ram": footprint, "uptime": int64(time.Since(a.started).Seconds()), "subscriptions": len(a.lib.Items), "profiles": count, "nodes": distinct,
		"passed": passed, "failed": failed, "saved": saved, "time": now}
	// Correlate with /api/state even across same-second manual restarts.
	// Neither opaque token belongs in the user-facing export.
	result["runID"], result["revision"] = conn["runID"], a.lib.Revision
	if a.bootStopPending {
		result["bootStopPending"] = true
	}
	if conn["localProbe"] == true {
		result["localProbe"] = true
	}
	if a.clockJob != nil {
		result["waitingForClock"] = true
		result["pendingBoot"] = a.clockRun != ""
		result["clockStopped"] = !a.clockJob.Alive()
	}
	if a.lastFault != nil {
		f := *a.lastFault
		f.Stage, f.Reason = diagnosticLabel(f.Stage, f.Reason)
		result["lastFault"] = f
	}
	if a.cleanupPending {
		result["cleanupPending"] = true
	}
	if conn["retryAt"] != nil && !a.cleanupPending {
		msg, _ := conn["message"].(string)
		_, hint := diagnosticLabel("", msg)
		result["recovery"] = obj{
			"retryAt": conn["retryAt"], "attempt": conn["attempt"], "booting": conn["booting"],
			"catalogFailures": conn["catalogFailures"], "catalogLimit": conn["catalogLimit"],
			"message": hint, "wanSince": conn["wanSince"], "wanSlow": conn["wanSlow"],
			"checkOutage": conn["checkOutage"],
			"waitSaved":   conn["waitSaved"], "scheduleLost": conn["scheduleLost"],
		}
	}
	if v := a.vpn; v != nil {
		interruptions, elapsed := v.recoveries, v.directTime
		if !v.interruptedAt.IsZero() {
			interruptions++
			elapsed += time.Since(v.interruptedAt)
		}
		result["stability"] = obj{"interruptions": interruptions, "recoveries": v.recoveries, "directSeconds": int64(elapsed / time.Second)}
	}
	if a.vpn != nil && a.vpn.wan != nil {
		if sample := a.vpn.wan.last.Load(); sample != nil {
			result["wan"] = sample
		}
	}
	if a.vpn != nil && a.vpn.link != nil && conn["running"] == true && !a.cleanupPending {
		tcp, udp, ok := a.vpn.link.LastCounters()
		result["home"] = obj{"tcp": tcp, "udp": udp, "counted": ok, "checked": a.vpn.last}
		if network := a.vpn.network; network != nil {
			home := result["home"].(obj)
			home["network"] = diagnosticPolicy(network)
			if (network.Mode == "tproxy" || network.Mode == "tun") &&
				(network.Routing.Mode == "ru" || network.Routing.Mode == "services") {
				if f, ok := a.vpn.link.(*keenetic.Forward); ok && f != nil && conn["confirmed"] == true && f.Valid() {
					configured, packets, counted := f.RegionIPv4()
					home["regionSet"] = configured
					if counted {
						home["regionPackets"] = packets
					}
				}
			}
			result["udp"] = a.udpSnapshot()
		}
		if a.vpn.tunClient.IsValid() {
			result["home"].(obj)["singleClient"] = true
		}
	}
	if a.trial != nil {
		result["history"] = a.diagnosticHistory()
		if a.ndm.Events != 0 {
			result["netfilter"] = a.ndm
		}
		enabled := update.Available()
		msg := "Владелец ещё не настроил подписанные обновления."
		if enabled {
			msg = "Проверка подписи перед установкой. Обновление доступно при выключенном VPN."
		}
		result["update"] = obj{"available": enabled, "message": msg}
		r := probe.Resources()
		var coreRSS int
		if session, ok := a.conn.core.(interface{ RSSKiB() int }); ok {
			coreRSS = session.RSSKiB()
		}
		result["memory"] = obj{"total": r.Total, "available": r.Available, "known": r.Known, "panel": r.PanelRSS, "core": coreRSS, "low": r.Low, "workers": r.Workers, "batch": r.Batch, "heapMiB": r.HeapMiB}
	}
	// Reading resource and file metadata can be slow on USB. A previously
	// valid proof may have expired while doing so. Only downgrade it here,
	// without contacting the core or triggering another recovery action.
	now = time.Now().Unix()
	ttl, fresh := a.confirmation(now)
	result["time"], result["validFor"] = now, ttl
	confirmed := result["home"] != nil && conn["confirmed"] == true && fresh
	result["confirmed"] = confirmed
	if udp, ok := result["udp"].(obj); ok && !confirmed {
		udp["ready"] = false
	}
	if a.lastConfirmedAt > 0 && a.lastConfirmedAt <= now {
		result["lastConfirmedAt"] = a.lastConfirmedAt
	}
	return result
}

// Edit-only fields (MACs, host rules, group names and overlay addresses)
// stay out of the diagnostics response, even on an authenticated LAN.
func diagnosticPolicy(o *networkOptions) obj {
	clients := len(o.Clients)
	if o.Scope == "client" {
		clients = 1
	}
	groupCount, vpnCount := 0, len(o.Routing.VPN)
	if o.Routing.Mode == "services" {
		for _, group := range o.Groups {
			if group.Enabled {
				groupCount++
				vpnCount += len(group.Entries)
			}
		}
	}
	// Modes and built-in presets are fixed enums validated before admission.
	return obj{
		"mode": o.Mode, "scope": o.Scope, "clientCount": clients, "groupCount": groupCount,
		"autoMode": o.AutoMode, "engine": o.Engine,
		"reconnect": o.Reconnect, "autoStart": o.AutoStart, "hasOverlay": o.Overlay != nil,
		"routing": obj{"mode": o.Routing.Mode, "chatVPN": o.Routing.ChatVPN, "allowQUIC": o.Routing.AllowQUIC, "presets": append([]string(nil), o.Routing.Presets...),
			"vpnCount": vpnCount, "directCount": len(o.Routing.Direct)},
	}
}
