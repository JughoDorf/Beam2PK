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
	"beam2pk/internal/update"
)

func addMetrics(ctx context.Context, result obj, tun bool) {
	m := keenetic.Sample(ctx, tun)
	if m.CPU >= 0 {
		result["cpu"] = m.CPU
	}
	if m.Source != "" {
		result["downloadBps"] = m.Down
		result["uploadBps"] = m.Up
		result["speedSource"] = m.Source
	}
}

// Summarize the local installation without starting Mihomo, reading node secrets,
// resolving any names or contacting the provider.
func (a *app) diagnostics() obj {
	conn := a.connectionState()
	samples := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(samples)
	footprint := samples[0].Value.Uint64() - samples[1].Value.Uint64()
	count, passed, failed := 0, 0, 0
	files := true
	saved := 0
	unique := map[int]bool{}
	if s := a.lib.Current(); s != nil {
		count = len(s.Profiles)
		for _, p := range s.Profiles {
			for _, i := range p.Members {
				unique[i] = true
			}
			v := a.recent(s, p.ID)
			if v.MS > 0 {
				passed++
			} else if v.Problem != "" {
				failed++
			}
		}
	}
	for _, item := range a.lib.Items {
		saved++
		if _, e := hex.DecodeString(item.Provider); e != nil || len(item.Provider) != 24 {
			files = false
			break
		}
		f, e := os.Stat(filepath.Join(a.dir, item.Provider, "sub_main.yaml"))
		if e != nil || !f.Mode().IsRegular() || f.Size() == 0 {
			files = false
			break
		}
	}
	geo := "standard"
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
		checked, err := probe.XrayFor(a.dir, s.ID, true)
		if err != nil {
			geo = "error"
		} else if checked.HasProviderGeo() {
			geo = "provider"
		}
	}
	result := obj{"geo": geo, "engine": name, "version": Version, "os": runtime.GOOS, "arch": runtime.GOARCH, "core": core.Installed(), "files": files, "running": conn["running"], "since": conn["since"], "confirmed": conn["confirmed"], "checked": conn["checked"], "viaRelay": conn["viaRelay"],
		"ram": footprint, "uptime": int64(time.Since(a.started).Seconds()), "subscriptions": len(a.lib.Items), "profiles": count, "nodes": len(unique),
		"passed": passed, "failed": failed, "saved": saved, "time": time.Now().Unix()}
	if a.vpn != nil && a.vpn.link != nil {
		tcp, udp, ok := a.vpn.link.Counters()
		result["home"] = obj{"tcp": tcp, "udp": udp, "counted": ok, "checked": a.vpn.last}
		if a.vpn.network != nil {
			result["home"].(obj)["network"] = a.vpn.network
		}
		if a.vpn.tunClient.IsValid() {
			result["home"].(obj)["tunClient"] = a.vpn.tunClient.String()
		}
	}
	if a.trial != nil {
		result["history"] = append([]event{}, a.history...)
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
	return result
}
