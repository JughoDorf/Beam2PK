package web

import (
	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

// Generated alongside the offline assets from the pinned rules. Served only
// on explicit request, without fetching or changing WireGuard credentials.
//
//go:embed share_routes.json
var clientRoutes []byte

var errGuardMode = errors.New("Защита раздачи включена. Для TUN всего дома выберите Умный VPN без прямых исключений или верните полную раздачу.")

type shareController interface {
	Status(bool) keenetic.ShareStatus
	Create(string) ([]byte, error)
	Revoke() error
}

func (a *app) EnableSharing() error {
	srv, err := a.trial.EnableSharing(a.dir)
	if err == nil && srv != nil {
		a.share = srv
	}
	return err
}

// Caller holds a.mu. A recent WireGuard handshake only proves the peer
// reached the router. It says nothing about the outbound VPN path.
func (a *app) sharePath() (eligible, active bool) {
	v := a.vpn
	if v == nil || v.network == nil || v.network.Mode != "tun" || v.network.Scope != "home" || v.link == nil {
		return false, false
	}
	_, fresh := a.confirmation(time.Now().Unix())
	return true, fresh && v.link.Valid() && v.jobs != nil && v.jobs.Alive() && a.conn.core != nil && a.conn.core.Alive()
}

// Only the authenticated LAN TLS handler dispatches here. The SSH bridge
// does not issue WireGuard credentials. Do not hold the watchdog lock for I/O.
func (a *app) serveShare(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	if r.TLS == nil || !a.trial.Profiles() || a.trial.LocalOnly() {
		send(w, 403, obj{"error": "Раздача доступна в домашней HTTPS-панели."})
		return
	}
	if r.URL.Path == "/api/share/routes" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			send(w, http.StatusMethodNotAllowed, obj{"error": "Для получения маршрутов нужен GET."})
			return
		}
		if a.share == nil {
			send(w, http.StatusConflict, obj{"error": "Раздача на этом роутере не настроена."})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(clientRoutes)
		return
	}
	if r.Method == http.MethodGet {
		if a.share == nil {
			send(w, 200, obj{"enabled": false, "message": "Вход WireGuard не настроен или недоступен."})
			return
		}
		if !a.mu.TryLock() {
			send(w, 409, obj{"error": "Проверяется подключение. Обновите статус через несколько секунд."})
			return
		}
		v, core := a.vpn, a.conn.core
		var capture string
		if v != nil {
			capture = v.udp.capture
		}
		eligible, active := a.sharePath()
		a.mu.Unlock()
		status := a.share.Status(active)
		// The peer lookup can outlast the lease or span a manual stop.
		if !a.mu.TryLock() {
			send(w, 409, obj{"error": "Подключение меняется. Обновите статус раздачи."})
			return
		}
		stillEligible, stillActive := a.sharePath()
		status.PathUnknown = status.PathUnknown || !status.Ready || a.cleanupPending || a.vpn != v || core != a.conn.core || v != nil && v.udp.capture != capture ||
			eligible != stillEligible || eligible && (!active || !stillActive || !status.ViaVPN)
		status.ViaVPN = status.ViaVPN && !status.PathUnknown
		var kit *probe.SmartKit
		var reason string
		if status.Ready && status.Active {
			n := a.networkSettings()
			if n.Mode != "tun" || n.Scope != "home" {
				reason = "Сначала сохраните подключение TUN для всего дома."
			} else if k, e := n.effective().SmartKit(status.Endpoint); e != nil {
				reason = e.Error()
			} else {
				kit = &k
			}
		}
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			keenetic.ShareStatus
			Kit      *probe.SmartKit `json:"kit,omitempty"`
			KitIssue string          `json:"kitIssue,omitempty"`
		}{status, kit, reason})
		return
	}
	if a.share == nil || r.Method != http.MethodPost {
		send(w, 409, obj{"error": keenetic.ErrShare.Error()})
		return
	}
	var input struct {
		Action   string `json:"action"`
		Endpoint string `json:"endpoint"`
		Revision string `json:"revision,omitempty"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || d.Decode(&struct{}{}) != io.EOF || r.Context().Err() != nil {
		send(w, 400, obj{"error": "Проверьте параметры раздачи."})
		return
	}
	if !a.beginSettingsWrite() {
		send(w, 409, obj{"error": "Панель занята. Дождитесь окончания операции и повторите изменение раздачи."})
		return
	}
	defer a.settingsMu.Unlock()
	switch input.Action {
	case "smart", "full":
		guard, ok := a.share.(interface{ SetGuard(bool) error })
		if !ok || !a.mu.TryLock() {
			send(w, 409, obj{"error": "Вход WireGuard занят или недоступен."})
			return
		}
		defer a.mu.Unlock()
		if a.vpn != nil || a.conn.core != nil || a.cleanupPending || a.bootStopPending || a.clockJob != nil || a.draft != nil || a.closing || a.updating {
			send(w, 409, obj{"error": "Сменить план можно только при остановленном VPN и завершённом восстановлении."})
			return
		}
		status := a.share.Status(false)
		if !status.Active || !status.Ready || input.Endpoint != status.Endpoint {
			send(w, 409, obj{"error": "Вход изменился. Обновите раздачу."})
			return
		}
		if input.Action == "smart" {
			n := a.networkSettings()
			kit, err := n.effective().SmartKit(status.Endpoint)
			if err != nil || n.Mode != "tun" || n.Scope != "home" {
				send(w, 409, obj{"error": errGuardMode.Error()})
				return
			}
			if input.Revision != kit.Revision {
				send(w, 409, obj{"error": "Список изменился. Обновите раздел раздачи и выгрузите новый комплект."})
				return
			}
		}
		if err := guard.SetGuard(input.Action == "smart"); err != nil {
			send(w, 409, obj{"error": err.Error()})
			return
		}
		send(w, 200, obj{"guarded": input.Action == "smart"})
	case "create":
		cfg, e := a.share.Create(input.Endpoint)
		if e != nil {
			send(w, 409, obj{"error": e.Error()})
			return
		}
		defer clear(cfg)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="beam2pk.conf"`)
		_, _ = w.Write(cfg)
	case "revoke":
		if input.Endpoint != "" {
			send(w, 400, obj{"error": errAction.Error()})
			return
		}
		if e := a.share.Revoke(); e != nil {
			send(w, 409, obj{"error": e.Error()})
			return
		}
		send(w, 200, obj{"active": false})
	default:
		send(w, 400, obj{"error": errAction.Error()})
	}
}
