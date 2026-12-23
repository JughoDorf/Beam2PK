package web

import (
	"beam2pk/internal/router/keenetic"
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
)

// Generated alongside the offline assets from the pinned rules. Served only
// on explicit request, without fetching or changing WireGuard credentials.
//
//go:embed share_routes.json
var clientRoutes []byte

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
		v := a.vpn
		active := v != nil && v.network != nil && v.network.Mode == "tun" && v.network.Scope == "home" && v.link != nil && v.link.Valid() && v.jobs.Alive() && a.conn.core != nil && a.conn.core.Alive()
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(a.share.Status(active))
		return
	}
	if a.share == nil || r.Method != http.MethodPost {
		send(w, 409, obj{"error": keenetic.ErrShare.Error()})
		return
	}
	var input struct {
		Action   string `json:"action"`
		Endpoint string `json:"endpoint"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || d.Decode(&struct{}{}) != io.EOF || r.Context().Err() != nil {
		send(w, 400, obj{"error": "Проверьте параметры раздачи."})
		return
	}
	switch input.Action {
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
