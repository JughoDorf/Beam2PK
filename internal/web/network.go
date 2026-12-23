package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
	"beam2pk/internal/update"
)

type networkOptions struct {
	Mode      string             `json:"mode"`
	Scope     string             `json:"scope"`
	Clients   []string           `json:"clients"`
	Routing   probe.RouteOptions `json:"routing"`
	Reconnect bool               `json:"reconnect"`
	AutoStart bool               `json:"autoStart"`
}

func (o networkOptions) validate() error {
	if o.Mode != "tun" && o.Mode != "tproxy" {
		return errAction
	}
	switch o.Scope {
	case "client", "home":
		if len(o.Clients) > 0 {
			return keenetic.ErrPeer
		}
	case "selected":
		if len(o.Clients) == 0 || len(o.Clients) > 32 {
			return keenetic.ErrPeer
		}
	default:
		return errAction
	}
	if o.Routing.Mode == "" || (o.Routing.Mode == "custom") != (len(o.Routing.Direct)+len(o.Routing.VPN) > 0) {
		return probe.ErrRoutes
	}
	return o.Routing.Validate()
}

func (a *app) networkSettings() networkOptions {
	if a.vpn != nil && a.vpn.network != nil {
		return *a.vpn.network
	}
	o := networkOptions{AutoStart: a.boot != nil}
	file := filepath.Join(a.dir, "network.json")
	if info, e := os.Lstat(file); e == nil && info.Mode().IsRegular() && info.Size() < 128*1024 {
		if b, e := os.ReadFile(file); e == nil && json.Unmarshal(b, &o) == nil && o.validate() == nil {
			return o
		}
	}
	return networkOptions{Mode: "tun", Scope: "client", Routing: probe.RouteOptions{Mode: "provider"}, Reconnect: true, AutoStart: a.boot != nil}
}
func (a *app) storeOptions(o networkOptions) error {
	f, e := os.CreateTemp(a.dir, ".network-*.tmp")
	if e != nil {
		return errDisk
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(o)
	if e == nil && o.AutoStart {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil || os.Rename(f.Name(), filepath.Join(a.dir, "network.json")) != nil {
		return errDisk
	}
	return nil
}

func (a *app) listDevices(w http.ResponseWriter, r *http.Request) {
	if !a.mu.TryLock() {
		send(w, 409, obj{"error": "Дождитесь окончания операции."})
		return
	}
	defer a.mu.Unlock()
	if a.trial == nil || a.trial.LocalOnly() || !a.trial.Profiles() {
		send(w, 403, obj{"error": errAction.Error()})
		return
	}
	list, e := a.trial.Devices(r.Context())
	if e != nil {
		send(w, 409, obj{"error": e.Error()})
		return
	}
	send(w, 200, obj{"devices": list, "options": a.networkSettings()})
}

func (a *app) networkStart(r *http.Request, s *subs.Subscription, c command) (bool, string, error) {
	if !a.canTestTUN(s, c.ID) || c.Text != "network-confirm" || c.Options == nil || c.Reconnect {
		return false, "", errAction
	}
	o := c.Options
	if e := o.validate(); e != nil {
		return false, "", e
	}
	var ip netip.Addr
	if o.Scope == "client" {
		peer, e := netip.ParseAddrPort(r.RemoteAddr)
		if e != nil || r.TLS == nil {
			return false, "", keenetic.ErrPeer
		}
		ip = peer.Addr()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	v := &homeVPN{direct: networkDirectOK, network: o, reconnect: o.Reconnect, tunClient: ip, profile: s.Selected, subscription: s.ID}
	if o.AutoStart && a.boot == nil {
		return false, "", errBoot
	}
	if e := a.bindNetwork(ctx, v); e != nil {
		return false, "", e
	}
	return a.connectNetwork(ctx, s, v, true)
}

func (a *app) bindNetwork(ctx context.Context, v *homeVPN) error {
	o := v.network
	scoped, err := a.trial.Network(ctx, o.Mode, o.Scope, o.Clients, v.tunClient)
	if err != nil {
		return err
	}
	mac := scoped.NetworkClientMAC()
	if v.booting && mac != v.clientMAC {
		return keenetic.ErrPeer
	}
	v.clientMAC = mac
	v.capture = func(parent context.Context) (forwarding, error) { return scoped.NetworkForward(parent) }
	return nil
}

func (a *app) connectNetwork(ctx context.Context, s *subs.Subscription, v *homeVPN, fresh bool) (bool, string, error) {
	if v.network == nil || v.capture == nil || s == nil || !a.canTestTUN(s, v.profile) || s.ID != v.subscription || v.network.validate() != nil {
		return false, "", errAction
	}
	a.live = nil
	exclude := ""
	if !fresh && v.failures%2 == 1 {
		for _, p := range s.Profiles {
			if p.ID == s.Selected && len(p.Members) > 1 {
				exclude = v.failedExit
			}
		}
	}
	session, _, name, e := a.prepareNetwork(ctx, s, *v.network, exclude, false)
	if e != nil {
		return s.Access == "unknown" || !canProbe(s), "", e
	}
	core, ok := session.(probe.GatewaySession)
	if !ok {
		session.Stop()
		return false, "", probe.ErrCore
	}
	if path, e := core.Path(ctx); e != nil || path != "PROXY" {
		core.Stop()
		return false, "", probe.ErrCore
	}
	res, ok := healthyPaths(ctx, core, v.direct)
	if !ok || !canProbe(s) || ctx.Err() != nil {
		core.Stop()
		return false, "", errors.New("Не подтверждён прямой доступ или VPN. Перехват не включался.")
	}
	a.conn = connection{core: core, best: name, since: time.Now().Unix(), expires: s.Expires}
	a.confirm(s.Selected, res)
	booting := v.booting
	changed, drop, e := a.activateGateway(ctx, s, core, v, fresh, true)
	if e == nil {
		msg := strings.ToUpper(v.network.Mode) + " включён"
		if booting {
			msg += " после перезагрузки роутера"
		} else if !fresh {
			msg = "Соединение восстановлено"
			if v.failedExit != "" && name != v.failedExit {
				msg += " через другой узел профиля"
			}
		}
		a.record(msg)
	}
	return changed, drop, e
}

type event struct {
	At      int64  `json:"at"`
	Message string `json:"message"`
}

func (a *app) record(msg string) {
	if msg == "" {
		return
	}
	a.history = append([]event{{time.Now().Unix(), msg}}, a.history[:min(len(a.history), 15)]...)
}
func (a *app) updatePanel(w http.ResponseWriter, r *http.Request, c command) {
	if c.Text != "update-confirm" || a.trial == nil || a.vpn != nil || a.conn.core != nil || a.draft != nil || !update.Available() {
		send(w, 409, obj{"error": "Обновление доступно при настроенном источнике и остановленном VPN."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 85*time.Second)
	defer cancel()
	msg, e := update.Apply(ctx)
	if e != nil {
		send(w, 400, obj{"error": e.Error()})
		return
	}
	a.closing = true
	data := a.state()
	data["warning"] = msg
	send(w, 200, data)
}
