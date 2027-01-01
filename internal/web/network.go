package web

import (
	"bytes"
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
	"beam2pk/internal/watchdog"
)

var errDirectCheck = errors.New("Прямой доступ в интернет не подтверждён. Проверьте соединение провайдера.")
var errGatewayUnavailable = errors.New("Ядро не подтвердило готовность VPN. Проверьте запуск ядра и выбранный режим.")
var errGatewayDirect = errors.New("Ядро выбрало прямой выход. Доступ через VPN не подтверждён.")

// Launch-scoped memory is separate from networkOptions. It must not
// affect policy equality, serialized settings or selection fingerprints.
type endpointKey struct{}

type networkOptions struct {
	AutoMode  bool               `json:"autoMode,omitempty"`
	Engine    string             `json:"engine,omitempty"`
	Groups    []routeGroup       `json:"groups,omitempty"`
	Mode      string             `json:"mode"`
	Scope     string             `json:"scope"`
	Clients   []string           `json:"clients"`
	Routing   probe.RouteOptions `json:"routing"`
	Reconnect bool               `json:"reconnect"`
	AutoStart bool               `json:"autoStart"`
	Overlay   *keenetic.Overlay  `json:"overlay,omitempty"`
}

type routeGroup struct {
	Name    string   `json:"name"`
	Enabled bool     `json:"enabled"`
	Entries []string `json:"entries"`
}

// Keep the editable groups out of the core. Both engines and the boot
// path see the same bounded flat policy and the same conflict checks.
func (o networkOptions) effective() probe.RouteOptions {
	r := o.Routing
	if r.Mode == "services" && len(o.Groups) > 0 {
		r.VPN = r.VPN[:len(r.VPN):len(r.VPN)]
		for _, g := range o.Groups {
			if g.Enabled {
				r.VPN = append(r.VPN, g.Entries...)
			}
		}
	}
	return r
}

func (o networkOptions) validate() error {
	return o.validatePolicy(false)
}

func (o networkOptions) validatePolicy(interactive bool) error {
	if o.Engine != "" && o.Engine != "xray" && o.Engine != "mihomo" {
		return errAction
	}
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
	count := len(o.Routing.Direct) + len(o.Routing.VPN)
	if len(o.Groups) > 6 {
		return probe.ErrRoutes
	}
	for i, g := range o.Groups {
		count += len(g.Entries)
		if count > 128 || len(g.Entries) == 0 || len(g.Name) > 128 || g.Name == "" || subs.Label(g.Name) != g.Name {
			return probe.ErrRoutes
		}
		for _, other := range o.Groups[:i] {
			if strings.EqualFold(other.Name, g.Name) {
				return probe.ErrRoutes
			}
		}
	}
	count = len(o.Routing.Direct) + len(o.Routing.VPN)
	switch o.Routing.Mode {
	case "ru", "services", "smart":
		// The route parser checks the permitted direction and preset IDs.
	case "custom":
		if count == 0 {
			return probe.ErrRoutes
		}
	case "provider", "global":
		if count != 0 {
			return probe.ErrRoutes
		}
	default:
		return probe.ErrRoutes
	}
	r := o.effective()
	// Identify the original row before general parsing collapses conflicts
	// (including reserved Steam names) into ErrRoutes. Keep saved policies
	// independent of new interactive checks and validate inactive groups too.
	if interactive {
		if err := r.ValidateSelection(); err != nil {
			return err
		}
	}
	for _, g := range o.Groups {
		if err := (probe.RouteOptions{Mode: "services", VPN: g.Entries}).Validate(); err != nil {
			return err
		}
	}
	if err := r.Validate(); err != nil {
		return err
	}
	return o.Overlay.Validate(r.VPN, o.Scope, o.Clients)
}

// Do not inherit a full-home scope or an Xray provider policy when the
// user switches to a list of standalone Mihomo nodes (or vice versa).
func (a *app) networkFile() string {
	if s := a.lib.Current(); s != nil && !s.NativeXray && s.SplitRU && a.trial.Profiles() {
		return filepath.Join(a.dir, "network-mihomo.json")
	}
	return filepath.Join(a.dir, "network.json")
}

func (o networkOptions) compatible(s *subs.Subscription) bool {
	return s != nil && (s.NativeXray || o.Routing.Mode != "provider") &&
		(o.Engine == "" || o.Engine == profileEngine(!s.NativeXray))
}

func (a *app) networkSettings() networkOptions {
	if a.vpn != nil && a.vpn.network != nil {
		return *a.vpn.network
	}
	var o networkOptions
	file := a.networkFile()
	if info, e := os.Lstat(file); e == nil && info.Mode().IsRegular() && info.Size() < 128*1024 {
		if b, e := os.ReadFile(file); e == nil && json.Unmarshal(b, &o) == nil && o.validate() == nil && (a.lib.Current() == nil || !a.trial.Profiles() || o.compatible(a.lib.Current())) {
			return o
		}
	}
	// Defaults apply only to a new policy. A stored choice, including
	// legacy custom rules, must survive reconnect and a panel upgrade.
	mode := "ru"
	if s := a.lib.Current(); s != nil && a.trial.Profiles() {
		return networkOptions{Mode: "tun", AutoMode: true, Scope: "client", Routing: probe.RouteOptions{Mode: "smart", Presets: []string{"chatgpt", "youtube"}}, Reconnect: true, AutoStart: a.boot != nil}
	}
	return networkOptions{Mode: "tun", AutoMode: a.trial.Profiles(), Scope: "client", Routing: probe.RouteOptions{Mode: mode}, Reconnect: true, AutoStart: a.boot != nil}
}
func (a *app) storeOptions(o networkOptions) error {
	if err := o.validate(); err != nil {
		return err
	}
	path := a.networkFile()
	data, err := json.Marshal(o)
	if err != nil || len(data) >= 128<<10 {
		return errDisk
	}
	old, err := readPrivateFile(path, 128<<10)
	if err == nil {
		if bytes.Equal(bytes.TrimSpace(old), data) {
			return nil
		}
		var previous networkOptions
		if json.Unmarshal(old, &previous) != nil || previous.validate() != nil {
			return errDisk
		}
		if err := a.writeNetworkState(path+".previous", old); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return errDisk
	}
	return a.writeNetworkState(path, data)
}

func (a *app) writeNetworkState(path string, data []byte) error {
	f, e := os.CreateTemp(a.dir, ".network-*.tmp")
	if e != nil {
		return errDisk
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	if e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil || os.Rename(f.Name(), path) != nil || syncDirectory(a.dir) != nil {
		return errDisk
	}
	return nil
}

func (a *app) listDevices(w http.ResponseWriter, r *http.Request) {
	code, reply := a.deviceSnapshot(r.Context())
	send(w, code, reply)
}

func (a *app) deviceSnapshot(ctx context.Context) (int, obj) {
	// Serialize expensive neighbor lookups independently of VPN supervision.
	if !a.deviceMu.TryLock() {
		return 409, obj{"error": "Дождитесь окончания операции."}
	}
	defer a.deviceMu.Unlock()
	if !a.mu.TryLock() {
		return 409, obj{"error": "Дождитесь окончания операции."}
	}
	trial := a.trial
	current := a.lib.Current()
	mihomo := current != nil && !current.NativeXray
	idle := a.vpn == nil && a.conn.core == nil
	revision := a.lib.Revision
	owner, core := a.vpn, a.conn.core
	var capture string
	if owner != nil {
		capture = owner.udp.capture
	}
	a.mu.Unlock()
	if trial == nil || trial.LocalOnly() || !trial.Profiles() {
		return 403, obj{"error": errAction.Error()}
	}
	list, e := trial.Devices(ctx)
	if e != nil {
		return 409, obj{"error": e.Error()}
	}
	var plan connectionPlan
	if idle {
		plan = planForDevice(trial, mihomo)
	}
	if !a.mu.TryLock() {
		return 409, obj{"error": "Дождитесь окончания операции."}
	}
	defer a.mu.Unlock()
	active := a.active()
	if revision != a.lib.Revision || owner != a.vpn || core != a.conn.core ||
		owner != nil && capture != owner.udp.capture || a.cleanupPending || a.bootStopPending || a.clockJob != nil {
		return 409, obj{"error": "Подключение изменилось. Обновите статус и откройте устройства снова."}
	}
	reply := obj{"smartCatalog": probe.SmartCatalog(), "devices": list, "options": a.networkSettings(), "revision": a.lib.Revision,
		"running": active, "runID": a.currentRun()}
	if idle {
		if guard, ok := a.share.(interface{ Guarded() bool }); ok && guard.Guarded() {
			reply["smartGuard"] = true
		}
		reply["blockedModes"] = plan.Blocked
		reply["recommendation"] = plan
	} else if capture != "" {
		reply["captureID"] = capture
	}
	if v := a.vpn; v != nil && v.clientMAC != "" {
		reply["boundMAC"] = v.clientMAC
	}
	if a.vpn == nil {
		var previous networkOptions
		raw, err := readPrivateFile(a.networkFile()+".previous", 128<<10)
		if err == nil && json.Unmarshal(raw, &previous) == nil && previous.validate() == nil && previous.compatible(a.lib.Current()) {
			reply["previous"] = previous
		}
	}
	return 200, reply
}

func (a *app) networkStart(r *http.Request, s *subs.Subscription, c command) (bool, string, error) {
	if !a.canTestTUN(s, c.ID) || c.Text != "network-confirm" || c.Options == nil || c.Reconnect {
		return false, "", errAction
	}
	o := c.Options
	if !o.compatible(s) {
		return false, "", probe.ErrRoutes
	}
	if e := o.validatePolicy(true); e != nil {
		return false, "", e
	}
	// Only a new, interactive connection may negotiate the transport.
	// Resume always uses the exact tuple approved at first connection.
	if o.AutoMode {
		if err := planForDevice(a.trial, !s.NativeXray).accept(*o); err != nil {
			return false, "", err
		}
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
	v := &homeVPN{network: o, reconnect: o.Reconnect, tunClient: ip, profile: s.Selected, subscription: s.ID, memberAtLaunch: s.Member}
	v.initWAN()
	if o.AutoStart && a.boot == nil {
		return false, "", errBoot
	}
	// Avoid parsing a potentially large provider response under pressure.
	// runProcess still reads a fresh snapshot just before spawning the core.
	if probe.LaunchLimits().Low {
		return false, "", probe.ErrMemory
	}
	if e := a.bindNetwork(ctx, v); e != nil {
		return false, "", e
	}
	// A failed initialization of the LAN service can leave an unread
	// boot marker. An explicit new connection supersedes that permission,
	// even when auto-start is now disabled. No wait is active here.
	if e := a.disarmBoot(); e != nil {
		return false, "", e
	}
	return a.connectNetwork(ctx, s, v, true)
}

func (a *app) bindNetwork(ctx context.Context, v *homeVPN) error {
	o := v.network
	s := a.lib.Current()
	if !v.ownsSelection(s) {
		return errCatalogChanged
	}
	if err := a.trial.ModeBlocker(o.Mode, !s.NativeXray); err != nil {
		return err
	}
	scoped, err := a.trial.Network(ctx, o.Mode, o.Scope, o.Clients, v.tunClient)
	if err != nil {
		return err
	}
	mac := scoped.NetworkClientMAC()
	scoped, err = scoped.WithOverlay(o.Overlay)
	if err != nil {
		return err
	}
	if (v.booting || v.clientMAC != "") && mac != v.clientMAC {
		return keenetic.ErrPeer
	}
	v.clientMAC = mac
	if o.Routing.Mode == "global" && !o.Routing.AllowQUIC {
		scoped = scoped.WithQUICReject()
	}
	v.capture = func(parent context.Context) (forwarding, error) {
		core := a.conn.core
		ready := func() error {
			return a.captureReady(v, core)
		}
		return scoped.ForSession(core).NetworkForwardChecked(parent, ready)
	}
	return nil
}

// The member number belongs to the saved catalog. Provider reordering is
// handled separately by matchMember before generating either core config.
func (v *homeVPN) ownsSelection(s *subs.Subscription) bool {
	return s != nil && v.subscription == s.ID && v.profile == s.Selected &&
		v.memberAtLaunch == s.Member
}

func (v *homeVPN) matchesCapture(s *subs.Subscription, expires int64) bool {
	return v.ownsSelection(s) && s.Expires == expires
}

// In-memory ownership check only. Both the initial load and subsequent
// firewall reads may block while the core or the scheduler exits.
func (a *app) captureReady(v *homeVPN, core probe.Session) error {
	if a.closing {
		return context.Canceled
	}
	if v.jobs == nil || !v.jobs.Alive() || !v.wanWait.since.IsZero() || v.waitSaved || v.checkOutage {
		return watchdog.ErrUnavailable
	}
	if core == nil || a.conn.core != core || !core.Alive() {
		return errGatewayUnavailable
	}
	s := a.lib.Current()
	// A manual start refreshes access on a staged library. Its renewed
	// expiry becomes durable only after admission. Check ownership against
	// the published selection, then use the fresh expiry for this launch.
	if next := v.starting; next != nil {
		if !v.ownsSelection(s) || s.Provider != next.Provider ||
			s.Disabled || s.Revoked || s.Source != next.Source || s.NativeXray != next.NativeXray {
			return errCatalogChanged
		}
		s = next
	}
	if !v.matchesCapture(s, a.conn.expires) {
		return errCatalogChanged
	}
	if !canProbe(s) {
		return errAction
	}
	return nil
}

func (a *app) connectNetwork(ctx context.Context, s *subs.Subscription, v *homeVPN, fresh bool) (bool, string, error) {
	if v.network == nil || v.capture == nil || s == nil || !a.canTestTUN(s, v.profile) || s.ID != v.subscription || v.network.validate() != nil || !v.network.compatible(s) {
		return false, "", errAction
	}
	a.live = nil
	opts := *v.network
	opts.Routing = opts.effective()
	opts.Groups = nil
	if guard, ok := a.share.(interface{ Guarded() bool }); ok && guard.Guarded() && opts.Mode == "tun" && opts.Scope == "home" {
		if opts.Routing.Mode != "smart" || len(opts.Routing.Direct) > 0 {
			return false, "", errGuardMode
		}
		opts.Routing.SmartPeer = true
	}
	if !fresh {
		if err := opts.Routing.ValidateSelection(); err != nil {
			return false, "", err
		}
	}
	opts.Routing.CheckSelection = true
	var retry *homeVPN
	if !fresh {
		retry = v
	}
	startCtx := context.WithValue(ctx, endpointKey{}, &v.endpointDNS)
	session, res, name, e := a.prepareNetworkRetry(startCtx, s, opts, "", false, retry)
	if e != nil {
		return s.Access == "unknown" || !canProbe(s), "", e
	}
	core, ok := session.(probe.GatewaySession)
	if !ok {
		session.Stop()
		return false, "", errGatewayUnavailable
	}
	if err := verifyLaunch(ctx, s, v, core, res); err != nil {
		core.Stop()
		return false, "", err
	}
	a.conn = connection{core: core, best: name, since: time.Now().Unix(), expires: s.Expires}
	a.confirm(s.Selected, res)
	if fresh {
		v.starting = s
		defer func() { v.starting = nil }()
	}
	changed, drop, e := a.activateGateway(ctx, s, core, v, fresh, true)
	if e == nil && v.endpointDNS.Confirmed() {
		a.record(endpointRefreshed)
	}
	if e == nil && fresh {
		a.record(strings.ToUpper(v.network.Mode) + " включён")
	}
	return changed, drop, e
}

// Only for a newly launched core returned by prepareNetwork. Its HTTPS
// measurement was taken on this exit after TUN readiness. Never call this
// on a saved result or as a substitute for a fresh watchdog measurement.
func verifyLaunch(ctx context.Context, s *subs.Subscription, v *homeVPN, core probe.GatewaySession, res probe.Result) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !core.Alive() || res.ViaRelay {
		return errGatewayUnavailable
	}
	if !res.Accessible() {
		return accessProblem(res)
	}
	direct := v.direct(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !canProbe(s) {
		return subs.ErrExpired
	}
	if !direct {
		return errDirectCheck
	}
	// Always check the live controller or TUN/TProxy bindings last.
	return verifyGatewayPath(ctx, core)
}

func verifyGatewayPath(ctx context.Context, core probe.GatewaySession) error {
	if ctx.Err() != nil || !core.Alive() {
		return errGatewayUnavailable
	}
	path, err := core.Path(ctx)
	switch {
	case ctx.Err() != nil || !core.Alive():
		return errGatewayUnavailable
	case errors.Is(err, probe.ErrTUN):
		return probe.ErrTUN
	case err != nil:
		return errGatewayUnavailable
	case path == "DIRECT":
		return errGatewayDirect
	case path != "PROXY":
		return errGatewayUnavailable
	}
	return nil
}

type event struct {
	At       int64   `json:"at"`
	Message  string  `json:"-"` // internal panel text for matching, never sent verbatim
	Stage    string  `json:"stage"`
	Summary  string  `json:"message"`
	FirstAt  int64   `json:"firstAt,omitempty"`
	Count    uint32  `json:"count,omitempty"`
	RecentAt []int64 `json:"recentAt,omitempty"`
}

func (a *app) record(msg string) {
	a.recordAt(msg, time.Now().Unix())
}

func (a *app) recordAt(msg string, now int64) {
	if msg == "" {
		return
	}
	stage := ""
	if f := a.lastFault; f != nil && msg == f.Reason {
		stage = f.Stage
	}
	// Repeated firmware notifications with the same verified outcome
	// must not evict the previous failure or stop from the 16 slots.
	verified := strings.HasPrefix(msg, recheckTUN) || strings.HasPrefix(msg, restoredTUN)
	if (stage != "" || verified) && len(a.history) > 0 {
		last := &a.history[0]
		if last.Stage == stage && last.Message == msg && last.At <= now {
			if last.Count == 0 {
				last.FirstAt, last.Count = last.At, 1
			}
			if last.Count < ^uint32(0) {
				last.Count++
			}
			// A count and two endpoints lose the timestamps needed to
			// correlate a playback stall. Keep just the last eight times
			// in RAM, allocated once per repeated in-place outcome.
			if verified {
				if len(last.RecentAt) == 0 {
					last.RecentAt = make([]int64, 1, 8)
					last.RecentAt[0] = last.At
				}
				if len(last.RecentAt) == cap(last.RecentAt) {
					copy(last.RecentAt, last.RecentAt[1:])
					last.RecentAt = last.RecentAt[:len(last.RecentAt)-1]
				}
				last.RecentAt = append(last.RecentAt, now)
			}
			last.At = now
			return
		}
	}
	if len(a.history) < 16 {
		a.history = append(a.history, event{})
	}
	copy(a.history[1:], a.history)
	a.history[0] = event{At: now, Message: msg, Stage: stage}
}

// Called only for an explicit snapshot under a.mu. Never change the live
// history or keep a reference to its backing array after releasing a.mu.
func (a *app) diagnosticHistory() []event {
	out := make([]event, 0, len(a.history))
	for _, e := range a.history {
		e.Stage, e.Summary = diagnosticLabel(e.Stage, e.Message)
		if len(out) > 0 {
			// Fold repeated panel notifications, never two different raw
			// causes that happen to share an anonymized summary.
			prev := &out[len(out)-1]
			earliest := prev.At
			if prev.Count > 1 {
				earliest = prev.FirstAt
			}
			if prev.Stage == e.Stage && prev.Message == e.Message && earliest >= e.At {
				prev.FirstAt = e.At
				if e.Count > 1 {
					prev.FirstAt = e.FirstAt
				}
				n := uint64(max(1, prev.Count)) + uint64(max(1, e.Count))
				prev.Count = uint32(min(n, uint64(^uint32(0))))
				continue
			}
		}
		e.RecentAt = append([]int64(nil), e.RecentAt...)
		out = append(out, e)
	}
	return out
}

// Never hold the gateway lock across password hashing or WireGuard I/O.
// Both locks use the same order as updatePanel. The caller releases settingsMu.
func (a *app) beginSettingsWrite() bool {
	if !a.mu.TryLock() {
		return false
	}
	defer a.mu.Unlock()
	return !a.closing && !a.updating && !update.MaintenanceActive() && a.settingsMu.TryLock()
}

func (a *app) updatePanel(w http.ResponseWriter, r *http.Request, c command) {
	if c.Text != "update-confirm" || a.trial == nil || a.vpn != nil || a.conn.core != nil || a.draft != nil || !update.Available() {
		send(w, 409, obj{"error": "Обновление доступно при настроенном источнике и остановленном VPN."})
		return
	}
	if a.cleanupPending || !a.settingsMu.TryLock() {
		send(w, 409, obj{"error": "Проверьте очистку правил и дождитесь завершения записи настроек."})
		return
	}
	defer a.settingsMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 85*time.Second)
	defer cancel()
	msg, e := update.ApplyWithFailure(ctx, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if !a.closing && a.updating {
			a.updating = false
			a.conn.message = "Замена панели прервана. Проверьте накопитель и резервную копию перед повторным обновлением."
			a.record(a.conn.message)
		}
	})
	if e != nil {
		send(w, 400, obj{"error": e.Error()})
		return
	}
	a.updating = true
	data := a.state()
	data["warning"] = msg
	send(w, 200, data)
}
