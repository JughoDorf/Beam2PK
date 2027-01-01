package probe

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"beam2pk/internal/routing"
	"beam2pk/internal/subs"
)

var ErrXray = errors.New("Xray не запустился. Проверьте ядро, параметры профиля и файлы геобаз.")
var ErrProviderResolver = errors.New("Не удалось определить адрес DNS-сервера подписки. Проверьте DNS роутера.")
var ErrProviderDNS = fmt.Errorf("%w Проверьте DNS подписки или вручную выберите «РФ напрямую».", ErrProfile)

type providerDNSProblem struct{ message string }

func (e *providerDNSProblem) Error() string { return e.message }
func (e *providerDNSProblem) Unwrap() error { return ErrProviderDNS }

// Avoid echoing provider content or arbitrary wrappers into the UI and history.
func ProviderDNSMessage(err error) string {
	var e *providerDNSProblem
	if errors.As(err, &e) && e != nil {
		return e.message
	}
	return ErrProviderDNS.Error()
}

var (
	ErrProfile       = errors.New("Не удалось применить профиль Xray.")
	errNativeExits   = fmt.Errorf("%w Проверьте параметры VLESS, транспорта и TLS.", ErrProfile)
	errNativeRules   = fmt.Errorf("%w Проверьте правила маршрутизации и DNS в подписке.", ErrProfile)
	errNativeSkipped = fmt.Errorf("%w Часть правил ссылается на отсутствующие выходы, геоданные или неподдерживаемые условия.", ErrProfile)
	errNativeBalance = fmt.Errorf("%w Настройки балансировки или проверки узлов провайдера не поддерживаются.", ErrProfile)
)

func ProfileRunner(local bool) Runner {
	r := Local()
	r.executable = filepath.Join(filepath.Dir(r.executable), "b2xcore")
	r.Gateway = true
	r.LocalOnly = local
	return r
}

func Xray() Runner {
	r := Local()
	name := "xray"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	r.executable = filepath.Join(filepath.Dir(r.executable), name)
	return r
}

type object = map[string]any
type nativePlan struct {
	smartDeny      []object
	region         routing.RegionSource
	load           map[string]object
	ping           object
	exits          []subs.NativeExit
	outs           []object
	endpoints      []string
	pinIssues      []string
	rules          []object
	dns            object
	skipped        int
	unresolved     int
	domainStrategy string
	selectors      map[string][]int
	timings        map[int]int
}
type NativeSample struct {
	Best    string
	BestTag string
	Result
	Passed  int
	Issues  map[string]int
	Skipped int
}

// Panel-managed modes only select exits from the default TCP group.
// Resolve its membership from tags before any DNS or HTTPS I/O. The
// temporary tag map never enters a core configuration.
func managedCandidates(ctx context.Context, exits []subs.NativeExit, raw []byte) (string, []int, error) {
	meta := nativePlan{exits: exits, outs: make([]object, len(exits))}
	for i := range exits {
		meta.outs[i] = object{"tag": fmt.Sprint("exit-", i, "-")}
	}
	if err := meta.providerRules(ctx, raw, "", true); err != nil {
		if errors.Is(err, ErrProfile) {
			return "", nil, errNativeRules
		}
		return "", nil, err
	}
	if meta.skipped != 0 {
		return "", nil, errNativeSkipped
	}
	group := meta.tcpGroup()
	ids := make([]int, 0, len(exits))
	for i := range exits {
		if meta.eligibleExit(group, i) {
			ids = append(ids, i)
		}
	}
	return group, ids, nil
}

var ErrExitPolicy = fmt.Errorf("%w Правила подписки требуют другой сервер. Выберите совместимый узел или режим «РФ напрямую».", ErrProfile)

// Resolve and load exactly one VLESS outbound. Other tags exist only while
// validating provider rules. A required disjoint group must never be silently
// redirected to the selected server, DIRECT or an alternative VPN.
func (r Runner) fixedPlan(ctx context.Context, p subs.Profile, exits []subs.NativeExit, provider bool) (*nativePlan, error) {
	index := -1
	for i, v := range exits {
		if v.Node.Name == p.Pinned {
			if index != -1 {
				return nil, errNativeExits
			}
			index = i
		}
	}
	if index < 0 {
		return nil, errNativeExits
	}
	selected := exits[index]
	tag := fmt.Sprint("exit-", index, "-")
	plan := &nativePlan{domainStrategy: "AsIs", exits: []subs.NativeExit{selected}, pinIssues: []string{""}}
	if provider && !(r.Gateway && r.Routing.replacesProvider()) {
		meta := nativePlan{exits: exits, outs: make([]object, len(exits)), domainStrategy: "AsIs"}
		for i := range exits {
			meta.outs[i] = object{"tag": fmt.Sprint("exit-", i, "-")}
		}
		if err := meta.providerRules(ctx, p.XrayJSON, r.assetDir(), false); err != nil {
			if errors.Is(err, ErrProviderDNS) {
				return nil, err
			}
			if errors.Is(err, ErrProfile) {
				return nil, errNativeRules
			}
			return nil, err
		}
		if meta.skipped != 0 {
			return nil, errNativeSkipped
		}
		for _, rule := range meta.rules {
			dst, _ := rule["outboundTag"].(string)
			switch {
			case dst == tag || dst == "local" || dst == "deny":
			case slices.Contains(meta.selectors[dst], index):
				rule["outboundTag"] = tag
			default:
				return nil, ErrExitPolicy
			}
		}
		plan.rules, plan.domainStrategy, plan.dns = meta.rules, meta.domainStrategy, meta.dns
	}
	child, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pin, err := r.pin(child, selected.Node)
	if err != nil {
		return nil, ErrAddress
	}
	plan.outs = []object{selected.Config(pin, tag)}
	plan.endpoints = []string{net.JoinHostPort(pin.Host, fmt.Sprint(pin.Port))}
	return plan, nil
}

func (r Runner) nativePlan(ctx context.Context, p subs.Profile, nodes []subs.Node, provider bool) (*nativePlan, error) {
	exits, e := p.NativeExits(nodes)
	if e != nil {
		return nil, errNativeExits
	}
	var denies []object
	if provider && r.Gateway && r.Routing.Mode == "smart" && len(p.XrayJSON) > 0 {
		denies, e = r.smartBlocks(ctx, p.XrayJSON)
		if e != nil {
			return nil, e
		}
	}
	if p.Pinned != "" {
		fixed, err := r.fixedPlan(ctx, p, exits, provider)
		if err == nil {
			fixed.smartDeny = denies
		}
		return fixed, err
	}
	plan := &nativePlan{smartDeny: denies, domainStrategy: "AsIs", exits: exits, outs: make([]object, len(exits)), endpoints: make([]string, len(exits)), pinIssues: make([]string, len(exits))}
	managed := provider && r.Gateway && r.Routing.replacesProvider()
	var primary string
	var candidates []int
	count := len(exits)
	if managed {
		primary, candidates, e = managedCandidates(ctx, exits, p.XrayJSON)
		if e != nil {
			return nil, e
		}
		count = len(candidates)
	}
	parallelLimit(ctx, count, r.concurrency, func(i int) {
		if managed {
			i = candidates[i]
		}
		child, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		v := exits[i]
		pin, err := r.pin(child, v.Node)
		if err == nil {
			tag := fmt.Sprint("exit-", i)
			if r.Gateway {
				tag += "-"
			}
			plan.outs[i] = v.Config(pin, tag)
			plan.endpoints[i] = net.JoinHostPort(pin.Host, fmt.Sprint(pin.Port))
		} else {
			plan.pinIssues[i] = Resolve
			if errors.Is(err, subs.ErrAddress) {
				plan.pinIssues[i] = "address"
			}
		}
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if managed {
		if primary != "" {
			// A failed resolution must never widen the group to another exit.
			live := candidates[:0]
			for _, i := range candidates {
				if plan.outs[i] != nil {
					live = append(live, i)
				}
			}
			if len(live) == 0 {
				return nil, ErrAddress
			}
			plan.rules = []object{{"type": "field", "network": "tcp,udp", "outboundTag": primary}}
			if strings.HasPrefix(primary, "balance:") {
				plan.selectors = map[string][]int{primary: live}
			}
		}
		return plan, nil
	}
	if provider {
		if err := plan.providerRules(ctx, p.XrayJSON, r.assetDir(), false); err != nil {
			if errors.Is(err, ErrProviderDNS) {
				return nil, err
			}
			if errors.Is(err, ErrProfile) {
				return nil, errNativeRules
			}
			return nil, err
		}
	}
	if r.Gateway && provider {
		if plan.skipped > 0 {
			// A temporary DNS failure must not permanently stop reconnects.
			if plan.skipped == plan.unresolved {
				return nil, ErrAddress
			}
			return nil, errNativeSkipped
		}
		if plan.loadPolicy(p.XrayJSON) != nil {
			return nil, errNativeBalance
		}
	}
	return plan, nil
}

func (p *nativePlan) config(ins []object, first []object, preferred string) object {
	var outs []object
	for _, o := range p.outs {
		if o != nil {
			outs = append(outs, o)
		}
	}
	outs = append(outs, object{"protocol": "blackhole", "tag": "deny"})
	rules := append([]object(nil), first...)
	if p.rules != nil {
		outs = append(outs, object{"protocol": "freedom", "tag": "local"})
		for _, rule := range p.rules {
			copy := object{}
			for k, v := range rule {
				copy[k] = v
			}
			if group, ok := p.selectors[copy["outboundTag"].(string)]; ok {
				// Use only measured members of this balancer, not a different group.
				copy["outboundTag"] = "deny"
				best := 0
				for _, i := range group {
					if p.outs[i]["tag"] == preferred || (p.timings[i] > 0 && (best == 0 || p.timings[i] < best)) {
						copy["outboundTag"] = p.outs[i]["tag"]
						best = p.timings[i]
						if copy["outboundTag"] == preferred {
							break
						}
					}
				}
			}
			rules = append(rules, copy)
		}
	}
	// Unmatched requests use the first outbound. A synthetic catch-all here
	// would prevent IPIfNonMatch from ever consulting IP rules.
	for i, o := range outs {
		if o["tag"] == preferred {
			outs[0], outs[i] = outs[i], outs[0]
			break
		}
	}
	cfg := object{"log": object{"loglevel": "none"}, "inbounds": ins, "outbounds": outs,
		"routing": object{"domainStrategy": p.domainStrategy, "rules": rules}}
	if p.dns != nil {
		cfg["dns"] = p.dns
	}
	return cfg
}
func xInbound(port int, tag string, auth *lane) object {
	s := object{"auth": "noauth", "udp": false}
	if auth != nil {
		s = object{"auth": "password", "accounts": []object{{"user": auth.user, "pass": auth.password}}, "udp": false}
	}
	return object{"tag": tag, "protocol": "socks", "listen": "127.0.0.1", "port": port, "settings": s}
}
func (r Runner) launchXray(startup, lifetime context.Context, cfg object, expires int64) (*process, error) {
	data, e := json.Marshal(cfg)
	if e != nil || len(data) > 8<<20 {
		return nil, ErrProfile
	}
	dir, e := os.MkdirTemp("", "beam2pk-xray-")
	if e != nil {
		return nil, ErrXray
	}
	proc, e := runProcess(startup, lifetime, dir, r.executable, []string{"run", "-format", "json", "-config", "stdin:"}, data, expires, nil, r.assetDir())
	if errors.Is(e, ErrMemory) {
		return nil, ErrMemory
	}
	if e != nil {
		return nil, ErrXray
	}
	return proc, nil
}

type nativeKey = [32]byte

func nativeCacheKey(out object) nativeKey {
	c := object{}
	for k, v := range out {
		if k != "tag" {
			c[k] = v
		}
	}
	b, _ := json.Marshal(c)
	return sha256.Sum256(b)
}

// Router checks target pinned VLESS exits through dedicated authenticated
// listeners. There is no LAN traffic here. Do not initialize a second copy
// of the provider's rules, DNS or unrelated exits just to rank candidates.
func (p *nativePlan) checkConfig(gateway bool, pending, ins, rules []object) object {
	if gateway {
		sample := nativePlan{domainStrategy: "AsIs", outs: pending}
		return sample.config(ins, rules, "deny")
	}
	return p.config(ins, rules, "deny")
}

// One ephemeral, authenticated inbound per distinct outbound. The first
// inboundTag rule fixes the path even when a profile would route the test DIRECT.
func (r Runner) measureNative(ctx context.Context, p *nativePlan, cache map[nativeKey]Result) (NativeSample, error) {
	p.timings = map[int]int{}
	primary := p.tcpGroup()
	v := NativeSample{Skipped: p.skipped, Issues: map[string]int{}}
	type check struct {
		primary  bool
		ln       *net.TCPListener
		login    lane
		endpoint string
		key      nativeKey
		result   Result
	}
	var checks []check
	defer func() {
		for _, c := range checks {
			c.ln.Close()
		}
	}()
	var pending, ins, rules []object
	keys := map[nativeKey]int{}
	byExit := make([]nativeKey, len(p.outs))
	for i, out := range p.outs {
		if out == nil {
			if p.eligibleExit(primary, i) {
				v.Issues[p.pinIssues[i]]++
			}
			continue
		}
		key := nativeCacheKey(out)
		byExit[i] = key
		if _, ok := cache[key]; ok {
			continue
		}
		if pos, ok := keys[key]; ok {
			checks[pos].primary = checks[pos].primary || p.eligibleExit(primary, i)
			continue
		}
		keys[key] = len(checks)
		ln, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			return v, ErrPort
		}
		account := lane{subs.ID(), subs.ID()}
		tag := fmt.Sprint("check-", i)
		if r.Gateway {
			pending = append(pending, out)
		}
		ins = append(ins, xInbound(ln.Addr().(*net.TCPAddr).Port, tag, &account))
		rules = append(rules, object{"type": "field", "inboundTag": []string{tag}, "outboundTag": out["tag"]})
		checks = append(checks, check{primary: p.eligibleExit(primary, i), ln: ln, endpoint: p.endpoints[i], login: account, key: key, result: Result{Problem: Timeout}})
	}
	if len(checks) > 0 {
		cfg := p.checkConfig(r.Gateway, pending, ins, rules)
		for _, c := range checks {
			c.ln.Close()
		}
		proc, e := r.launchXray(ctx, ctx, cfg, 0)
		if e != nil {
			return v, e
		}
		defer proc.Stop()
		if proc.ready(ctx, checks[0].ln.Addr().String()) != nil {
			return v, ErrXray
		}
		limit := workers
		if r.Gateway {
			limit = LaunchLimits().Workers
		}
		measure := func(i int) {
			if r.Gateway && len(checks) > 1 {
				child, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				c := &checks[i]
				c.result = r.requestWithBudget(child, &url.URL{Scheme: "socks5", Host: c.ln.Addr().String(), User: url.UserPassword(c.login.user, c.login.password)}, 1700*time.Millisecond)
				return
			}
			c := &checks[i]
			c.result = r.request(ctx, &url.URL{Scheme: "socks5", Host: c.ln.Addr().String(), User: url.UserPassword(c.login.user, c.login.password)})
			c.result = clarify(ctx, c.result, c.endpoint)
		}
		parallelLimit(ctx, len(checks), limit, measure)
		if r.phoneTUN {
			// Repeat on the same isolated listeners before releasing the probe core.
			results := make([]Result, len(checks))
			for i, c := range checks {
				if c.primary {
					results[i] = c.result
				}
			}
			confirmFinalists(ctx, results, limit, func(i int) Result {
				measure(i)
				return checks[i].result
			})
			for i, c := range checks {
				if c.primary {
					checks[i].result = results[i]
				}
			}
		}
		for _, c := range checks {
			cache[c.key] = c.result
		}
	}
	for i, out := range p.outs {
		if out == nil {
			continue
		}
		res := cache[byExit[i]]
		if res.Accessible() {
			p.timings[i] = res.MS
		}
		if !p.eligibleExit(primary, i) {
			continue
		}
		if res.Accessible() {
			v.Passed++
			if v.MS == 0 || res.MS < v.MS {
				v.Result = res
				v.Best = p.exits[i].Node.Name
				v.BestTag = out["tag"].(string)
			}
		} else {
			if len(p.outs) == 1 {
				v.Result = res
			}
			v.Issues[res.Problem]++
		}
	}
	if v.MS == 0 {
		v.Problem = Failed
		for k := range v.Issues {
			v.Problem = k
		}
		if len(v.Issues) > 1 {
			v.Problem = "mixed"
		}
	}
	return v, nil
}

// WithBatchCache only shares deduplicated measurements within one auto
// request. The final session still performs its own uncached HTTPS check.
func (r Runner) WithBatchCache() Runner {
	r.nativeCache = map[nativeKey]Result{}
	return r
}

// A router resource failure is shared by the entire batch. Splitting the
// batch cannot repair it and would mark healthy profiles as malformed.
func stopNativeBatch(err error) bool {
	return errors.Is(err, ErrMemory) || errors.Is(err, ErrPort) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (r Runner) MeasureXray(ctx context.Context, profiles []subs.Profile, nodes []subs.Node, provider bool) (map[string]NativeSample, error) {
	if !r.Installed() {
		return nil, ErrXray
	}
	width := batchSize
	if r.Gateway {
		limits := LaunchLimits()
		if limits.Low {
			return nil, ErrMemory
		}
		r.concurrency, width = limits.Workers, limits.Batch
	}
	cache := r.nativeCache
	if cache == nil {
		cache = map[nativeKey]Result{}
	}
	out := map[string]NativeSample{}
	type pending struct {
		id   string
		plan *nativePlan
	}
	var queue []pending
	batch := &nativePlan{domainStrategy: "AsIs"}
	keys := map[nativeKey]bool{}
	flush := func() error {
		// Only combine pure VPN plans. Provider rules and DNS stay isolated.
		// On rejection, retry by profile to isolate malformed configurations.
		if len(queue) > 1 && len(batch.outs) > 0 {
			if _, err := r.measureNative(ctx, batch, cache); stopNativeBatch(err) {
				return err
			}
		}
		for _, item := range queue {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			v, err := r.measureNative(ctx, item.plan, cache)
			if stopNativeBatch(err) {
				return err
			}
			if err != nil {
				v = NativeSample{Result: Result{Problem: Invalid}}
			}
			out[item.id] = v
		}
		queue = nil
		batch = &nativePlan{domainStrategy: "AsIs"}
		clear(keys)
		return ctx.Err()
	}
	for _, profile := range profiles {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		plan, e := r.nativePlan(ctx, profile, nodes, provider)
		if e != nil {
			problem := Invalid
			switch {
			case errors.Is(e, ErrProviderDNS), errors.Is(e, ErrProviderResolver):
				if len(profiles) == 1 {
					return nil, e
				}
				problem = "providerDNS"
				if errors.Is(e, ErrProviderResolver) {
					problem = "providerResolver"
				}
			case errors.Is(e, ErrAddress):
				problem = Resolve
			}
			out[profile.ID] = NativeSample{Result: Result{Problem: problem}}
			continue
		}
		if len(queue) > 0 && (len(queue) >= width || len(batch.outs)+len(plan.outs) > width) {
			if e := flush(); e != nil {
				return nil, e
			}
		}
		queue = append(queue, pending{profile.ID, plan})
		if provider && !r.Gateway {
			if e := flush(); e != nil {
				return nil, e
			}
			continue
		}
		for i, o := range plan.outs {
			if o == nil {
				continue
			}
			k := nativeCacheKey(o)
			if _, ok := cache[k]; ok || keys[k] {
				continue
			}
			keys[k] = true
			copy := object{}
			for name, val := range o {
				copy[name] = val
			}
			copy["tag"] = fmt.Sprint("batch-", len(batch.outs))
			batch.outs = append(batch.outs, copy)
			batch.endpoints = append(batch.endpoints, plan.endpoints[i])
			batch.exits = append(batch.exits, plan.exits[i])
		}
	}
	if e := flush(); e != nil {
		return nil, e
	}
	return out, nil
}

// The preflight destination must traverse VLESS for both HTTP and SOCKS.
func xCheckRule(target, tag string) (object, error) {
	u, e := url.Parse(target)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, ErrXray
	}
	rule := object{"type": "field", "outboundTag": tag}
	if ip, e := netip.ParseAddr(u.Hostname()); e == nil {
		rule["ip"] = []string{ip.String()}
	} else {
		rule["domain"] = []string{"full:" + u.Hostname()}
	}
	return rule, nil
}

// Scoped TProxy never installs arbitrary provider prefixes into the kernel.
// Only the confirmed regional list is eligible for the scoped fast path.
func (r Runner) StartTProxy(ctx context.Context, profile subs.Profile, nodes []subs.Node, port int, expires int64) (Session, Result, string, error) {
	if !r.Gateway || r.LocalOnly || r.phoneTUN {
		return nil, Result{}, "", ErrCore
	}
	r.scopedTProxy = true
	return r.StartXray(ctx, profile, nodes, true, port, expires)
}

func (r Runner) StartXray(ctx context.Context, profile subs.Profile, nodes []subs.Node, provider bool, port int, expires int64) (Session, Result, string, error) {
	if err := r.Routing.Validate(); err != nil {
		return nil, Result{}, "", err
	}
	if r.Gateway {
		limits := LaunchLimits()
		if limits.Low {
			return nil, Result{}, "", ErrMemory
		}
		r.concurrency = limits.Workers
	}
	if profile.Pinned == "" {
		if len(profile.Members) != 1 {
			return nil, Result{}, "", errNativeExits
		}
		i := profile.Members[0]
		if i < 0 || i >= len(nodes) || nodes[i].Name == "" {
			return nil, Result{}, "", errNativeExits
		}
		profile.Pinned = nodes[i].Name
	}
	if r.ExcludeExit != "" {
		return nil, Result{}, "", ErrExitPolicy
	}
	p, e := r.nativePlan(ctx, profile, nodes, provider)
	if e != nil {
		return nil, Result{}, "", e
	}
	if ctx.Err() != nil {
		return nil, Result{}, "", ctx.Err()
	}
	if expires > 0 && time.Now().Unix() >= expires {
		return nil, Result{}, "", subs.ErrExpired
	}
	return r.startExit(ctx, p, 0, port, expires)
}

func (r Runner) startExit(ctx context.Context, p *nativePlan, i, port int, expires int64) (Session, Result, string, error) {
	preferred := p.exits[i].Node.Name
	tag := p.outs[i]["tag"].(string)
	policy, e := r.sessionPolicy(p, tag)
	if e != nil {
		return nil, Result{}, "", e
	}
	remote := p.endpoints[i]
	var first []object
	for _, target := range []string{r.target, r.alternate} {
		if target == "" {
			continue
		}
		rule, e := xCheckRule(target, tag)
		if e != nil {
			return nil, Result{}, "", e
		}
		first = append(first, rule)
	}
	if len(first) == 0 {
		return nil, Result{}, "", ErrXray
	}
	ln, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if e != nil {
		return nil, Result{}, "", ErrPort
	}
	address := ln.Addr().String()
	in := xInbound(ln.Addr().(*net.TCPAddr).Port, "local-client", nil)
	ins := []object{in}
	if r.Gateway {
		if !r.LocalOnly && r.Routing.CheckSelection {
			rule, err := xCheckRule(egressURL, tag)
			if err != nil {
				ln.Close()
				return nil, Result{}, "", err
			}
			first = append(first, rule)
		}
		// Health requests from localhost cannot change home traffic rules.
		for _, v := range first {
			v["inboundTag"] = []string{"local-client"}
		}
		if r.phoneTUN {
			if r.LocalOnly || !tunVacant() {
				ln.Close()
				return nil, Result{}, "", ErrTUN
			}
			tun := tunInbound()
			// Match transparentXray: only local-client has domain rules
			// in global mode. Avoid inspecting every TUN connection.
			if r.Routing.Mode == "global" {
				delete(tun, "sniffing")
			}
			ins = append(ins, tun)
		} else if !r.LocalOnly {
			if !gatewayPortsFree() {
				ln.Close()
				return nil, Result{}, "", ErrGatewayPort
			}
			ins = append(ins, transparentXray(TrialPort, r.Routing.Mode))
		}
	}
	cfg := policy.config(ins, first, tag)
	if r.Gateway {
		if r.phoneTUN {
			policy.pinGroup(i)
		}
		if err := policy.balance(cfg, tag, len(first)); err != nil {
			ln.Close()
			return nil, Result{}, "", err
		}
		if r.phoneTUN {
			addClientDNS(cfg, "phone-tun")
		} else if r.scopedTProxy && !r.LocalOnly {
			addClientDNS(cfg, "home-tproxy")
		}
		r.quicXray(cfg)
	}
	ports := r.reserveUDP(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	if ctx.Err() != nil {
		return nil, Result{}, "", ctx.Err()
	}
	var launched object
	proc, ports, e := readyWithUDP(ctx, address, ports, func(start context.Context, relay udpRelays) (*process, error) {
		config := cfg
		if relay[0] != 0 {
			config = relay.xray(cfg, tag)
		}
		// The optional UDP probe prepends a routing rule. Index exactly
		// the configuration accepted on the final startup attempt.
		launched = config
		return r.launchXray(start, context.Background(), config, expires)
	})
	if e != nil {
		if errors.Is(e, errRejected) {
			e = ErrXray
		}
		return nil, Result{}, "", e
	}
	proc.region = policy.region
	session := &localSession{egressPin: r.Gateway && !r.LocalOnly && r.Routing.CheckSelection, udp: ports, process: proc, runner: r.sessionRunner(address, proc.mihomo), address: address, endpoint: remote}
	if r.phoneTUN && !waitTUN(ctx, session) {
		session.Stop()
		return nil, Result{}, "", ErrTUN
	}
	// Only the legacy unscoped path consumes this optional provider table.
	if r.Gateway && !r.LocalOnly && !r.phoneTUN && !r.scopedTProxy && (r.Routing.Mode == "" || r.Routing.Mode == "provider") {
		session.directTCP = p.directTCP()
	}
	result := r.checkLaunch(ctx, session, false)
	result.Omitted = p.skipped
	if ctx.Err() != nil || !result.Accessible() || !session.Alive() {
		session.Stop()
		return nil, result, "", ErrAccess
	}
	if r.Gateway && !r.LocalOnly {
		session.routes = indexXrayRoutes(launched, r.assetDir())
		session.profileDNS = cfg["dns"] != nil
	}
	return session, result, preferred, nil
}
