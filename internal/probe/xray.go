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
	"sort"
	"time"

	"beam2pk/internal/subs"
)

var ErrXray = errors.New("Xray не запустился. Проверьте ядро, параметры профиля и файлы геобаз.")
var ErrProfile = errors.New("Профиль Xray содержит неподдерживаемые параметры. Проверьте профиль или выберите Mihomo.")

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
	load           map[string]object
	ping           object
	exits          []subs.NativeExit
	outs           []object
	endpoints      []string
	pinIssues      []string
	rules          []object
	dns            object
	skipped        int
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

func (r Runner) nativePlan(ctx context.Context, p subs.Profile, nodes []subs.Node, provider bool) (*nativePlan, error) {
	exits, e := p.NativeExits(nodes)
	if e != nil {
		return nil, ErrProfile
	}
	plan := &nativePlan{domainStrategy: "AsIs", exits: exits, outs: make([]object, len(exits)), endpoints: make([]string, len(exits)), pinIssues: make([]string, len(exits))}
	parallel(ctx, len(exits), func(i int) {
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
	if provider {
		if err := plan.providerRules(ctx, p.XrayJSON, r.assetDir(), r.Gateway && r.Routing.replacesProvider()); err != nil {
			return nil, err
		}
	}
	if r.Gateway && provider {
		if plan.skipped > 0 {
			return nil, ErrProfile
		}
		if e := plan.loadPolicy(p.XrayJSON); e != nil {
			return nil, e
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
func (r Runner) launchXray(ctx context.Context, cfg object, expires int64) (*process, error) {
	data, e := json.Marshal(cfg)
	if e != nil || len(data) > 8<<20 {
		return nil, ErrProfile
	}
	dir, e := os.MkdirTemp("", "beam2pk-xray-")
	if e != nil {
		return nil, ErrXray
	}
	proc, e := runProcess(ctx, dir, r.executable, []string{"run", "-format", "json", "-config", "stdin:"}, data, expires, nil, r.assetDir())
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
	var ins, rules []object
	keys := map[nativeKey]int{}
	for i, out := range p.outs {
		if out == nil {
			if p.eligibleExit(primary, i) {
				v.Issues[p.pinIssues[i]]++
			}
			continue
		}
		key := nativeCacheKey(out)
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
		ins = append(ins, xInbound(ln.Addr().(*net.TCPAddr).Port, tag, &account))
		rules = append(rules, object{"type": "field", "inboundTag": []string{tag}, "outboundTag": out["tag"]})
		checks = append(checks, check{primary: p.eligibleExit(primary, i), ln: ln, endpoint: p.endpoints[i], login: account, key: key, result: Result{Problem: Timeout}})
	}
	if len(checks) > 0 {
		cfg := p.config(ins, rules, "deny")
		for _, c := range checks {
			c.ln.Close()
		}
		proc, e := r.launchXray(ctx, cfg, 0)
		if e != nil {
			return v, e
		}
		defer proc.Stop()
		if proc.ready(ctx, checks[0].ln.Addr().String()) != nil {
			return v, ErrXray
		}
		limit := workers
		if r.Gateway {
			limit = Resources().Workers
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
		res := cache[nativeCacheKey(out)]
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
func (r Runner) MeasureXray(ctx context.Context, profiles []subs.Profile, nodes []subs.Node, provider bool) (map[string]NativeSample, error) {
	if !r.Installed() {
		return nil, ErrXray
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
			if _, err := r.measureNative(ctx, batch, cache); err == ErrPort {
				return err
			}
		}
		for _, item := range queue {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			v, err := r.measureNative(ctx, item.plan, cache)
			if err == ErrPort {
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
			out[profile.ID] = NativeSample{Result: Result{Problem: Invalid}}
			continue
		}
		if len(queue) > 0 && (len(queue) >= batchSize || len(batch.outs)+len(plan.outs) > batchSize) {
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
func (r Runner) StartXray(ctx context.Context, profile subs.Profile, nodes []subs.Node, provider bool, port int, expires int64) (Session, Result, string, error) {
	if err := r.Routing.Validate(); err != nil {
		return nil, Result{}, "", err
	}
	p, e := r.nativePlan(ctx, profile, nodes, provider)
	if e != nil {
		return nil, Result{}, "", e
	}
	if e := p.excludeExit(r.ExcludeExit); e != nil {
		return nil, Result{Problem: Failed}, "", e
	}
	cache := r.nativeCache
	r.nativeCache = nil
	if cache == nil || r.phoneTUN {
		cache = map[nativeKey]Result{}
	}
	order := []int{0}
	if len(p.exits) > 1 || len(p.load) > 0 {
		v, e := r.measureNative(ctx, p, cache)
		if e != nil {
			return nil, Result{}, "", e
		}
		if !v.Accessible() {
			return nil, v.Result, "", ErrAccess
		}
		order = nil
		primary := p.tcpGroup()
		for i := range p.exits {
			if p.timings[i] > 0 && p.eligibleExit(primary, i) {
				order = append(order, i)
			}
		}
		sort.SliceStable(order, func(i, j int) bool { return p.timings[order[i]] < p.timings[order[j]] })
	} else if p.outs[0] == nil {
		return nil, Result{Problem: p.pinIssues[0]}, "", ErrAddress
	}
	var last Result
	for _, i := range order[:min(len(order), 3)] {
		if ctx.Err() != nil {
			return nil, Result{}, "", ctx.Err()
		}
		if expires > 0 && time.Now().Unix() >= expires {
			return nil, Result{}, "", subs.ErrExpired
		}
		session, v, name, err := r.startExit(ctx, p, i, port, expires)
		if !errors.Is(err, ErrAccess) {
			return session, v, name, err
		}
		last = v
		delete(p.timings, i)
		cache[nativeCacheKey(p.outs[i])] = v
	}
	return nil, last, "", ErrAccess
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
		// Health requests from localhost cannot change home traffic rules.
		for _, v := range first {
			v["inboundTag"] = []string{"local-client"}
		}
		if r.phoneTUN {
			if r.LocalOnly || !tunVacant() {
				ln.Close()
				return nil, Result{}, "", ErrTUN
			}
			ins = append(ins, tunInbound())
		} else if !r.LocalOnly {
			if !gatewayPortsFree() {
				ln.Close()
				return nil, Result{}, "", ErrGatewayPort
			}
			ins = append(ins, transparentXray(TrialPort))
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
			addPhoneDNS(cfg)
		}
	}
	ln.Close()
	if ctx.Err() != nil {
		return nil, Result{}, "", ctx.Err()
	}
	proc, e := r.launchXray(context.Background(), cfg, expires)
	if e != nil {
		return nil, Result{}, "", e
	}
	if proc.ready(ctx, address) != nil {
		proc.Stop()
		return nil, Result{}, "", ErrXray
	}
	session := &localSession{process: proc, runner: r, address: address, endpoint: remote}
	if r.phoneTUN && !waitTUN(ctx, session) {
		session.Stop()
		return nil, Result{}, "", ErrTUN
	}
	// The provider's direct IP offload cannot supersede a user override.
	if r.Gateway && !r.LocalOnly && (r.Routing.Mode == "" || r.Routing.Mode == "provider") {
		session.directTCP = p.directTCP()
	}
	result := session.Check(ctx)
	result.Omitted = p.skipped
	if ctx.Err() != nil || !result.Accessible() || !session.Alive() {
		session.Stop()
		return nil, result, "", ErrAccess
	}
	return session, result, preferred, nil
}
