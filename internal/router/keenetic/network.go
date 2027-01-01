package keenetic

import (
	"context"
	"iter"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
	"unicode"
)

type Device struct {
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
	Name string `json:"name"`
}

func validMAC(s string) bool {
	// Policy selectors are already canonical. Validate in place on every
	// pass without parsing and rendering each address again.
	if len(s) != 17 || s == "00:00:00:00:00:00" || !strings.ContainsRune("02468ace", rune(s[1])) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i%3 == 2 {
			if c != ':' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (t *Trial) Devices(ctx context.Context) ([]Device, error) {
	home, e := HomeIPv4()
	if e != nil || t == nil || t.localOnly || home.Masked().String() != t.scope {
		return nil, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	raw, _ := exec.CommandContext(ctx, "/bin/ndmc", "-c", "show ip hotspot").Output()
	arp, _ := os.ReadFile("/proc/net/arp")
	return parseDevices(home, string(raw), string(arp)), nil
}

// Use ARP as a fallback for firmware without human-readable hotspot names.
// The browser never supplies shell fragments or command arguments.
func parseDevices(home netip.Prefix, hotspot, arp string) []Device {
	found := map[string]Device{}
	byIP := map[string]string{}
	add := func(ip, mac, name string) {
		a, e := netip.ParseAddr(ip)
		mac = strings.ToLower(mac)
		if e != nil || !HomeClient(home, a) || !validMAC(mac) {
			return
		}
		if prev, ok := byIP[ip]; ok && prev != mac {
			return
		}
		if prev, ok := found[mac]; ok && prev.IP != ip {
			return
		}
		name = strings.Trim(name, " \"")
		name = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
				return -1
			}
			return r
		}, name)
		if len([]rune(name)) > 72 {
			name = string([]rune(name)[:72])
		}
		if name == "" {
			name = ip
		}
		byIP[ip] = mac
		found[mac] = Device{IP: ip, MAC: mac, Name: name}
	}
	for _, line := range strings.Split(arp, "\n") {
		f := strings.Fields(line)
		if len(f) == 6 && f[5] == homeBridge && f[2] == "0x2" {
			add(f[0], f[3], "")
		}
	}
	fields := map[string]string{}
	commit := func() {
		if fields["active"] != "yes" {
			return
		}
		name := fields["description"]
		if name == "" {
			name = fields["hostname"]
		}
		if name == "" {
			name = fields["name"]
		}
		add(fields["ip"], fields["mac"], name)
	}
	for _, l := range strings.Split(hotspot, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		if !ok {
			continue
		}
		if k == "host" && v == "" {
			commit()
			clear(fields)
			continue
		}
		switch k {
		case "name", "ip", "mac", "active", "hostname", "description":
			if _, ok := fields[k]; !ok {
				fields[k] = strings.TrimSpace(v)
			}
		}
	}
	commit()
	devices := make([]Device, 0, len(found))
	for _, d := range found {
		devices = append(devices, d)
	}
	sort.Slice(devices, func(i, j int) bool {
		return netip.MustParseAddr(devices[i].IP).Less(netip.MustParseAddr(devices[j].IP))
	})
	return devices
}

type networkPolicy struct {
	mode, scope string
	sources     []string
	sample      netip.Addr
	ingress     *ingressIndex
}

// A single-device rule must stay pinned to the IP and MAC that originally
// passed the HTTPS peer check. Never reuse an address after a DHCP change.
func (t *Trial) NetworkClientMAC() string {
	if t != nil && t.policy != nil && t.policy.scope == "client" && t.validNetwork() {
		return t.policy.sources[0]
	}
	return ""
}

// Freeze scope once per activation. In particular a retry after a node
// failure may only use this same policy, never fall back to a bridge plan.
func (t *Trial) Network(ctx context.Context, mode, scope string, clients []string, client netip.Addr) (*Trial, error) {
	if t == nil || t.localOnly || !t.profiles || t.policy != nil || t.client.IsValid() || t.tunMAC != "" {
		return nil, ErrConflict
	}
	home, e := HomeIPv4()
	if e != nil || home.Masked().String() != t.scope {
		return nil, ErrConflict
	}
	one := *t
	sample := home.Masked().Addr().Next()
	if sample == home.Addr() {
		sample = sample.Next()
	}
	p := &networkPolicy{mode: mode, scope: scope, sample: sample}
	one.policy = p
	switch scope {
	case "home":
		if len(clients) != 0 || client.IsValid() {
			return nil, ErrConflict
		}
	case "client":
		if len(clients) != 0 || !HomeClient(home, client) {
			return nil, ErrPeer
		}
		one.client = client
		p.sample = client
		p.sources = []string{one.currentMAC()}
	case "selected":
		if client.IsValid() || len(clients) == 0 || len(clients) > 32 {
			return nil, ErrPeer
		}
		list, e := t.Devices(ctx)
		if e != nil {
			return nil, e
		}
		known := map[string]bool{}
		for _, d := range list {
			known[d.MAC] = true
		}
		for _, m := range clients {
			if !known[m] {
				return nil, ErrPeer
			}
			delete(known, m)
			p.sources = append(p.sources, m)
		}
	default:
		return nil, ErrConflict
	}
	if !one.validNetwork() {
		return nil, ErrPeer
	}
	if scope == "selected" && len(p.sources) >= 4 {
		p.ingress = newIngressIndex(one.source(), p.sources)
	}
	return &one, nil
}
func (t *Trial) validNetwork() bool {
	p := t.policy
	if p == nil || !t.profiles || t.localOnly || t.tunMAC != "" || p.mode != "tun" && p.mode != "tproxy" {
		return false
	}
	home, e := netip.ParsePrefix(t.scope)
	if e != nil || home != home.Masked() || !HomeClient(home, p.sample) {
		return false
	}
	for _, m := range p.sources {
		if !validMAC(m) {
			return false
		}
	}
	switch p.scope {
	case "home":
		return !t.client.IsValid() && len(p.sources) == 0
	case "selected":
		return !t.client.IsValid() && len(p.sources) > 0 && len(p.sources) <= 32
	case "client":
		return t.client == p.sample && len(p.sources) == 1
	}
	return false
}
func (t *Trial) NetworkForward(ctx context.Context) (*Forward, error) {
	return t.networkForward(ctx, (*Trial).Available)
}

// Keep the same admission guard when falling back without the optional set.
func (t *Trial) NetworkForwardChecked(ctx context.Context, ready func() error) (*Forward, error) {
	if ready == nil {
		return nil, ErrConflict
	}
	return t.captureNetwork(ctx, (*Trial).Available, ready)
}

func (t *Trial) networkForward(ctx context.Context, available func(*Trial) error) (*Forward, error) {
	return t.captureNetwork(ctx, available, nil)
}

func (t *Trial) captureNetwork(ctx context.Context, available func(*Trial) error, ready func() error) (*Forward, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ready != nil {
		if err := ready(); err != nil {
			return nil, err
		}
	}
	if t == nil || !t.validNetwork() {
		return nil, ErrConflict
	}
	if err := available(t); err != nil {
		return nil, err
	}
	// tunReady already checks the IP/MAC binding. Never cache it across
	// renewals, but avoid walking the same ARP table twice at launch.
	if t.isTUN() {
		if !t.tunReady() {
			return nil, ErrConflict
		}
	} else if !t.bound() {
		return nil, ErrConflict
	}
	// Both cores already have the regional policy. Leave at least one
	// second for the optional set in addition to the mandatory reserve.
	if deadline, ok := ctx.Deadline(); ok && t.ruFile != "" && time.Until(deadline) < regionReserve+time.Second {
		return t.withoutRegion().forwardChecked(ctx, ready)
	}
	f, err := t.forwardChecked(ctx, ready)
	// A failed optional load happens before the first ingress rule. Only
	// retry after verified cleanup, repeating all scope and conflict checks.
	if err == errIPList && t.ruFile != "" && ctx.Err() == nil {
		if t.conflicts() != nil {
			return nil, ErrCleanup
		}
		return t.withoutRegion().captureNetwork(ctx, available, ready)
	}
	return f, err
}
func (t *Trial) isTUN() bool { return t.tunMAC != "" || t.policy != nil && t.policy.mode == "tun" }
func (t *Trial) bound() bool {
	if t.policy != nil {
		return t.validNetwork() && (!t.client.IsValid() || t.policy.sources[0] == t.currentMAC())
	}
	return t.validTUNScope() && t.currentMAC() == t.tunMAC
}
func (t *Trial) sampleAddr() netip.Addr {
	if t.policy != nil {
		return t.policy.sample
	}
	return t.client
}
func (t *Trial) addIngress(add func(string, string), tun bool) {
	const m = "iptables -t mangle "
	op := "-I PREROUTING 1"
	if tun {
		op = "-A PREROUTING"
	}
	for jump := range t.ingressRules("") {
		add(m+op+jump, m+"-D PREROUTING"+jump)
	}
}

// TODO(verify-on-router): confirm the scoped -S output on older Entware.
const ingressList = "iptables -t mangle -S PREROUTING"
const ingressMAC = " -m mac --mac-source "
const ingressTarget = " -m set --match-set " + gate + " src -j " + chain

// Only the expected selectors are fixed. Every pass needs fresh evidence
// for every address. A failed listing cannot disable future scope checks.
type ingressIndex struct {
	prefix string
	bits   map[[17]byte]uint32
}

func newIngressIndex(src string, macs []string) *ingressIndex {
	idx := &ingressIndex{
		prefix: "-A PREROUTING -s " + src + " -i br0" + ingressMAC,
		bits:   make(map[[17]byte]uint32, len(macs)),
	}
	for i, mac := range macs {
		// Network already validated the canonical lowercase addresses.
		if len(mac) != 17 {
			return nil
		}
		idx.bits[[17]byte([]byte(mac))] = uint32(1) << i
	}
	return idx
}

// A successful -C for each expected MAC cannot disprove a broader jump,
// a duplicate or a missing row in a readable PREROUTING snapshot. Return
// (false, false) for an unknown format that still needs individual checks.
func (idx *ingressIndex) inspect(raw string, count int) (valid, conflict bool) {
	policy, rules, _ := strings.Cut(raw, "\n")
	if count < 4 || count > 32 || count != len(idx.bits) {
		return false, true
	}
	if policy != "-P PREROUTING ACCEPT" && policy != "-P PREROUTING DROP" {
		return false, false
	}
	var seen uint32
	found, canonical := 0, true
	for line := range strings.SplitSeq(rules, "\n") {
		if !strings.HasPrefix(line, "-A PREROUTING ") {
			canonical = false
			continue
		}
		if !strings.Contains(line, chain) && !strings.Contains(line, gate) {
			continue
		}
		mac, ok := strings.CutPrefix(line, idx.prefix)
		if !ok || len(mac) != 17+len(ingressTarget) || mac[17:] != ingressTarget {
			// Count alternate flag orders, ignoring similar chain names.
			fields := strings.Fields(line)
			for i := 1; i < len(fields); i++ {
				if fields[i] == chain && (fields[i-1] == "-j" || fields[i-1] == "-g") ||
					fields[i] == gate && fields[i-1] == "--match-set" {
					found++
					canonical = false
					break
				}
			}
			continue
		}
		found++
		key := [17]byte([]byte(mac[:17]))
		for i, c := range key {
			if c >= 'A' && c <= 'F' {
				key[i] = c + ('a' - 'A')
			}
		}
		bit := idx.bits[key]
		if bit == 0 || seen&bit != 0 {
			return false, true
		}
		seen |= bit
	}
	return canonical && seen == (uint32(1)<<count)-1, found != count
}

// Use the same selectors for installation, removal and verification.
// A check only needs its own command, never the whole add/undo plan.
func (t *Trial) ingressRules(prefix string) iter.Seq[string] {
	return func(yield func(string) bool) {
		sources := []string{t.tunMAC}
		if t.policy != nil && t.policy.scope != "home" {
			sources = t.policy.sources
		}
		src := t.source()
		for _, mac := range sources {
			match := ""
			if mac != "" {
				match = ingressMAC
			}
			if !yield(prefix + " -i br0 -s " + src + match + mac + ingressTarget) {
				return
			}
		}
	}
}
