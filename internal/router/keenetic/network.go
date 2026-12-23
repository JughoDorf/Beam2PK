package keenetic

import (
	"context"
	"net"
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
	hw, e := net.ParseMAC(s)
	return e == nil && len(hw) == 6 && hw[0]&1 == 0 && s == hw.String() && s != "00:00:00:00:00:00"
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
	if t == nil || !t.validNetwork() || t.Available() != nil || !t.bound() || t.isTUN() && !t.tunReady() {
		return nil, ErrConflict
	}
	return t.forward(ctx)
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
	sources := []string{t.tunMAC}
	if t.policy != nil && t.policy.scope != "home" {
		sources = t.policy.sources
	}
	const m = "iptables -t mangle "
	op := "-I PREROUTING 1"
	if tun {
		op = "-A PREROUTING"
	}
	for _, source := range sources {
		mac := ""
		if source != "" {
			mac = " -m mac --mac-source " + source
		}
		jump := " -i br0 -s " + t.source() + mac + " -m set --match-set " + gate + " src -j " + chain
		add(m+op+jump, m+"-D PREROUTING"+jump)
	}
}
