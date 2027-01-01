package keenetic

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// An explicit exception to interception, never a new route or an open port.
// "scope" means only the br0 clients already included in this session.
type Overlay struct {
	Target  string   `json:"target"`
	Presets []string `json:"presets"`
	Extra   []string `json:"extra"`
}

var ErrOverlay = errors.New("Проверьте исключения виртуальных сетей. Укажите устройство, допустимые профили и до 16 отдельных IPv4, сетей /16–/32 или портов 1024–65535.")

const maxOverlayRules = 24

// Never exempt all STUN, HTTPS, high UDP ports or public /8s that some
// virtual adapters use internally. Only match specific transports.
var overlayPorts = map[string][]string{
	"radmin":    {"-p tcp -m tcp --dport 17301"},
	"tailscale": {"-p udp -m udp --sport 41641"},
	"easytier":  {"-p udp -m udp --sport 11010:11012", "-p udp -m udp --dport 11010:11012", "-p tcp -m tcp --dport 11010:11013"},
	"zerotier":  {"-p udp -m udp --sport 9993", "-p udp -m udp --dport 9993"},
	"wireguard": {"-p udp -m udp --dport 51820"},
}

func overlayPrefix(s string) (netip.Prefix, bool) {
	if a, e := netip.ParseAddr(s); e == nil && a.Is4() {
		return netip.PrefixFrom(a, 32), true
	}
	p, e := netip.ParsePrefix(s)
	return p, e == nil && p.Addr().Is4() && p == p.Masked()
}

func (o *Overlay) compile(vpn []string) ([]string, error) {
	if o == nil {
		return nil, nil
	}
	if len(o.Extra) > 16 || len(o.Presets) > len(overlayPorts) || len(o.Extra)+len(o.Presets) == 0 {
		return nil, ErrOverlay
	}
	// A shared WireGuard client can enter this same chain. Always require br0.
	mac := ""
	if o.Target != "scope" {
		if !validMAC(o.Target) {
			return nil, ErrOverlay
		}
		mac = " -m mac --mac-source " + strings.ToUpper(o.Target)
	}
	var rules []string
	addPort := func(match string) {
		rule := "-i br0 " + match + mac + " -j RETURN"
		if !slices.Contains(rules, rule) {
			rules = append(rules, rule)
		}
	}
	for i, name := range o.Presets {
		ports, ok := overlayPorts[name]
		if !ok || slices.Contains(o.Presets[:i], name) {
			return nil, ErrOverlay
		}
		for _, match := range ports {
			addPort(match)
		}
	}
	var nets []netip.Prefix
	for _, entry := range o.Extra {
		s, udpOnly := strings.CutPrefix(entry, "udp@")
		if p, ok := overlayPrefix(s); ok {
			if p.Bits() < 16 || !p.Addr().IsGlobalUnicast() || udpOnly && strings.Contains(s, "/") {
				return nil, ErrOverlay
			}
			for _, q := range nets {
				if p.Overlaps(q) {
					return nil, ErrOverlay
				}
			}
			for _, v := range vpn {
				if q, ok := overlayPrefix(strings.TrimSpace(v)); ok && p.Overlaps(q) {
					return nil, errors.New("Подсеть виртуальной сети пересекается с адресом из списка «Через VPN».")
				}
			}
			nets = append(nets, p)
			match := "-d " + p.String() + " -i br0"
			if udpOnly {
				match += " -p udp"
			}
			rules = append(rules, match+mac+" -j RETURN")
			continue
		}
		if udpOnly {
			return nil, ErrOverlay
		}
		proto, raw, ok := strings.Cut(s, ":")
		direction := "--dport"
		if proto == "src-udp" {
			proto, direction = "udp", "--sport"
		}
		n, e := strconv.ParseUint(raw, 10, 16)
		if !ok || (proto != "tcp" && proto != "udp") || e != nil || n < 1024 || strconv.FormatUint(n, 10) != raw {
			return nil, ErrOverlay
		}
		addPort("-p " + proto + " -m " + proto + " " + direction + " " + raw)
	}
	if len(rules) > maxOverlayRules {
		return nil, ErrOverlay
	}
	return rules, nil
}

func (o *Overlay) Validate(vpn []string, scope string, clients []string) error {
	if o != nil && o.Target != "scope" && scope == "selected" && !slices.Contains(clients, o.Target) {
		return ErrOverlay
	}
	_, err := o.compile(vpn)
	return err
}

// Freeze rendered arguments with the validated capture. Neither retries nor
// firmware hook repairs should depend on later mutations of UI options.
func (t *Trial) WithOverlay(o *Overlay) (*Trial, error) {
	if o == nil {
		return t, nil
	}
	// Scope and exceptions must be frozen before attaching a session list.
	if t == nil || t.regionBase != nil || (!t.validNetwork() && !t.validTUNScope()) {
		return nil, ErrOverlay
	}
	if o.Target != "scope" {
		if t.policy == nil && t.tunMAC != o.Target || t.policy != nil && t.policy.scope != "home" && !slices.Contains(t.policy.sources, o.Target) {
			return nil, ErrOverlay
		}
	}
	rules, err := o.compile(nil)
	if err != nil {
		return nil, err
	}
	one := *t
	one.overlay = rules
	return &one, nil
}

// A short test can never borrow exceptions pinned to another device.
func (t *Trial) ForOverlayTest(o *Overlay, scope string, clients []string) (*Trial, error) {
	if t == nil || !t.validTUNScope() {
		return nil, ErrOverlay
	}
	if o == nil || (o.Target != "scope" && o.Target != t.tunMAC) || (scope == "selected" && !slices.Contains(clients, t.tunMAC)) {
		return t, nil
	}
	return t.WithOverlay(o)
}
