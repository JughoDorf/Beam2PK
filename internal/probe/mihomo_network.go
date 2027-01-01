package probe

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"beam2pk/internal/routing"
	"beam2pk/internal/subs"
)

// Mihomo derives a /30 for its TUN from dns.fake-ip-range, even with DNS off.
// Never take over an address range already used by another local interface.
const mihomoAddress = "198.18.0.1/30"

func freeMihomoRange(addrs []net.Addr) bool {
	block := netip.MustParsePrefix(mihomoAddress).Masked()
	for _, addr := range addrs {
		p, err := netip.ParsePrefix(addr.String())
		if err != nil || block.Overlaps(p) {
			return false
		}
	}
	return true
}

func hasMihomoAddress(nic *net.Interface) bool {
	addrs, err := nic.Addrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if addr.String() == mihomoAddress {
			return true
		}
	}
	return false
}

// Only the Keenetic adapter may route clients into the interface. In particular
// Mihomo must never add a default route or change the router's DNS servers.
func configureMihomoTUN(cfg map[string]any) {
	cfg["tun"] = map[string]any{
		"enable": true, "device": TUNName, "mtu": 1400, "stack": "system",
		"auto-route": false, "auto-redirect": false, "auto-detect-interface": false,
		"strict-route": false, "dns-mode": "disabled", "dns-hijack": []string{},
		"inet6-address": []string{}, "gso": false,
	}
	cfg["dns"] = map[string]any{"enable": false, "fake-ip-range": mihomoAddress}
}

// Check the known local prerequisites only. Loading a supported core and
// observing the actual device are still required before admitting traffic.
func CheckTUN(mihomo bool) error {
	if !tunVacant() {
		return ErrTUN
	}
	if mihomo {
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return ErrTUN
		}
		if !freeMihomoRange(addrs) {
			return ErrTUNRange
		}
	}
	return nil
}

// StartMihomoNetwork is never used by measurements or loopback diagnostics.
func (r Runner) StartMihomoNetwork(ctx context.Context, mode string, node subs.Node, port int, expires int64) (Session, Result, error) {
	if !r.Gateway || r.LocalOnly || !node.UDP || node.Via != nil {
		return nil, Result{}, ErrProfile
	}
	switch mode {
	case "tun":
		if err := CheckTUN(true); err != nil {
			return nil, Result{}, err
		}
		r.phoneTUN = true
	case "tproxy":
		r.phoneTUN = false
	default:
		return nil, Result{}, ErrProfile
	}
	r.scopedTProxy = mode == "tproxy"
	r.SplitRU = r.Routing.Mode == "ru" || r.Routing.Mode == "services"
	return r.Start(ctx, node, port, expires)
}

// Never infer eligibility solely from the presence of files beside the core.
// CheckSelection is set on the managed network session, not a local probe.
func (r Runner) regionalGateway() bool {
	return r.Gateway && !r.LocalOnly && (r.scopedTProxy != r.phoneTUN) && r.SplitRU &&
		r.Routing.CheckSelection && (r.Routing.Mode == "ru" || r.Routing.Mode == "services") &&
		r.target == endpoint && r.alternate == secondEndpoint
}

// Start-up can be retried without the optional UDP relays. Validate
// explicit IPs against the MRS staged for this particular attempt.
func (r Runner) checkMihomoRanges(dir string, source routing.RegionSource) error {
	o := r.Routing
	if !r.Gateway || r.LocalOnly || o.Mode != "services" || !o.CheckSelection {
		return nil
	}
	return o.checkRegionalSelection(nil, func() (string, error) {
		return source.SelectionText(dir)
	})
}

// Compile only validated panel destinations. Provider YAML cannot supply
// inbounds, DNS or rules. Both health targets precede user rules and fallback.
func (r Runner) mihomoPolicy(cfg map[string]any) error {
	o := r.Routing
	if o.Mode != "" && o.Mode != "ru" && o.Mode != "services" && o.Mode != "smart" && o.Mode != "global" && o.Mode != "custom" {
		return ErrRoutes
	}
	lists, err := o.parse()
	if err != nil {
		return err
	}
	if o.Mode == "global" && len(o.VPN)+len(o.Direct) != 0 {
		return ErrRoutes
	}
	configure := routing.ConfigureVPN
	if r.regionalGateway() {
		configure = routing.ConfigureRegionalGateway
	} else if r.SplitRU {
		configure = routing.Configure
	} else if r.Gateway && !r.LocalOnly && (r.scopedTProxy != r.phoneTUN) && o.CheckSelection &&
		r.target == endpoint && r.alternate == secondEndpoint {
		configure = routing.ConfigureGatewayVPN
	}
	if err = configure(cfg, r.target, r.alternate); err != nil {
		return err
	}
	// In global mode LAN packets have no domain-based decision. The
	// loopback CONNECT probes already specify their target by name.
	// Keep baseConfig's disabled sniffer for both TUN and TProxy here.
	if o.Mode != "global" {
		configureSniffer(cfg)
	}
	rules := cfg["rules"].([]string)
	rules = rules[:len(rules)-1]
	domain := func(items []string, out string) {
		for _, d := range items {
			rules = append(rules, "DOMAIN-SUFFIX,"+strings.TrimPrefix(d, "domain:")+","+out)
		}
	}
	ip := func(items []string, out string) {
		for _, n := range items {
			rules = append(rules, "IP-CIDR,"+n+","+out+",no-resolve")
		}
	}
	// In services mode the regional and Steam exceptions above take precedence.
	selective := o.Mode == "services" || o.Mode == "smart"
	if o.Mode == "smart" && o.SmartPeer && r.phoneTUN && !r.LocalOnly {
		rules = append(rules, "SRC-IP-CIDR,"+SmartSource+",selected-vless")
	}
	if selective {
		domain(lists[1].domains, "DIRECT")
		ip(lists[1].ips, "DIRECT")
	}
	domain(lists[0].domains, "AUTO_OUT")
	if !selective {
		domain(lists[1].domains, "DIRECT")
	}
	ip(lists[0].ips, "AUTO_OUT")
	if !selective {
		ip(lists[1].ips, "DIRECT")
	}
	last := "MATCH,AUTO_OUT"
	if selective {
		last = "MATCH,DIRECT"
	}
	cfg["rules"] = append(rules, last)
	return nil
}
