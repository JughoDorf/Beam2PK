package probe

import (
	"context"
	"errors"
	"maps"
	"net"
	"runtime"
	"strconv"
)

// These are diagnostic services, never proxy nodes. No destination,
// listener address or packet body can come from the browser or a provider.
var udpSites = [...]struct {
	label, host string
	port        int
}{
	{"Cloudflare", "stun.cloudflare.com", 3478},
	{"Google", "stun.l.google.com", 19302},
}

type udpRelays [len(udpSites)]uint16

func udpLocal(port uint16) *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
}

// Reserve distinct loopback ports for the core, excluding its own listeners.
// Failure to reserve the optional pair must not prevent a normal VPN launch.
func (r Runner) reserveUDP(mixed int) (ports udpRelays) {
	if runtime.GOOS != "linux" || !r.Gateway || r.LocalOnly || !r.Routing.CheckSelection || !routerCore(r.executable) {
		return ports
	}
	for i := range ports {
		c, err := net.ListenUDP("udp4", udpLocal(0))
		if err != nil {
			return udpRelays{}
		}
		defer c.Close()
		p := c.LocalAddr().(*net.UDPAddr).Port
		if p < 1024 || p == mixed || p == TrialPort {
			return udpRelays{}
		}
		ports[i] = uint16(p)
	}
	return ports
}

func (ports udpRelays) mihomo(base object) object {
	cfg := maps.Clone(base)
	tunnels := make([]object, 0, len(ports))
	for i, port := range ports {
		site := udpSites[i]
		// The tunnel selects the sole VLESS adapter explicitly. It does
		// not use the routing policy, AUTO_OUT or a generic SOCKS relay.
		tunnels = append(tunnels, object{
			"network": []string{"udp"}, "address": udpLocal(port).String(),
			"target": net.JoinHostPort(site.host, strconv.Itoa(site.port)), "proxy": "selected-vless",
		})
	}
	cfg["tunnels"] = tunnels
	return cfg
}

// Insert after the provider plan and balancers have been finalized. Only
// the two fixed forwarders match this rule. The local SOCKS stays TCP-only.
func (ports udpRelays) xray(base object, selected string) object {
	cfg := maps.Clone(base)
	in := append([]object(nil), base["inbounds"].([]object)...)
	tags := make([]string, 0, len(ports))
	for i, port := range ports {
		site := udpSites[i]
		tag := "beam-udp-" + strconv.Itoa(i)
		tags = append(tags, tag)
		in = append(in, object{
			"tag": tag, "listen": "127.0.0.1", "port": int(port), "protocol": "dokodemo-door",
			"settings": object{"network": "udp", "address": site.host, "port": site.port, "followRedirect": false},
		})
	}
	routing := maps.Clone(base["routing"].(object))
	pin := object{"type": "field", "network": "udp", "inboundTag": tags, "outboundTag": selected}
	routing["rules"] = append([]object{pin}, routing["rules"].([]object)...)
	cfg["routing"], cfg["inbounds"] = routing, in
	return cfg
}

// Only before any packet gate opens. If the optional configuration is
// rejected before readiness, the original configuration gets one attempt
// within the same startup budget. Never retry a failed path or live session.
func readyWithUDP(ctx context.Context, address string, ports udpRelays, launch func(context.Context, udpRelays) (*process, error)) (*process, udpRelays, error) {
	start := ctx
	if ports[0] != 0 {
		var cancel context.CancelFunc
		start, cancel = context.WithTimeout(ctx, startupLimit)
		defer cancel()
	}
	open := func(p udpRelays) (*process, error) {
		proc, err := launch(start, p)
		if err != nil {
			return nil, err
		}
		if err = proc.ready(start, address); err != nil {
			proc.Stop()
			return nil, err
		}
		return proc, nil
	}
	proc, err := open(ports)
	// Xray's serialized configuration may have been just below its size
	// limit without the two diagnostic entries. ErrProfile here is local,
	// before launch, never an access failure of the selected server.
	if ports[0] != 0 && (errors.Is(err, errRejected) || errors.Is(err, ErrProfile)) && start.Err() == nil {
		ports = udpRelays{}
		proc, err = open(ports)
	}
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		err = ErrCoreSlow
	}
	return proc, ports, err
}
