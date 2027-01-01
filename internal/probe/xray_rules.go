package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"beam2pk/internal/subs"
)

// Only inspect entry names in the local GeoSiteList / GeoIPList. No unpacking
// of address ranges, no provider file paths, and no downloads at run time.
func geoNames(path string) map[string]bool {
	f, e := os.Open(path)
	if e != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	names := map[string]bool{}
	// The section keeps its own logical cursor, so inspecting an entry
	// size or skipping a large payload needs no seek on the USB device.
	section := io.NewSectionReader(f, 0, info.Size())
	reader := bufio.NewReader(section)
	var name [127]byte
	for len(names) < 10000 {
		tag, e := reader.ReadByte()
		if e == io.EOF {
			off, err := section.Seek(0, io.SeekCurrent)
			if err != nil || off != info.Size() {
				return nil
			}
			return names
		}
		if e != nil || tag != 10 {
			return nil
		}
		size, e := binary.ReadUvarint(reader)
		if e != nil || size < 3 || size > 64<<20 {
			return nil
		}
		off, err := section.Seek(0, io.SeekCurrent)
		if err != nil || int64(size) > info.Size()-off+int64(reader.Buffered()) {
			return nil
		}
		prefix, e := reader.ReadByte()
		if e != nil || prefix != 10 {
			return nil
		}
		n, e := reader.ReadByte()
		if e != nil || n == 0 || n > 127 || uint64(n)+2 > size {
			return nil
		}
		if _, e = io.ReadFull(reader, name[:n]); e != nil {
			return nil
		}
		names[strings.ToLower(string(name[:n]))] = true
		skip := int64(size) - 2 - int64(n)
		if skip > int64(reader.Buffered()) {
			if _, e = section.Seek(skip-int64(reader.Buffered()), io.SeekCurrent); e != nil {
				return nil
			}
			reader.Reset(section)
		} else if _, e = reader.Discard(int(skip)); e != nil {
			return nil
		}
	}
	return nil
}

func (p *nativePlan) provider(ctx context.Context, data []byte, dir string) error {
	return p.providerRules(ctx, data, dir, false)
}

// An explicit desktop SOCKS + HTTP pair represents ordinary application
// traffic. Separate provider listeners are never created on the router.
// Neither their direct rules nor their alternate VPN groups can therefore
// apply to a LAN flow. Unknown profiles keep the strict DNS-only mapping.
type profileInlet struct{ Tag, Protocol string }

func standardClientPair(ins []profileInlet, dns map[string]string) bool {
	if len(ins) < 2 || len(ins) > 32 {
		return false
	}
	seen := map[string]string{}
	for _, v := range ins {
		if _, dup := seen[v.Tag]; dup || v.Tag == "" || dns[v.Tag] != "" {
			return false
		}
		seen[v.Tag] = v.Protocol
	}
	return seen["socks"] == "socks" && seen["http"] == "http"
}

func profileInputs(raw json.RawMessage, pair bool, dns map[string]string) (names []string, ok bool) {
	var input []string
	if json.Unmarshal(raw, &input) != nil || len(input) == 0 || len(input) > 16 {
		return nil, false
	}
	var socks, http bool
	for _, name := range input {
		switch {
		case name == "" || strings.TrimSpace(name) != name || len(name) > 128:
			return nil, false
		case dns[name] != "":
			names = append(names, dns[name])
		case !pair:
			return nil, false
		case name == "socks":
			socks = true
		case name == "http":
			http = true
		}
	}
	if socks != http {
		// Different explicit desktop policies cannot be merged safely.
		return nil, false
	}
	if socks {
		names = append(names, "phone-tun", "home-tproxy")
	}
	return names, true
}

func (p *nativePlan) providerRules(ctx context.Context, data []byte, dir string, managed bool) error {
	var d struct {
		Inbounds  []profileInlet
		Outbounds []struct{ Tag, Protocol string }
		Routing   struct {
			DomainStrategy string
			Rules          []map[string]json.RawMessage
			Balancers      []struct {
				Tag      string
				Selector []string
			}
		}
	}
	if json.Unmarshal(data, &d) != nil || len(d.Routing.Rules) > 512 {
		return ErrProfile
	}
	switch d.Routing.DomainStrategy {
	case "", "AsIs":
	case "IPIfNonMatch", "IPOnDemand":
		p.domainStrategy = d.Routing.DomainStrategy
	default:
		return ErrProfile
	}
	var dns object
	if !managed {
		var e error
		dns, e = subs.NativeDNS(ctx, data)
		if e != nil {
			if errors.Is(e, subs.ErrNetwork) {
				return ErrProviderResolver
			}
			if hint := subs.DNSHint(e); hint != "" {
				return &providerDNSProblem{hint + " Вы можете вручную выбрать «РФ напрямую»."}
			}
			return ErrProviderDNS
		}
	}
	p.dns = dns
	geo := map[string]map[string]bool{}
	filter := func(values []string) ([]string, error) {
		// Both DNS and routing lists belong to this freshly decoded plan.
		out := values[:0]
		for _, value := range values {
			k, v, _ := strings.Cut(strings.ToLower(strings.TrimSpace(value)), ":")
			if strings.HasPrefix(k, "ext") && strings.Contains(value, ":") {
				return nil, ErrProfile
			}
			if k == "geosite" || k == "geoip" {
				if _, ok := geo[k]; !ok {
					geo[k] = geoNames(filepath.Join(dir, k+".dat"))
				}
				if len(geo[k]) == 0 {
					return nil, ErrXray
				}
				name, _, _ := strings.Cut(v, "@")
				name = strings.TrimPrefix(name, "!")
				if !geo[k][name] {
					p.skipped++
					continue
				}
			}
			out = append(out, value)
		}
		clear(values[len(out):])
		return out, nil
	}
	// Provider tags refer only to this DNS plan. Remap them so a match
	// cannot accidentally select a panel listener or a diagnostic probe.
	dnsTags := map[string]string{}
	bindDNS := func(options object) {
		if name, ok := options["tag"].(string); ok && name != "" {
			if dnsTags[name] == "" {
				dnsTags[name] = "resolver-" + strconv.Itoa(len(dnsTags))
			}
			options["tag"] = dnsTags[name]
		}
	}
	if dns != nil {
		hosts, _ := dns["hosts"].(map[string][]string)
		for name := range hosts {
			if strings.HasPrefix(name, "geosite:") {
				entries, err := filter([]string{name})
				if err != nil || len(entries) != 1 {
					return &providerDNSProblem{"В geosite.dat нет категории для блокировки DNS. Проверьте комплект геобаз подписки или выберите «РФ напрямую»."}
				}
			}
		}
		bindDNS(dns)
		for _, item := range dns["servers"].([]any) {
			server := item.(object)
			bindDNS(server)
			for _, key := range []string{"expectedIPs", "unexpectedIPs"} {
				if entries, ok := server[key].([]string); ok {
					clean, e := filter(entries)
					if e != nil {
						return e
					}
					if len(entries) != len(clean) {
						return &providerDNSProblem{"В локальной базе нет группы IP для DNS подписки. Обновите геобазы или выберите «РФ напрямую»."}
					}
				}
			}
			domains := server["domains"].([]string)
			clean, e := filter(domains)
			if e != nil {
				return e
			}
			if len(domains) > 0 && len(clean) == 0 {
				return ErrProfile
			}
			server["domains"] = clean
		}
	}
	tags := map[string]string{}
	declared := make(map[string]bool, len(d.Outbounds))
	unresolved := map[string]bool{}
	for _, o := range d.Outbounds {
		if o.Tag == "" {
			continue
		}
		if declared[o.Tag] {
			return ErrProfile
		}
		declared[o.Tag] = true
		switch o.Protocol {
		case "freedom":
			tags[o.Tag] = "local"
		case "blackhole":
			tags[o.Tag] = "deny"
		}
	}
	for i, o := range p.exits {
		if o.Tag != "" && p.outs[i] == nil {
			unresolved[o.Tag] = true
		} else if o.Tag != "" {
			tags[o.Tag] = p.outs[i]["tag"].(string)
		}
	}
	p.rules = []object{}
	if len(d.Routing.Balancers) > 64 {
		return ErrProfile
	}
	p.selectors = map[string][]int{}
	for _, b := range d.Routing.Balancers {
		if b.Tag == "" || len(b.Selector) > 64 || declared["balance:"+b.Tag] {
			return ErrProfile
		}
		group := "balance:" + b.Tag
		declared[group] = true
		for i, o := range p.exits {
			for _, prefix := range b.Selector {
				if strings.HasPrefix(o.Tag, prefix) {
					if p.outs[i] == nil {
						unresolved[group] = true
					} else {
						p.selectors[group] = append(p.selectors[group], i)
					}
					break
				}
			}
		}
	}

	pair := standardClientPair(d.Inbounds, dnsTags)
	for _, src := range d.Routing.Rules {
		if managed {
			// Keep only unconditional network rules for identifying the
			// profile's real default group. No unused DNS or geo dependencies.
			unconditional := src["network"] != nil
			for key := range src {
				switch key {
				case "outboundTag", "balancerTag", "network", "type", "ruleTag":
				default:
					unconditional = false
				}
			}
			if !unconditional {
				continue
			}
		}
		var inputs []string
		if raw, has := src["inboundTag"]; has {
			var ok bool
			inputs, ok = profileInputs(raw, pair, dnsTags)
			if !ok {
				p.skipped++
				continue
			}
			if len(inputs) == 0 {
				// No matching inbound exists on the router. Resolve scopes
				// before exits so an auxiliary port cannot change the pin.
				continue
			}
		}
		var dest, bal string
		if src["outboundTag"] != nil && json.Unmarshal(src["outboundTag"], &dest) != nil ||
			src["balancerTag"] != nil && json.Unmarshal(src["balancerTag"], &bal) != nil ||
			dest != "" && bal != "" {
			return ErrProfile
		}
		target := tags[dest]
		// Replace continuous provider observations with a single measured choice.
		if bal != "" {
			target = "balance:" + bal
			if len(p.selectors[target]) == 0 {
				if unresolved[target] {
					p.unresolved++
				}
				target = "deny"
				p.skipped++
			}
		}
		if target == "" {
			if unresolved[dest] {
				p.unresolved++
			}
			p.skipped++
			continue
		}
		rule := object{"type": "field", "outboundTag": target}
		skip := false
		for key, raw := range src {
			switch key {
			case "outboundTag", "balancerTag", "type", "ruleTag":
			case "inboundTag":
				rule[key] = inputs
			case "domain", "ip", "protocol":
				var items []string
				if json.Unmarshal(raw, &items) != nil {
					return ErrProfile
				}
				items, e := filter(items)
				if e != nil {
					return e
				}
				if len(items) == 0 {
					skip = true
				}
				rule[key] = items
			case "network", "port":
				var v string
				if key == "port" && len(raw) != 0 && raw[0] != '"' {
					var number uint16
					if json.Unmarshal(raw, &number) != nil || number == 0 {
						return ErrProfile
					}
					v = strconv.Itoa(int(number))
				} else if json.Unmarshal(raw, &v) != nil || v == "" {
					return ErrProfile
				}
				rule[key] = v
			default:
				skip = true
			}
		}
		if skip || len(rule) == 2 {
			p.skipped++
			continue
		}
		p.rules = append(p.rules, rule)
	}
	return nil
}
