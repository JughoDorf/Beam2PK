package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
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
	reader := bufio.NewReader(f)
	for len(names) < 10000 {
		tag, e := reader.ReadByte()
		if e == io.EOF {
			return names
		}
		if e != nil || tag != 10 {
			return nil
		}
		size, e := binary.ReadUvarint(reader)
		if e != nil || size < 3 || size > 64<<20 {
			return nil
		}
		off, err := f.Seek(0, io.SeekCurrent)
		if err != nil || off-int64(reader.Buffered())+int64(size) > info.Size() {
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
		name := make([]byte, n)
		if _, e = io.ReadFull(reader, name); e != nil {
			return nil
		}
		names[strings.ToLower(string(name))] = true
		skip := int64(size) - 2 - int64(n)
		if skip > int64(reader.Buffered()) {
			if _, e = f.Seek(skip-int64(reader.Buffered()), io.SeekCurrent); e != nil {
				return nil
			}
			reader.Reset(f)
		} else if _, e = reader.Discard(int(skip)); e != nil {
			return nil
		}
	}
	return nil
}

func (p *nativePlan) provider(ctx context.Context, data []byte, dir string) error {
	return p.providerRules(ctx, data, dir, false)
}

func (p *nativePlan) providerRules(ctx context.Context, data []byte, dir string, managed bool) error {
	var d struct {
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
			return ErrProfile
		}
	}
	p.dns = dns
	geo := map[string]map[string]bool{}
	filter := func(values []string) ([]string, error) {
		var out []string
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
		return out, nil
	}
	if dns != nil {
		for _, item := range dns["servers"].([]any) {
			server := item.(object)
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
	for _, o := range d.Outbounds {
		if o.Tag == "" {
			continue
		}
		switch o.Protocol {
		case "freedom":
			tags[o.Tag] = "local"
		case "blackhole":
			tags[o.Tag] = "deny"
		}
	}
	for i, o := range p.exits {
		if o.Tag != "" && p.outs[i] != nil {
			tags[o.Tag] = p.outs[i]["tag"].(string)
		}
	}
	p.rules = []object{}
	if len(d.Routing.Balancers) > 64 {
		return ErrProfile
	}
	p.selectors = map[string][]int{}
	for _, b := range d.Routing.Balancers {
		if b.Tag == "" || len(b.Selector) > 64 {
			return ErrProfile
		}
		group := "balance:" + b.Tag
		for i, o := range p.exits {
			for _, prefix := range b.Selector {
				if strings.HasPrefix(o.Tag, prefix) && p.outs[i] != nil {
					p.selectors[group] = append(p.selectors[group], i)
					break
				}
			}
		}
	}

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
		var dest, bal string
		json.Unmarshal(src["outboundTag"], &dest)
		json.Unmarshal(src["balancerTag"], &bal)
		target := tags[dest]
		// Replace continuous provider observations with a single measured choice.
		if bal != "" {
			target = "balance:" + bal
			if len(p.selectors[target]) == 0 {
				target = "deny"
				p.skipped++
			}
		}
		if target == "" {
			p.skipped++
			continue
		}
		rule := object{"type": "field", "outboundTag": target}
		skip := false
		for key, raw := range src {
			switch key {
			case "outboundTag", "balancerTag", "type", "ruleTag":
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
				if json.Unmarshal(raw, &v) != nil || v == "" {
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
