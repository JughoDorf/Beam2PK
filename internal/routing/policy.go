// Package routing defines optional rules for a local Mihomo session.
// It never loads provider-supplied routes or changes operating system settings.
package routing

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

var ErrRules = errors.New("Нет проверенных файлов маршрутизации РФ. Проверьте папку rules рядом с Mihomo.")

type File struct{ Path, Digest string }

var Files = []File{
	{"ru.mrs", regionalMRSDigest},
	{"category-ru.mrs", "7a23ccf652ee5abe0cc884365ad18b70c86bb006d3acd585b7a5cb302b6ae1c1"},
}

func (f File) Read(r io.Reader) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, 1<<20))
	if e != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != f.Digest {
		return nil, ErrRules
	}
	return b, nil
}

const previousMRSDigest = "650abadf5b4fa14372a4a8f8b52d7b8a4bec4554b9cf8b09b71a640887dee183"

// The previous private release is supported for existing installations.
// Accept either pinned digest from one read of the same regular file.
func (file File) accepts(sum string) bool {
	if sum == file.Digest {
		return true
	}
	switch file.Path {
	case "ru.mrs":
		return sum == previousMRSDigest
	case "category-ru.mrs":
		return sum == "21fa6996b4b8a774edcf10639037a270772029587a57fa9d9b3adedb99095ec2"
	}
	return false
}

func Stage(from, to string) error {
	_, err := StageForSession(from, to)
	return err
}

// StageForSession binds an optional Linux set to the bytes actually staged
// for Mihomo. A validation-only call or a legacy MRS cannot authorize it.
// Reuse one buffer across both files and never reopen a verified MRS to copy it.
func StageForSession(from, to string) (RegionSource, error) {
	var region RegionSource
	var buf []byte
	if to == "" {
		buf = make([]byte, 4096)
	}
	for _, file := range Files {
		name := filepath.Base(file.Path)
		f, e := os.Open(filepath.Join(from, name))
		if e != nil {
			return RegionSource{}, ErrRules
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 1<<20 {
			f.Close()
			return RegionSource{}, ErrRules
		}
		size := int(info.Size())
		var digest string
		if to == "" {
			h := sha256.New()
			n, err := io.CopyBuffer(h, io.LimitReader(f, info.Size()+1), buf)
			f.Close()
			if err != nil || n != info.Size() {
				return RegionSource{}, ErrRules
			}
			digest = fmt.Sprintf("%x", h.Sum(nil))
		} else {
			if cap(buf) < size+1 {
				buf = make([]byte, size+1)
			}
			// Require EOF immediately after the stat size, including if
			// another process replaces or extends the file during startup.
			n, err := io.ReadFull(f, buf[:size+1])
			f.Close()
			if n != size || err != io.ErrUnexpectedEOF {
				return RegionSource{}, ErrRules
			}
			digest = fmt.Sprintf("%x", sha256.Sum256(buf[:size]))
		}
		if !file.accepts(digest) || to != "" && os.WriteFile(filepath.Join(to, name), buf[:size], 0600) != nil {
			return RegionSource{}, ErrRules
		}
		if to != "" && name == "ru.mrs" {
			switch digest {
			case regionalMRSDigest:
				region = RegionSource{path: filepath.Join(from, "ru-lan.txt"), digest: rangesDigest}
			case previousMRSDigest:
				// Legacy manual conflicts only. No path for Linux offload.
				region = RegionSource{digest: previousRangesDigest}
			}
		}
	}
	return region, nil
}

// Configure adds local and regional exceptions after the health checks.
func Configure(cfg map[string]any, targets ...string) error {
	return configureRegion(cfg, false, targets)
}

// ConfigureRegionalGateway keeps loopback HTTPS checks pinned even when
// their names resolve to regional addresses. On the LAN, RU takes precedence
// with or without ipset in TUN and TProxy. LAN clients follow their policy.
func ConfigureRegionalGateway(cfg map[string]any, targets ...string) error {
	return configureRegion(cfg, true, targets)
}

func configureRegion(cfg map[string]any, managed bool, targets []string) error {
	rules, err := healthRules(targets, managed)
	if err != nil {
		return err
	}
	steam := SteamDomains()
	if managed {
		rules = append(rules, "RULE-SET,ru-ips,DIRECT,no-resolve")
	}
	cfg["rule-providers"] = map[string]any{
		"ru-sites": map[string]string{"type": "file", "behavior": "domain", "format": "mrs", "path": "./category-ru.mrs"},
		"ru-ips":   map[string]string{"type": "file", "behavior": "ipcidr", "format": "mrs", "path": "./ru.mrs"},
	}
	for _, name := range []string{"localhost", "local", "lan", "home.arpa", "ru", "xn--p1ai", "su"} {
		rules = append(rules, "DOMAIN-SUFFIX,"+name+",DIRECT")
	}
	for _, rule := range steam {
		kind, name, _ := strings.Cut(rule, ":")
		if kind == "full" {
			rules = append(rules, "DOMAIN,"+name+",DIRECT")
		} else {
			rules = append(rules, "DOMAIN-SUFFIX,"+name+",DIRECT")
		}
	}
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"} {
		rules = append(rules, "IP-CIDR,"+cidr+",DIRECT,no-resolve")
	}
	rules = append(rules, "RULE-SET,ru-sites,DIRECT")
	if !managed {
		rules = append(rules, "RULE-SET,ru-ips,DIRECT,no-resolve")
	}
	cfg["rules"] = append(rules, "MATCH,selected-vless")
	return nil
}

// Pin only loopback health probes. A client visiting the same host must
// still follow service selection, regional IPs and explicit exceptions.
func healthRules(targets []string, scoped bool) ([]string, error) {
	rules, err := probeRules(targets)
	if err != nil || !scoped {
		return rules, err
	}
	for i, rule := range rules {
		pin, ok := strings.CutSuffix(rule, ",selected-vless")
		host, domain := strings.CutPrefix(pin, "DOMAIN,")
		if !ok || !domain || strings.ContainsAny(host, ",()") {
			return nil, ErrRules
		}
		rules[i] = "AND,((SRC-IP-CIDR,127.0.0.1/32),("+pin+")),selected-vless"
	}
	return rules, nil
}

func ConfigureGatewayVPN(cfg map[string]any, targets ...string) error {
	rules, err := healthRules(targets, true)
	if err != nil {
		return err
	}
	cfg["rules"] = append(rules, "MATCH,selected-vless")
	return nil
}

// ConfigureVPN keeps health targets on VLESS even if the final rule falls back to DIRECT.
func ConfigureVPN(cfg map[string]any, targets ...string) error {
	rules, err := probeRules(targets)
	if err != nil {
		return err
	}
	cfg["rules"] = append(rules, "MATCH,selected-vless")
	return nil
}

func probeRules(targets []string) ([]string, error) {
	var rules []string
	for _, target := range targets {
		if target == "" {
			continue
		}
		u, e := url.Parse(target)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" {
			return nil, ErrRules
		}
		host := u.Hostname()
		if ip, e := netip.ParseAddr(host); e == nil {
			rules = append(rules, "IP-CIDR,"+netip.PrefixFrom(ip, ip.BitLen()).String()+",selected-vless,no-resolve")
		} else {
			rules = append(rules, "DOMAIN,"+host+",selected-vless")
		}
	}
	if len(rules) == 0 {
		return nil, ErrRules
	}
	return rules, nil
}
