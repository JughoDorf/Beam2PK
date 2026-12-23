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
)

var ErrRules = errors.New("Нет проверенных файлов маршрутизации РФ. Проверьте папку rules рядом с Mihomo.")

type File struct{ Path, Digest string }

var Files = []File{
	{"ru.mrs", "4cf81e68f49e8a3d18ddcbe1332c22c0ec53f8233503e4f71589d2599fb56892"},
	{"category-ru.mrs", "7a23ccf652ee5abe0cc884365ad18b70c86bb006d3acd585b7a5cb302b6ae1c1"},
}

func (f File) Read(r io.Reader) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, 1<<20))
	if e != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != f.Digest {
		return nil, ErrRules
	}
	return b, nil
}

// Copy only verified bytes, never arbitrary configuration from the rules dir.
func Stage(from, to string) error {
	for _, file := range Files {
		name := filepath.Base(file.Path)
		f, e := os.Open(filepath.Join(from, name))
		if e != nil {
			return ErrRules
		}
		data, e := file.Read(f)
		// Earlier private installations keep their pinned rules on updates.
		if e != nil {
			legacy := map[string]string{"ru.mrs": "650abadf5b4fa14372a4a8f8b52d7b8a4bec4554b9cf8b09b71a640887dee183", "category-ru.mrs": "21fa6996b4b8a774edcf10639037a270772029587a57fa9d9b3adedb99095ec2"}
			if _, seekErr := f.Seek(0, 0); seekErr == nil {
				data, e = (File{Path: name, Digest: legacy[name]}).Read(f)
			}
		}
		f.Close()
		if e != nil {
			return e
		}
		if to != "" && os.WriteFile(filepath.Join(to, name), data, 0600) != nil {
			return ErrRules
		}
	}
	return nil
}

// Configure adds local and regional exceptions after the health checks.
func Configure(cfg map[string]any, targets ...string) error {
	rules, err := probeRules(targets)
	if err != nil {
		return err
	}
	cfg["rule-providers"] = map[string]any{
		"ru-sites": map[string]string{"type": "file", "behavior": "domain", "format": "mrs", "path": "./category-ru.mrs"},
		"ru-ips":   map[string]string{"type": "file", "behavior": "ipcidr", "format": "mrs", "path": "./ru.mrs"},
	}
	for _, name := range []string{"localhost", "local", "lan", "home.arpa", "ru", "xn--p1ai", "su"} {
		rules = append(rules, "DOMAIN-SUFFIX,"+name+",DIRECT")
	}
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"} {
		rules = append(rules, "IP-CIDR,"+cidr+",DIRECT,no-resolve")
	}
	cfg["rules"] = append(rules, "RULE-SET,ru-sites,DIRECT", "RULE-SET,ru-ips,DIRECT,no-resolve", "MATCH,selected-vless")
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
