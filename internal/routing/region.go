package routing

import (
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// Exported from Files[1] at Revision by Mihomo:
// mihomo convert-ruleset domain mrs bin/rules/category-ru.mrs internal/routing/data/category-ru.txt
// The rules are embedded to avoid requiring another daemon or a downloaded DAT.
//
//go:embed data/category-ru.txt
var ruSites string

const sitesDigest = "57813704d34e5b829a08dd70d3e245635b99113ffffccca8da11cf99debb2676"
const rangesDigest = "728086157100e7a3c0a41f548d852a17fca1e8b5b6463154d95ea234eee25dca"
const previousRangesDigest = "5de8c6a591c205b20c823d0447e630bfe8165591dedccb65536f4708664c5bfb"

var ErrRegion = errors.New("Не удалось проверить списки РФ. Проверьте rules/ru-lan.txt или geoip.dat с меткой RU.")

// RegionalDomains preserves the distinction between exact names and suffixes.
func RegionalDomains() ([]string, error) {
	raw := strings.ReplaceAll(ruSites, "\r\n", "\n")
	if fmt.Sprintf("%x", sha256.Sum256([]byte(raw))) != sitesDigest {
		return nil, ErrRegion
	}
	domains := []string{"domain:ru", "domain:xn--p1ai", "domain:su"}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if name, ok := strings.CutPrefix(line, "+."); ok {
			domains = append(domains, "domain:"+name)
		} else {
			domains = append(domains, "full:"+line)
		}
	}
	return domains, nil
}

// RegionalPrefixes accepts only the same ru.mrs export as the Keenetic ipset.
// Report a missing file separately so an installed geoip:ru can take its place.
func RegionalPrefixes(dir string) ([]string, error) {
	return ReadRegionalPrefixes(filepath.Join(dir, "rules", "ru-lan.txt"))
}

// ReadRegionalPrefixes also checks the pinned input when generating client exports.
func ReadRegionalPrefixes(path string) ([]string, error) {
	f, e := os.Open(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if e != nil {
		return nil, ErrRegion
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return nil, ErrRegion
	}
	raw, e := io.ReadAll(io.LimitReader(f, 1<<20))
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if e != nil || (digest != rangesDigest && digest != previousRangesDigest) {
		return nil, ErrRegion
	}
	// The protected br0 mode is IPv4-only.
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	v4 := lines[:0]
	for _, s := range lines {
		n, e := netip.ParsePrefix(s)
		if e != nil || n != n.Masked() {
			return nil, ErrRegion
		}
		if n.Addr().Is4() {
			v4 = append(v4, s)
		}
	}
	if len(v4) == 0 {
		return nil, ErrRegion
	}
	return v4, nil
}
