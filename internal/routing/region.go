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

// One release pair. Update both pins together, only after exporting the text
// from this exact IP ruleset. An independently accepted older text is not
// sufficient evidence that it represents the MRS loaded by Mihomo.
const regionalMRSDigest = "4cf81e68f49e8a3d18ddcbe1332c22c0ec53f8233503e4f71589d2599fb56892"
const rangesDigest = "728086157100e7a3c0a41f548d852a17fca1e8b5b6463154d95ea234eee25dca"
const previousRangesDigest = "5de8c6a591c205b20c823d0447e630bfe8165591dedccb65536f4708664c5bfb"

var ErrRegion = errors.New("Не удалось проверить списки РФ. Проверьте rules/ru-lan.txt или geoip.dat с меткой RU.")
var ErrRegionPair = errors.New("Для проверки IP в категориях нужны ru.mrs и ru-lan.txt одного выпуска. Обновите оба файла правил РФ.")
var ErrRangeExport = errors.New("Не удалось прочитать или проверить ru-lan.txt для IP в категориях. Проверьте накопитель и файлы правил РФ.")

// RegionalDomains preserves the distinction between exact names and suffixes.
func RegionalDomains() ([]string, error) {
	raw := strings.ReplaceAll(ruSites, "\r\n", "\n")
	if fmt.Sprintf("%x", sha256.Sum256([]byte(raw))) != sitesDigest {
		return nil, ErrRegion
	}
	// Construct the rules in a single buffer. The gateway appends Steam
	// and up to 128 custom domains, so reserve room for those as well.
	raw = strings.TrimSpace(raw)
	n := strings.Count(raw, "\n") + 1
	domains := make([]string, 0, 3+n+len(SteamDomains())+128)
	domains = append(domains, "domain:ru", "domain:xn--p1ai", "domain:su")
	var buf strings.Builder
	buf.Grow(len(raw) + n*len("domain:"))
	for raw != "" {
		line, rest, _ := strings.Cut(raw, "\n")
		raw = rest
		start := buf.Len()
		if name, ok := strings.CutPrefix(line, "+."); ok {
			buf.WriteString("domain:")
			buf.WriteString(name)
		} else {
			buf.WriteString("full:")
			buf.WriteString(line)
		}
		domains = append(domains, buf.String()[start:])
	}
	return domains, nil
}

// RegionalPrefixes accepts only the same ru.mrs export as the Keenetic ipset.
// Report a missing file separately so an installed geoip:ru can take its place.
func RegionalPrefixes(dir string) ([]string, error) {
	return ReadRegionalPrefixes(filepath.Join(dir, "rules", "ru-lan.txt"))
}

// RegionSource identifies the exact list compiled into one core session.
// Keep only its identity, not a second copy of the ranges, during forwarding.
type RegionSource struct {
	path, digest string
	tun          bool
}

func (s RegionSource) Path() string { return s.path }

// A plain export alone cannot authorize an exception before a TUN MARK.
// The live session binds a copy to the ingress it actually started.
func (s RegionSource) ForTUN() RegionSource {
	if s.path != "" {
		s.tun = true
	}
	return s
}

func (s RegionSource) IsTUN() bool { return s.tun }

// Text revalidates the file at activation, including after a firewall reset.
// Even a different supported release must not widen the active direct routes.
func (s RegionSource) Text() (string, error) {
	if s.path == "" {
		return "", ErrRegion
	}
	raw, digest, err := ReadPinnedRanges(s.path)
	if err != nil || digest != s.digest {
		return "", ErrRegion
	}
	return raw, nil
}

// SelectionText is only for the manual CIDR conflict check after successful
// MRS staging. Keep the previous release's check without authorizing its
// export for ipset. Never mix a current MRS with legacy ranges or vice versa.
func (s RegionSource) SelectionText(dir string) (string, error) {
	raw, digest, err := ReadPinnedRanges(filepath.Join(dir, "ru-lan.txt"))
	if err != nil {
		return "", ErrRangeExport
	}
	if digest != s.digest {
		return "", ErrRegionPair
	}
	return raw, nil
}

// ReadRegionalPrefixes also checks the pinned input when generating client exports.
func ReadRegionalPrefixes(path string) ([]string, error) {
	ips, _, err := RegionalPlan(path)
	return ips, err
}

// ReadPinnedRanges reads the file into a single string shared by all its
// prefixes. Check the digest in the same pass, before using any entries.
func ReadPinnedRanges(path string) (string, string, error) {
	f, e := os.Open(path)
	if errors.Is(e, os.ErrNotExist) {
		return "", "", os.ErrNotExist
	}
	if e != nil {
		return "", "", ErrRegion
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 1<<20 {
		return "", "", ErrRegion
	}
	// Include the one-byte overrun check in the allocation. A file
	// growing during the read must not double the whole backing buffer.
	size := int(st.Size()) + 1
	var raw strings.Builder
	raw.Grow(size)
	hash := sha256.New()
	scratch := make([]byte, min(size, 16<<10))
	n, e := io.CopyBuffer(io.MultiWriter(&raw, hash), io.LimitReader(f, int64(size)), scratch)
	if e != nil || n != st.Size() {
		return "", "", ErrRegion
	}
	digest := fmt.Sprintf("%x", hash.Sum(nil))
	if digest != rangesDigest && digest != previousRangesDigest {
		return "", "", ErrRegion
	}
	return raw.String(), digest, nil
}

func RegionalPlan(path string) ([]string, RegionSource, error) {
	raw, digest, e := ReadPinnedRanges(path)
	if e != nil {
		return nil, RegionSource{}, e
	}
	// Leave room for the direct exceptions of this session. A single
	// exception should not force a second allocation for the whole list.
	raw = strings.TrimSpace(raw)
	v4 := make([]string, 0, strings.Count(raw, "\n")+1+128)
	for s := range strings.SplitSeq(raw, "\n") {
		n, e := netip.ParsePrefix(s)
		if e != nil || n != n.Masked() {
			return nil, RegionSource{}, ErrRegion
		}
		if n.Addr().Is4() {
			v4 = append(v4, s)
		}
	}
	if len(v4) == 0 {
		return nil, RegionSource{}, ErrRegion
	}
	return v4, RegionSource{path: path, digest: digest}, nil
}
