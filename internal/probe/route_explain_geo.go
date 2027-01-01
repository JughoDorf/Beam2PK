package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"strings"
	"time"
)

// Read only categories referenced by the running session. The bounded
// decoder recognizes GeoSiteList -> GeoSite -> Domain. Unknown encodings,
// regexes and filtered categories cannot certify a negative match.
type geoOutcome struct {
	matches    uint8
	incomplete bool
}

const (
	maxGeoCategories = 32
	maxGeoEntries    = 65536
	maxGeoBytes      = 4 << 20
)

func (ix *routeIndex) sameGeo(info os.FileInfo) bool {
	return info != nil && ix.geoInfo != nil && os.SameFile(info, ix.geoInfo) && ix.geoInfo.Size() == info.Size() && ix.geoInfo.ModTime().Equal(info.ModTime())
}

func (ix *routeIndex) lookupGeo(ctx context.Context, names *[maxRouteHosts]string) map[uint64]geoOutcome {
	miss := map[uint64]geoOutcome{}
	if ix.geoInfo == nil || ctx.Err() != nil {
		return miss
	}
	current, err := os.Lstat(ix.geoPath)
	if err != nil || !ix.sameGeo(current) {
		return miss
	}
	file, err := os.Open(ix.geoPath)
	if err != nil {
		return miss
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !ix.sameGeo(info) {
		return miss
	}
	wanted := map[uint64]bool{}
	for _, list := range [][]uint64{ix.terms, ix.udpTerms} {
		for _, term := range list {
			if term&keyMask == keyCategory && len(wanted) < maxGeoCategories {
				wanted[term] = true
			}
		}
	}
	if len(wanted) == 0 {
		return miss
	}
	result := map[uint64]geoOutcome{}
	// Seek past unrelated category bodies, as in geoNames. Limit actual
	// reads across the whole batch, including skipped header read-ahead.
	section := io.NewSectionReader(file, 0, info.Size())
	budget := &io.LimitedReader{R: section, N: maxGeoBytes}
	r := bufio.NewReaderSize(budget, 1024)
	start := time.Now()
	var data [1024]byte
	remaining := maxGeoEntries
	for n := 0; n < 10000 && len(wanted) > 0; n++ {
		if ctx.Err() != nil || time.Since(start) > 500*time.Millisecond {
			break
		}
		tag, e := r.ReadByte()
		if e != nil || tag != 10 {
			break
		}
		size, e := binary.ReadUvarint(r)
		if e != nil || size < 3 || size > uint64(info.Size()) {
			break
		}
		pos, e := section.Seek(0, io.SeekCurrent)
		end := pos - int64(r.Buffered()) + int64(size)
		if e != nil || end > info.Size() {
			break
		}
		k, e := r.ReadByte()
		if e != nil || k != 10 {
			break
		}
		length, e := r.ReadByte()
		if e != nil || length == 0 || length > 127 || uint64(length)+2 > size {
			break
		}
		if _, e = io.ReadFull(r, data[:length]); e != nil {
			break
		}
		key := ix.key(keyCategory, strings.ToLower(string(data[:length])))
		if wanted[key] {
			delete(wanted, key)
			var hit geoOutcome
			for remaining > 0 {
				pos, e = section.Seek(0, io.SeekCurrent)
				left := end - pos + int64(r.Buffered())
				if e != nil || left < 0 {
					return miss
				}
				if left == 0 {
					result[key] = hit
					break
				}
				if remaining%128 == 0 && (ctx.Err() != nil || time.Since(start) > 500*time.Millisecond) {
					return miss
				}
				remaining--
				field, e := r.ReadByte()
				if e != nil || field != 18 {
					break
				}
				size, e := binary.ReadUvarint(r)
				if e != nil || size > uint64(len(data)) {
					break
				}
				pos, e = section.Seek(0, io.SeekCurrent)
				if e != nil || pos-int64(r.Buffered())+int64(size) > end {
					return miss
				}
				if _, e = io.ReadFull(r, data[:size]); e != nil {
					return miss
				}
				hit.match(data[:size], names)
			}
			if remaining == 0 {
				break
			}
		}
		pos, e = section.Seek(0, io.SeekCurrent)
		if e != nil {
			return miss
		}
		if pos < end {
			if _, e = section.Seek(end, io.SeekStart); e != nil {
				return miss
			}
			r.Reset(budget)
		} else if skip := int(end-pos) + r.Buffered(); skip < 0 {
			return miss
		} else if _, e = r.Discard(skip); e != nil {
			return miss
		}
	}
	endInfo, err := file.Stat()
	if err != nil || !ix.sameGeo(endInfo) || ctx.Err() != nil {
		return miss
	}
	return result
}

func (hit *geoOutcome) match(raw []byte, hosts *[maxRouteHosts]string) {
	// Enum 0 (plain substring) is omitted by protobuf. The remaining
	// attributes do not affect a category without an @ filter.
	kind := byte(0)
	if len(raw) >= 2 && raw[0] == 8 {
		kind = raw[1]
		raw = raw[2:]
	}
	if len(raw) < 2 || raw[0] != 18 || kind == 1 || kind > 3 {
		hit.incomplete = true
		return
	}
	length, n := binary.Uvarint(raw[1:])
	if n <= 0 || length == 0 || length > 253 || length > uint64(len(raw)-1-n) {
		hit.incomplete = true
		return
	}
	term := raw[n+1 : n+1+int(length)]
	for j, c := range term {
		if c > 127 {
			hit.incomplete = true
			return
		}
		if c >= 'A' && c <= 'Z' {
			term[j] = c + ('a' - 'A')
		}
	}
	for i, host := range hosts {
		if host == "" || hit.matches&(1<<i) != 0 {
			continue
		}
		match := false
		switch kind {
		case 0:
			match = bytes.Contains([]byte(host), term)
		case 2:
			boundary := len(host) - len(term)
			match = host == string(term) || boundary > 0 && host[boundary-1] == '.' && host[boundary:] == string(term)
		case 3:
			match = host == string(term)
		}
		if match {
			hit.matches |= 1 << i
		}
	}
}
