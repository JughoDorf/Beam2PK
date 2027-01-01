package web

import (
	"embed"
	"encoding/binary"
	"hash/crc32"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"beam2pk/internal/web/pack/uifiles"
)

//go:generate go run ./pack
//go:embed static/*
var assets embed.FS

type uiAsset struct {
	mime string
	gzip func() bool
}

var staticUI = assetIndex(assets)

func assetIndex(store fs.FS) map[string]uiAsset {
	index := make(map[string]uiAsset)
	for _, file := range uifiles.List() {
		name := "static/" + file.Name
		index["/"+file.Name] = uiAsset{file.MIME, sync.OnceValue(func() bool {
			return gzipMatches(store, name)
		})}
	}
	return index
}

// Only source builds may omit compressed files. Compare both trailer fields
// on first use to catch even same-length edits without inflating on the
// router. Full byte-for-byte verification belongs to the build machine.
func gzipMatches(store fs.FS, name string) bool {
	gz, err := store.Open(name + ".gz")
	if err != nil {
		return false
	}
	defer gz.Close()
	reader, ok := gz.(io.ReaderAt)
	if !ok {
		return false
	}
	info, err := gz.Stat()
	if err != nil || info.Size() < 20 {
		return false
	}
	var header [4]byte
	if _, err := reader.ReadAt(header[:], 0); err != nil || header != [4]byte{0x1f, 0x8b, 8, 0} {
		return false
	}
	var trailer [8]byte
	if _, err := reader.ReadAt(trailer[:], info.Size()-8); err != nil {
		return false
	}
	raw, err := store.Open(name)
	if err != nil {
		return false
	}
	defer raw.Close()
	src, err := raw.Stat()
	if err != nil || src.Size() != int64(binary.LittleEndian.Uint32(trailer[4:])) {
		return false
	}
	sum := crc32.NewIEEE()
	n, err := io.CopyBuffer(sum, raw, make([]byte, 4096))
	return err == nil && n == src.Size() && sum.Sum32() == binary.LittleEndian.Uint32(trailer[:4])
}

func serveAsset(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Path
	if name == "/" {
		name = "/index.html"
	}
	asset, ok := staticUI[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.Header().Set("Vary", "Accept-Encoding")
	var file fs.File
	for v := range strings.SplitSeq(r.Header.Get("Accept-Encoding"), ",") {
		if strings.EqualFold(strings.TrimSpace(v), "gzip") && asset.gzip() {
			if gz, e := assets.Open("static" + name + ".gz"); e == nil {
				w.Header().Set("Content-Encoding", "gzip")
				file = gz
			}
			break
		}
	}
	if file == nil {
		f, err := assets.Open("static" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		file = f
	}
	defer file.Close()
	w.Header().Set("Content-Type", asset.mime+"; charset=utf-8")
	if info, err := file.Stat(); err == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	}
	// Stream from the embedded image. Hide ReaderFrom so net/http does
	// not substitute a larger buffer for each concurrent LAN client.
	_, _ = io.CopyBuffer(struct{ io.Writer }{w}, file, make([]byte, 4096))
}

// ServeStatic exposes only the compiled, allowlisted UI to the local SSH client.
func ServeStatic(w http.ResponseWriter, r *http.Request) { serveAsset(w, r) }
