package web

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"beam2pk/internal/web/pack/uifiles"
)

func TestOfflineAllowlist(t *testing.T) {
	for _, file := range uifiles.List() {
		entry, ok := staticUI["/"+file.Name]
		if !ok || entry.mime != file.MIME {
			t.Fatalf("missing asset or unexpected content type for %s", file.Name)
		}
		if _, err := assets.ReadFile("static/" + file.Name); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/app.js.gz", "/share_routes.json", "/.secret", "/../app.css"} {
		if _, ok := staticUI[path]; ok {
			t.Fatalf("unexpected asset %s", path)
		}
	}
}

func TestOfflineGzipFreshness(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "static"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "static", "app.js")
	if err := os.WriteFile(path, []byte("ui-v2"), 0600); err != nil {
		t.Fatal(err)
	}
	fs := os.DirFS(dir)
	if assetIndex(fs)["/app.js"].gzip() {
		t.Fatal("a raw source build must not advertise missing gzip")
	}
	for _, tc := range []struct {
		content string
		fresh   bool
	}{
		{"ui-v2", true},
		{"ui-v1", false}, // equal length, different CRC
		{"ui-older", false},
	} {
		var buf bytes.Buffer
		z := gzip.NewWriter(&buf)
		if _, err := z.Write([]byte(tc.content)); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+".gz", buf.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		if got := assetIndex(fs)["/app.js"].gzip(); got != tc.fresh {
			t.Fatalf("source ui-v2, gzip %s, fresh = %v", tc.content, got)
		}
	}
	if err := os.WriteFile(path+".gz", []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if assetIndex(fs)["/app.js"].gzip() {
		t.Fatal("accepted a truncated gzip header")
	}
}
