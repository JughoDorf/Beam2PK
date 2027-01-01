package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"

	"beam2pk/internal/web/pack/uifiles"
)

func TestOfflineReproducibleGzip(t *testing.T) {
	const source = "тестовая страница\n"
	a, err := encode([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	b, err := encode([]byte(source))
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("gzip is not reproducible")
	}
	r, err := gzip.NewReader(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if !r.ModTime.IsZero() || r.OS != 255 || r.Name != "" || r.Comment != "" || len(r.Extra) != 0 {
		t.Fatal("unexpected gzip metadata")
	}
	data, err := io.ReadAll(r)
	if err != nil || string(data) != source {
		t.Fatal("offline bytes changed")
	}
}

func TestOfflineCheckDoesNotRepair(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.js.gz")
	want := []byte("current")
	if output(path, want, true) == nil {
		t.Fatal("accepted missing output")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("check mode created a file")
	}
	stale := []byte("outdate")
	if err := output(path, stale, false); err != nil {
		t.Fatal(err)
	}
	if output(path, want, true) == nil {
		t.Fatal("accepted same-size stale copy")
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, stale) {
		t.Fatal("check mode changed a stale file")
	}
	if err := output(path, want, false); err != nil {
		t.Fatal(err)
	}
	if err := output(path, want, true); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineInventory(t *testing.T) {
	dir := t.TempDir()
	if validateInputs(dir) == nil {
		t.Fatal("accepted missing sources")
	}
	for _, file := range uifiles.List() {
		if err := os.WriteFile(filepath.Join(dir, file.Name), []byte("source"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := validateInputs(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "retired.js.gz"), []byte("orphan"), 0600); err != nil {
		t.Fatal(err)
	}
	if validateInputs(dir) == nil {
		t.Fatal("accepted unknown compressed resource")
	}
}
