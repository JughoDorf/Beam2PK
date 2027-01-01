package web

import (
	"bytes"
	"compress/gzip"
	"io"
	"testing"
)

// A regular build may omit gzip entirely. If a compressed copy is present,
// browsers must receive exactly the same UI as the uncompressed fixture.
func TestEmbeddedDashboardCopies(t *testing.T) {
	names, err := assets.ReadDir("static")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range names {
		name := entry.Name()
		if len(name) < 4 || name[len(name)-3:] != ".gz" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			raw, err := assets.ReadFile("static/" + name[:len(name)-3])
			if err != nil {
				t.Fatal(err)
			}
			gz, err := assets.Open("static/" + name)
			if err != nil {
				t.Fatal(err)
			}
			defer gz.Close()
			reader, err := gzip.NewReader(gz)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			got, err := io.ReadAll(io.LimitReader(reader, int64(len(raw))+1))
			if err != nil || !bytes.Equal(raw, got) {
				t.Fatal("stale embedded gzip copy, run go generate ./internal/web before building")
			}
		})
	}
}
