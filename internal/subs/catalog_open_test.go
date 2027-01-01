package subs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInvalidCatalogNeverMigrated(t *testing.T) {
	const legacy = `{"Active":"a","Items":[{"ID":"a","Kind":"demo"}]}`
	for _, body := range []string{"null", legacy + "null", legacy + "{}", legacy + "broken"} {
		dir := t.TempDir()
		path := filepath.Join(dir, "subs.json")
		if e := os.WriteFile(path, []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := Open(dir); e == nil {
			t.Fatal("invalid catalog accepted")
		}
		if b, e := os.ReadFile(path); e != nil || string(b) != body {
			t.Fatal("input modified on invalid catalog", e)
		}
	}
}
