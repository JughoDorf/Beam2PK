package routing

import (
	"path/filepath"
	"testing"
)

func TestRegionalSourceRequiresSameRelease(t *testing.T) {
	path := filepath.Join("..", "..", "deployment", "keenetic", "data", "ru-lan.txt")
	_, src, err := RegionalPlan(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Text(); err != nil {
		t.Fatal(err)
	}
	if src.digest == rangesDigest {
		src.digest = previousRangesDigest
	} else {
		src.digest = rangesDigest
	}
	if data, err := src.Text(); err != ErrRegion || data != "" {
		t.Fatal("a different pinned release must not change a running session")
	}
}
