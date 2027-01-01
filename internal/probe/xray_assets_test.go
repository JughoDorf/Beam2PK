package probe

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"beam2pk/internal/subs"
)

func TestGeoIsolation(t *testing.T) {
	base := t.TempDir()
	from := t.TempDir()
	id := subs.ID()
	b := []byte{10, 4, 10, 2, 'R', 'U'}
	digest := fmt.Sprintf("%x", sha256.Sum256(b))
	for _, name := range geoFiles {
		if e := os.WriteFile(filepath.Join(from, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if InstallGeo(base, id, from, [2]string{digest, "wrong"}) == nil {
		t.Fatal("corrupt pair accepted")
	}
	if r, e := XrayFor(base, id, true); e != nil || r.HasProviderGeo() {
		t.Fatal("partial copy")
	}
	want := [2]string{digest, digest}
	if InstallGeo(base, "../../unsafe", from, want) == nil {
		t.Fatal("path accepted")
	}
	if e := InstallGeo(base, id, from, want); e != nil {
		t.Fatal(e)
	}
	if InstallGeo(base, id, from, want) == nil {
		t.Fatal("existing set overwritten")
	}
	r, e := XrayFor(base, id, true)
	if e != nil || !r.HasProviderGeo() || !geoNames(filepath.Join(r.assetDir(), "geoip.dat"))["ru"] {
		t.Fatal("missing verified data")
	}
	if other, e := XrayFor(base, subs.ID(), true); e != nil || other.HasProviderGeo() {
		t.Fatal("cross subscription leak")
	}
	file := filepath.Join(r.assetDir(), "geosite.dat")
	router := ProfileRunner(false)
	router.Routing.Mode = "provider"
	selected, err := router.WithProfileGeo(base, id, true)
	if err != nil || selected.assetDir() != r.assetDir() || selected.executable != router.executable || !selected.Gateway || selected.Routing.Mode != "provider" {
		t.Fatal("lost router settings or profile geo pair", err)
	}
	selected.Routing.Mode = "ru"
	if ru, err := selected.WithProfileGeo(base, id, true); err != nil || ru.HasProviderGeo() {
		t.Fatal("regional mode inherited unrelated geo files", err)
	}
	if e = os.WriteFile(file, []byte{10, 90, 10, 2, 'R', 'U'}, 0600); e != nil {
		t.Fatal(e)
	}
	if geoNames(file) != nil {
		t.Fatal("truncated entry accepted")
	}
	if _, e = XrayFor(base, id, true); e != ErrGeo {
		t.Fatal("modified file accepted")
	}
	if plain, e := XrayFor(base, id, false); e != nil || plain.HasProviderGeo() {
		t.Fatal("VPN-only mode depends on optional geo")
	}
	if RemoveGeo(base, id) != nil {
		t.Fatal("cleanup failed")
	}
}
