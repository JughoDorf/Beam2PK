package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignedUpgrade(t *testing.T) {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	raw := "owner/project " + base64.StdEncoding.EncodeToString(der)
	src, e := parseSource([]byte(raw))
	if e != nil {
		t.Fatal(e)
	}
	hash := sha256.Sum256([]byte("binary"))
	digest := hex.EncodeToString(hash[:])
	const file = "beam2pk-linux-arm64"
	data := []byte("# Beam2PK owner/project v1.10.0\n" + digest + "  " + file + "\n")
	sig := ed25519.Sign(priv, data)
	tag, got, e := verify(src, data, sig, file, "v1.9.9")
	if e != nil || got != digest || tag != "v1.10.0" {
		t.Fatal(tag, got, e)
	}
	for _, test := range []struct {
		file, current string
		want          error
	}{{file, "v1.10.0", errSame}, {file, "v1.11.0", errSignature}, {file + "x", "", errSignature}, {file, "not-a-tag", errSignature}} {
		if _, _, e = verify(src, data, sig, test.file, test.current); e != test.want {
			t.Fatal(test, e)
		}
	}
	for _, bad := range []string{"owner/other", "v01.0.0", "", digest + "  " + file + "\n" + digest + "  " + file} {
		manifest := []byte("# Beam2PK owner/project v1.10.0\n" + bad)
		if _, _, e = verify(src, manifest, ed25519.Sign(priv, manifest), file, ""); e == nil {
			t.Fatal("accepted malformed manifest")
		}
	}
	data[5] ^= 1
	if _, _, e = verify(src, data, sig, file, ""); e != errSignature {
		t.Fatal("tampered manifest")
	}
	for _, bad := range []string{"", raw + " more", strings.Replace(raw, "owner/project", "a/../../b", 1), strings.Replace(raw, "owner/project", "https://bad", 1), "owner/project bad"} {
		if _, e = parseSource([]byte(bad)); e == nil {
			t.Fatal("bad source")
		}
	}
}

func TestDownloadScope(t *testing.T) {
	for uri, want := range map[string]bool{
		"https://github.com/owner/project":                  true,
		"https://release-assets.githubusercontent.com/file": true,
		"http://github.com/file":                            false,
		"https://github.com:123/file":                       false,
		"https://github.com.local/file":                     false,
		"https://user@github.com/file":                      false,
		"https://127.0.0.1/":                                false,
	} {
		u, e := url.Parse(uri)
		if e != nil || allowed(u) != want {
			t.Fatal(uri)
		}
	}
	if Available() {
		t.Fatal("test binary must not self-update")
	}
	if _, err := Apply(context.Background()); err != errDisabled {
		t.Fatal(err)
	}
}
func TestStageAtomic(t *testing.T) {
	dir := t.TempDir()
	body := "trusted test binary"
	hash := sha256.Sum256([]byte(body))
	digest := hex.EncodeToString(hash[:])
	if _, e := stage(dir, strings.NewReader(body+" bad"), digest); e != errSignature {
		t.Fatal("changed binary")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("stale stage file")
	}
	p, e := stage(dir, strings.NewReader(body), digest)
	if e != nil {
		t.Fatal(e)
	}
	got, e := os.ReadFile(p)
	if e != nil || string(got) != body {
		t.Fatal("wrong file", e)
	}
}

func TestPendingVPNBlocksUpdate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vpn-resume.json")
	if err := checkIdle(dir); err != nil {
		t.Fatal(err)
	}
	// No parsing here. Even an incomplete write or a newer format must
	// remain untouched until the panel explicitly cancels recovery.
	for _, contents := range []string{"", "{", `{"boot":"first","wait":{"failures":2,"waits":3}}`} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if err := checkIdle(dir); err != errPending {
			t.Fatal("allowed pending recovery", err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != contents {
			t.Fatal("changed the operator's recovery marker", err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := checkIdle(dir); err != nil {
		t.Fatal("cancelled recovery still blocks the update", err)
	}
}

func TestInstallerTarget(t *testing.T) {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	src := source{"fixture/Beam2PK", pub}
	line := strings.Repeat("a", 64) + "  beam2pk-linux-arm64"
	data := []byte("# Beam2PK fixture/Beam2PK v0.20.11\n" + line + "\n" + line + ".tar.gz\n")
	sig := ed25519.Sign(priv, data)
	for _, current := range []string{"v0.20.3", "v0.20.11"} {
		target, e := installerTarget(src, data, sig, "arm64", "v0.20.3", current)
		if e != nil || target != "fixture/Beam2PK v0.20.11 "+strings.Repeat("a", 64)+" "+strings.Repeat("a", 64) {
			t.Fatal(target, e)
		}
	}
	for _, bad := range []struct{ arch, floor, current string }{
		{"arm", "v0.20.3", "v0.20.3"}, {"arm64", "v1.0.0", "v0.20.3"}, {"arm64", "v0.20.3", "v0.20.12"}, {"arm64", "bad", "v0.20.3"},
	} {
		if _, e := installerTarget(src, data, sig, bad.arch, bad.floor, bad.current); e == nil {
			t.Fatal(bad)
		}
	}
	sig[0] ^= 1
	if _, e := installerTarget(src, data, sig, "arm64", "v0.20.3", "v0.20.3"); e == nil {
		t.Fatal("invalid signature accepted")
	}
}

func TestCandidateUpgradeFloor(t *testing.T) {
	const floor = "v0.21.0"
	oldRepo, oldKey, oldBuild, oldFloor := releaseRepo, releaseKey, buildTag, candidateFloor
	defer func() { releaseRepo, releaseKey, buildTag, candidateFloor = oldRepo, oldKey, oldBuild, oldFloor }()
	releaseRepo, releaseKey, buildTag, candidateFloor = "", "", "", ""
	if InstallerEnabled() {
		t.Fatal("local build advertised a missing verifier")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	releaseRepo, releaseKey, candidateFloor = "fixture/Beam2PK", base64.StdEncoding.EncodeToString(der), floor
	src := source{releaseRepo, pub}
	if !InstallerEnabled() {
		t.Fatal("RC cannot verify signed upgrades")
	}
	const file = "beam2pk-linux-arm64"
	line := strings.Repeat("b", 64) + "  " + file
	for _, target := range []string{"v0.20.5", floor, "v0.21.1"} {
		body := []byte("# Beam2PK fixture/Beam2PK " + target + "\n" + line + "\n" + line + ".tar.gz\n")
		sig := ed25519.Sign(priv, body)
		_, installerErr := installerTarget(src, body, sig, "arm64", "v0.20.5", verifierFloor())
		tag, _, panelErr := panelTarget(src, body, sig, file)
		if target == "v0.20.5" {
			if panelErr == nil || installerErr == nil {
				t.Fatal("unexpected downgrade")
			}
		} else if panelErr != nil || installerErr != nil || tag != target {
			t.Fatal("candidate must accept matching stable or newer", panelErr, installerErr)
		}
		buildTag = target
		if _, _, err := panelTarget(src, body, sig, file); err != errSame {
			t.Fatal("stable release must not replace itself")
		}
		buildTag = ""
	}
}
