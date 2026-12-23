package engineinstall

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReleaseSources(t *testing.T) {
	for engine, repo := range map[string]string{"xray": "XTLS/Xray-core", "mihomo": "MetaCubeX/mihomo"} {
		prefix := "https://github.com/" + repo + "/releases/download/v"
		for _, arch := range []string{"arm64", "arm", "mips", "mipsle"} {
			a := releases[engine][arch]
			hash, err := hex.DecodeString(a.sha256)
			if !strings.HasPrefix(a.url, prefix) || a.size <= 0 || err != nil || len(hash) != sha256.Size {
				t.Errorf("invalid release metadata for %s/%s", engine, arch)
			}
		}
	}
	c := newClient()
	defer c.CloseIdleConnections()
	for url, allow := range map[string]bool{
		"https://release-assets.githubusercontent.com/file": true,
		"http://github.com/file":                            false,
		"https://github.com.example.invalid/file":           false,
		"https://other@github.com/file":                     false,
	} {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if (c.CheckRedirect(req, nil) == nil) != allow {
			t.Errorf("unexpected redirect decision for %s", url)
		}
	}
}

// A synthetic GitHub response never opens a socket, even on a test failure.
func fixture(t *testing.T, dir, engine, arch string, data []byte, fault string) error {
	t.Helper()
	a := asset{"https://example.invalid/engine", fmt.Sprintf("%x", sha256.Sum256(data)), int64(len(data))}
	if fault == "digest" {
		a.sha256 = strings.Repeat("0", 64)
	}
	c := &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != a.url || req.Method != http.MethodGet {
			t.Fatalf("unexpected request %s %s", req.Method, req.URL)
		}
		res := &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(data))}
		switch fault {
		case "http":
			res.StatusCode = http.StatusNotFound
		case "declared":
			res.ContentLength++
		case "short":
			res.ContentLength, data = -1, data[:len(data)-1]
		case "long":
			res.ContentLength, data = -1, append(bytes.Clone(data), 0)
		}
		res.Body = io.NopCloser(bytes.NewReader(data))
		return res, nil
	})}
	return prepare(t.Context(), c, dir, engine, arch, a)
}

func xrayZIP(t *testing.T, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, name := range names {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(w, name); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func mihomoGZ(t *testing.T, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.Name = "upstream-file"
	if _, err := io.WriteString(z, content); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func checkFiles(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != len(want) {
		t.Fatalf("got %v, want %v, err %v", files, want, err)
	}
	for _, f := range files {
		name := f.Name()
		expected, ok := want[name]
		info, err := f.Info()
		if !ok || err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
			t.Fatalf("unexpected or empty file %s (%v)", name, err)
		}
		if expected != "" {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || string(got) != expected {
				t.Fatalf("wrong contents for %s (%v)", name, err)
			}
		}
		if runtime.GOOS != "windows" {
			mode := os.FileMode(0600)
			if strings.HasPrefix(name, "b2") {
				mode = 0700
			}
			if info.Mode().Perm() != mode {
				t.Fatalf("%s permissions %o, want %o", name, info.Mode().Perm(), mode)
			}
		}
	}
}

func TestPrepare(t *testing.T) {
	x := xrayZIP(t, "xray", "xray_softfloat", "geoip.dat", "geosite.dat", "other/xray", "README.md")
	for _, arch := range []string{"arm64", "arm", "mips", "mipsle"} {
		dir := t.TempDir()
		if err := fixture(t, dir, "xray", arch, x, ""); err != nil {
			t.Fatal(arch, err)
		}
		bin := "xray"
		if strings.HasPrefix(arch, "mips") {
			bin = "xray_softfloat"
		}
		want := map[string]string{"b2xcore": bin, "geoip.dat": "geoip.dat", "geosite.dat": "geosite.dat"}
		checkFiles(t, dir, want)
		if err := fixture(t, dir, "mihomo", arch, mihomoGZ(t, "mihomo"), ""); err != nil {
			t.Fatal(arch, err)
		}
		want["b2core"] = "mihomo"
		checkFiles(t, dir, want)
	}
}

func TestPrepareRejectsAndCleans(t *testing.T) {
	m := mihomoGZ(t, "mihomo")
	for _, fault := range []string{"http", "declared", "short", "long", "digest"} {
		dir := t.TempDir()
		if err := fixture(t, dir, "mihomo", "arm", m, fault); err == nil {
			t.Fatal("accepted", fault)
		}
		checkFiles(t, dir, nil)
	}
	for _, input := range []struct {
		engine, arch string
		data         []byte
	}{
		{"xray", "arm", xrayZIP(t, "xray", "geoip.dat")},
		{"xray", "arm", xrayZIP(t, "xray", "geoip.dat", "geosite.dat", "xray")},
		{"xray", "mips", xrayZIP(t, "xray", "geoip.dat", "geosite.dat")},
		{"mihomo", "arm64", m[:len(m)-2]},
		{"mihomo", "mipsle", mihomoGZ(t, "")},
	} {
		dir := t.TempDir()
		if err := fixture(t, dir, input.engine, input.arch, input.data, ""); err == nil {
			t.Fatal("accepted broken archive", input.engine, input.arch)
		}
		checkFiles(t, dir, nil)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := fixture(t, dir, "xray", "arm64", xrayZIP(t, "xray", "geoip.dat", "geosite.dat"), ""); err == nil {
		t.Fatal("accepted a conflicting path")
	}
	if err := write(dir, "oversize", strings.NewReader("12345"), 4, 0600); err == nil {
		t.Fatal("accepted an oversized file")
	}
	checkFiles(t, dir, map[string]string{"geoip.dat": "keep"})
}

// Explicit opt-in only. Download and inspect the Linux executables without running them.
func TestReleaseEngines(t *testing.T) {
	if os.Getenv("BEAM2PK_VERIFY_RELEASE_ENGINES") != "1" {
		t.Skip("set BEAM2PK_VERIFY_RELEASE_ENGINES=1 to download the official archives")
	}
	c := newClient()
	defer c.CloseIdleConnections()
	for _, arch := range []string{"arm64", "arm", "mipsle", "mips"} {
		for _, engine := range []string{"xray", "mihomo"} {
			t.Run(engine+"/"+arch, func(t *testing.T) {
				dir := t.TempDir()
				if err := prepare(t.Context(), c, dir, engine, arch, releases[engine][arch]); err != nil {
					t.Fatal(err)
				}
				bin := "b2core"
				files := make(map[string]string)
				if engine == "xray" {
					bin = "b2xcore"
					files["geoip.dat"], files["geosite.dat"] = "", ""
				}
				files[bin] = ""
				checkFiles(t, dir, files)
				checkELF(t, filepath.Join(dir, bin), arch)
			})
		}
	}
}

func checkELF(t *testing.T, path, arch string) {
	t.Helper()
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	machine := map[string]elf.Machine{"arm": elf.EM_ARM, "arm64": elf.EM_AARCH64, "mips": elf.EM_MIPS, "mipsle": elf.EM_MIPS}
	if f.Machine != machine[arch] || (f.ByteOrder == binary.BigEndian) != (arch == "mips") {
		t.Fatalf("unexpected ELF %s %s", f.Machine, f.ByteOrder)
	}
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	for _, field := range info.Settings {
		got[field.Key] = field.Value
	}
	if got["GOARCH"] != arch || got["GOOS"] != "linux" || got["CGO_ENABLED"] != "0" ||
		(arch == "arm" && got["GOARM"] != "7") || (strings.HasPrefix(arch, "mips") && got["GOMIPS"] != "softfloat") {
		t.Fatalf("unexpected build settings %+v", got)
	}
}
