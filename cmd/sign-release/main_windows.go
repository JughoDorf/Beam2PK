// Windows-only, offline release signing. Never built into the router service.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// No machine-wide flag. Only the current Windows user can unlock the seed.
func dpapi(buf []byte, protect bool) []byte {
	if len(buf) == 0 || len(buf) > 65536 {
		check(fmt.Errorf("invalid signing key length"))
	}
	in := windows.DataBlob{Size: uint32(len(buf)), Data: &buf[0]}
	var out windows.DataBlob
	if protect {
		check(windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out))
	} else {
		check(windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out))
	}
	data := unsafe.Slice(out.Data, int(out.Size))
	result := bytes.Clone(data)
	clear(data)
	_, err := windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	check(err)
	return result
}

func create(path string, b []byte) {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	check(e)
	_, e = f.Write(b)
	check(e)
	check(f.Close())
}

func encoded(data []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(data) + "\n")
}

func main() {
	if len(os.Args) != 4 {
		check(fmt.Errorf("usage: sign-release OWNER/REPO vX.Y.Z reviewed-checksums.txt"))
	}
	repo, tag, path := os.Args[1], os.Args[2], os.Args[3]
	if !regexp.MustCompile(`^[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+$`).MatchString(repo) || !regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(tag) {
		check(fmt.Errorf("invalid release"))
	}
	manifest, e := os.ReadFile(path)
	check(e)
	lines := strings.Split(string(manifest), "\n")
	if len(lines) != 11 || lines[0] != "# Beam2PK "+repo+" "+tag || lines[10] != "" {
		check(fmt.Errorf("unexpected release manifest"))
	}
	var names []string
	for _, a := range []string{"arm", "arm64", "mips", "mipsle"} {
		names = append(names, "beam2pk-linux-"+a, "beam2pk-linux-"+a+".tar.gz")
	}
	for i, name := range append(names, "install.sh") {
		file, e := os.ReadFile(filepath.Join(filepath.Dir(path), name))
		check(e)
		if lines[i+1] != fmt.Sprintf("%x  %s", sha256.Sum256(file), name) {
			check(fmt.Errorf("checksum mismatch for %s", name))
		}
	}

	dir := os.Getenv("LOCALAPPDATA")
	if !filepath.IsAbs(dir) {
		check(fmt.Errorf("LOCALAPPDATA unavailable"))
	}
	dir = filepath.Join(dir, "Beam2PK", "Signing")
	check(os.MkdirAll(dir, 0700))
	keyFile := filepath.Join(dir, "ed25519.dpapi")
	pubFile := filepath.Join("signing", "ed25519.pub")
	pub, pe := os.ReadFile(pubFile)
	if pe != nil && !os.IsNotExist(pe) {
		check(pe)
	}
	blob, e := os.ReadFile(keyFile)
	if os.IsNotExist(e) && os.IsNotExist(pe) {
		seed := make([]byte, ed25519.SeedSize)
		_, e = rand.Read(seed)
		check(e)
		create(keyFile, dpapi(seed, true))
		clear(seed)
		blob, e = os.ReadFile(keyFile)
	}
	check(e)
	seed := dpapi(blob, false)
	if len(seed) != ed25519.SeedSize {
		check(fmt.Errorf("invalid seed length"))
	}
	key := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	public := key.Public().(ed25519.PublicKey)
	der, e := x509.MarshalPKIXPublicKey(public)
	check(e)
	check(os.MkdirAll("signing", 0755))
	if os.IsNotExist(pe) {
		create(pubFile, encoded(der))
	} else if !bytes.Equal(pub, encoded(der)) {
		check(fmt.Errorf("different public key, aborting"))
	}
	sig := ed25519.Sign(key, manifest)
	clear(key)
	if !ed25519.Verify(public, manifest, sig) {
		check(fmt.Errorf("signature verification failed"))
	}
	create(filepath.Join("signing", tag+".sig.b64"), encoded(sig))
	fmt.Println("Verified and signed", repo, tag)
}
