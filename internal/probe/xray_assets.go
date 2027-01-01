package probe

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var ErrGeo = errors.New("Не удалось проверить геобазы подписки. Проверьте комплект geoip.dat и geosite.dat.")
var geoFiles = [2]string{"geoip.dat", "geosite.dat"}

func geoDir(root, id string) string {
	if _, err := hex.DecodeString(id); err != nil || len(id) != 24 {
		return ""
	}
	return filepath.Join(root, "xray-geo", id)
}

// Pin a complete pair. The source directory is provided by the local operator,
// never by an HTTP client or a subscription document.
func InstallGeo(root, id, from string, want [2]string) error {
	dst := geoDir(root, id)
	if dst == "" {
		return ErrGeo
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dst), ".geo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for i, name := range geoFiles {
		if err := copyGeo(filepath.Join(from, name), filepath.Join(tmp, name), want[i]); err != nil {
			return err
		}
		if len(geoNames(filepath.Join(tmp, name))) == 0 {
			return ErrGeo
		}
	}
	if os.WriteFile(filepath.Join(tmp, "sha256"), []byte(strings.Join(want[:], "\n")+"\n"), 0600) != nil {
		return ErrGeo
	}
	return os.Rename(tmp, dst)
}
func copyGeo(src, dst, digest string) error {
	in, err := os.Open(src)
	if err != nil {
		return ErrGeo
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 4 || info.Size() > 64<<20 {
		return ErrGeo
	}
	h := sha256.New()
	var writer io.Writer = h
	var out *os.File
	if dst != "" {
		out, err = os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		writer = io.MultiWriter(out, h)
	}
	n, err := io.Copy(writer, io.LimitReader(in, info.Size()+1))
	if out != nil {
		if closeErr := out.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil || n != info.Size() || !strings.EqualFold(fmt.Sprintf("%x", h.Sum(nil)), digest) {
		return ErrGeo
	}
	return nil
}

// Validate once per user request, not once per profile. No background reads.
func XrayFor(root, id string, provider bool) (Runner, error) {
	return Xray().WithProfileGeo(root, id, provider)
}

// Keep the router executable, scope and routing mode. Verify the optional
// operator-installed pair only for sessions using this subscription's rules.
func (r Runner) WithProfileGeo(root, id string, provider bool) (Runner, error) {
	r.assets = ""
	if !provider || r.Routing.replacesProvider() && r.Routing.Mode != "smart" {
		return r, nil
	}
	dir := geoDir(root, id)
	if dir == "" {
		return r, ErrGeo
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil || !info.IsDir() {
		return r, ErrGeo
	}
	f, err := os.Open(filepath.Join(dir, "sha256"))
	if err != nil {
		return r, ErrGeo
	}
	b, err := io.ReadAll(io.LimitReader(f, 131))
	f.Close()
	if err != nil || len(b) != 130 {
		return r, ErrGeo
	}
	hashes := strings.Fields(string(b))
	if len(hashes) != 2 {
		return r, ErrGeo
	}
	for i, name := range geoFiles {
		if copyGeo(filepath.Join(dir, name), "", hashes[i]) != nil {
			return r, ErrGeo
		}
	}
	r.assets, err = filepath.Abs(dir)
	return r, err
}

func (r Runner) assetDir() string {
	if r.assets != "" {
		return r.assets
	}
	return filepath.Dir(r.executable)
}
func (r Runner) HasProviderGeo() bool { return r.assets != "" }

func RemoveGeo(root, id string) error {
	dir := geoDir(root, id)
	if dir == "" {
		return nil
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return ErrGeo
	}
	for _, name := range []string{"geoip.dat", "geosite.dat", "sha256"} {
		if e := os.Remove(filepath.Join(dir, name)); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	return os.Remove(dir)
}
