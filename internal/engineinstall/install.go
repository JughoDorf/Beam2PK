// Package engineinstall prepares a pinned engine next to a staged Linux
// binary. Only the installer CLI invokes it. No panel or subscription input
// controls URLs, output paths or executable names.
package engineinstall

import (
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type asset struct {
	url, sha256 string
	size        int64
}

func Prepare(engine string) error {
	a, ok := releases[engine][runtime.GOARCH]
	if !ok || runtime.GOOS != "linux" {
		return errors.New("неподдерживаемое ядро или архитектура")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	client := newClient()
	defer client.CloseIdleConnections()
	return prepare(context.Background(), client, filepath.Dir(exe), engine, runtime.GOARCH, a)
}

func newClient() *http.Client {
	return &http.Client{
		Timeout:   5 * time.Minute,
		Transport: &http.Transport{DisableCompression: true, TLSHandshakeTimeout: 20 * time.Second, ResponseHeaderTimeout: 40 * time.Second},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			host := req.URL.Hostname()
			if len(via) > 5 || req.URL.Scheme != "https" || req.URL.User != nil ||
				(host != "github.com" && !strings.HasSuffix(host, ".githubusercontent.com")) {
				return errors.New("неожиданное перенаправление")
			}
			return nil
		},
	}
}

func prepare(ctx context.Context, client *http.Client, dir, engine, arch string, a asset) error {
	// Keep the archive on the Entware volume. Hash incrementally before
	// decompressing anything, including ZIP directory entries.
	temp, err := os.CreateTemp(dir, ".engine-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.url, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("ошибка HTTPS при загрузке ядра. Проверьте доступ к GitHub, часы и сертификаты")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength >= 0 && res.ContentLength != a.size {
		return fmt.Errorf("неверный ответ при загрузке ядра (HTTP %d, размер %d)", res.StatusCode, res.ContentLength)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(temp, h), io.LimitReader(res.Body, a.size+1))
	if err != nil {
		return err
	}
	if n != a.size || fmt.Sprintf("%x", h.Sum(nil)) != a.sha256 {
		return errors.New("размер или SHA-256 архива ядра не совпадает с выпуском")
	}
	if engine == "mihomo" {
		z, err := gzip.NewReader(io.NewSectionReader(temp, 0, n))
		if err != nil {
			return err
		}
		defer z.Close()
		return write(dir, "b2core", z, 80<<20, 0700)
	}
	if engine != "xray" {
		return errors.New("неизвестное ядро")
	}
	z, err := zip.NewReader(temp, n)
	if err != nil {
		return err
	}
	bin := "xray"
	if arch == "mips" || arch == "mipsle" {
		bin = "xray_softfloat"
	}
	// Extract only the expected root entries, ignoring all archive paths
	// and attributes. The caller publishes this private directory on success.
	names := map[string]string{bin: "b2xcore", "geoip.dat": "geoip.dat", "geosite.dat": "geosite.dat"}
	created := make([]string, 0, len(names))
	defer func() {
		if len(created) != len(names) {
			for _, name := range created {
				os.Remove(filepath.Join(dir, name))
			}
		}
	}()
	for src, name := range names {
		var entry *zip.File
		for _, f := range z.File {
			if f.Name == src {
				if entry != nil || !f.Mode().IsRegular() {
					return fmt.Errorf("неверная запись %s в архиве Xray", src)
				}
				entry = f
			}
		}
		if entry == nil {
			return fmt.Errorf("в архиве Xray отсутствует %s", src)
		}
		r, err := entry.Open()
		if err != nil {
			return err
		}
		mode := os.FileMode(0600)
		if src == bin {
			mode = 0700
		}
		err = write(dir, name, r, 64<<20, mode)
		r.Close()
		if err != nil {
			return err
		}
		created = append(created, name)
	}
	return nil
}

func write(dir, name string, r io.Reader, limit int64, mode os.FileMode) error {
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, limit+1))
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil && (n == 0 || n > limit) {
		err = fmt.Errorf("неверный размер %s", name)
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
