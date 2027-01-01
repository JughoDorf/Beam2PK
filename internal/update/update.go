// Package update implements an explicit, signed panel-only upgrade on Entware.
// No request parameter, subscription or remote manifest can change the origin.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	base        = "/opt/etc/beam2pk/lab"
	service     = "/opt/etc/init.d/S99beam2pk"
	maintenance = "/tmp/.beam2pk-maintenance"
	maxBinary   = 32 << 20
)

//go:embed replace.sh
var replace string

// Populated by the release build. Development builds are not release tags.
var buildTag string

// A release candidate may accept its matching stable version, but it
// must never turn "latest" into a downgrade to a previous release line.
// The build supplies the minimum stable tag separately from buildTag.
var candidateFloor string

func verifierFloor() string {
	if buildTag != "" {
		return buildTag
	}
	return candidateFloor
}

func InstallerEnabled() bool {
	_, err := parseSource([]byte(releaseRepo + " " + releaseKey))
	return err == nil && versionPattern.MatchString(verifierFloor())
}

var (
	errDisabled    = errors.New("Подписанные обновления не настроены для этой установки.")
	errSource      = errors.New("Не удалось получить релиз из доверенного репозитория.")
	errSignature   = errors.New("Подпись, версия или контрольная сумма релиза не прошли проверку.")
	errSame        = errors.New("Эта версия уже установлена.")
	errBackup      = errors.New("Не удалось сохранить резервную копию. Проверьте место на накопителе и повторите через минуту.")
	errPending     = errors.New("Сохранено восстановление VPN. Выключите VPN или отмените повторы перед обновлением.")
	errMaintenance = errors.New("Панель уже обслуживается. Дождитесь окончания обновления и проверьте состояние службы.")
	errDisk        = errors.New("Не удалось подготовить обновление. Текущая версия сохранена.")
	repoPattern    = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$")
	versionPattern = regexp.MustCompile("^v(0|[1-9][0-9]{0,7})[.](0|[1-9][0-9]{0,7})[.](0|[1-9][0-9]{0,7})$")
)

type source struct {
	repo string
	key  ed25519.PublicKey
}

func parseSource(raw []byte) (source, error) {
	fields := strings.Fields(string(raw))
	if len(fields) != 2 || !repoPattern.MatchString(fields[0]) {
		return source{}, errDisabled
	}
	der, e := base64.StdEncoding.DecodeString(fields[1])
	if e != nil {
		return source{}, errDisabled
	}
	k, e := x509.ParsePKIXPublicKey(der)
	key, ok := k.(ed25519.PublicKey)
	if e != nil || !ok {
		return source{}, errDisabled
	}
	return source{fields[0], key}, nil
}

func trusted() (source, error) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 || !versionPattern.MatchString(verifierFloor()) {
		return source{}, errDisabled
	}
	switch runtime.GOARCH {
	case "arm", "arm64", "mips", "mipsle":
	default:
		return source{}, errDisabled
	}
	// Linux can expose the physical USB path behind /opt in /proc/self/exe.
	// Check the running inode against our fixed install path instead.
	const exe = base + "/beam2pk"
	running, e := os.Stat("/proc/self/exe")
	if e != nil {
		return source{}, errDisabled
	}
	for _, p := range []string{exe, service, base + "/start-lab.sh", base + "/update.conf"} {
		fi, e := os.Lstat(p)
		if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || !rootOwned(fi) {
			return source{}, errDisabled
		}
		if p == exe && !os.SameFile(fi, running) {
			return source{}, errDisabled
		}
		if p == base+"/update.conf" && (fi.Size() > 512 || fi.Mode().Perm() != 0600) {
			return source{}, errDisabled
		}
	}
	b, e := os.ReadFile(base + "/update.conf")
	if e != nil {
		return source{}, errDisabled
	}
	return parseSource(b)
}

func Available() bool { _, e := trusted(); return e == nil }

// Check only on mutations. The installer uses this short-lived gate while
// committing or rolling back. Reads and emergency stop remain available.
func MaintenanceActive() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	_, err := os.Lstat(maintenance)
	return !os.IsNotExist(err)
}

func checkIdle(dir string) error {
	if _, err := os.Lstat(filepath.Join(dir, "vpn-resume.json")); err == nil {
		return errPending
	} else if !os.IsNotExist(err) {
		return errDisk
	}
	return nil
}

func allowed(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return false
	}
	switch u.Host {
	case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return true
	}
	return false
}

func download(ctx context.Context, client *http.Client, uri string) (io.ReadCloser, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", uri, nil)
	if e != nil || !allowed(req.URL) {
		return nil, errSource
	}
	resp, e := client.Do(req)
	if e != nil {
		return nil, errSource
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, errSource
	}
	return resp.Body, nil
}

func small(ctx context.Context, c *http.Client, uri string, limit int64) ([]byte, error) {
	r, e := download(ctx, c, uri)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	data, e := io.ReadAll(io.LimitReader(r, limit+1))
	if e != nil || int64(len(data)) > limit {
		return nil, errSource
	}
	return data, nil
}

func newer(tag, current string) bool {
	a, b := versionPattern.FindStringSubmatch(tag), versionPattern.FindStringSubmatch(current)
	if len(a) == 0 {
		return false
	}
	if current == "" {
		return true
	}
	if len(b) == 0 {
		return false
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return false
}

// Only the tag and digest come from the signed manifest. The filename is
// fixed by the architecture of this running executable.
func verify(src source, manifest, sig []byte, name, current string) (string, string, error) {
	if len(src.key) != ed25519.PublicKeySize || !ed25519.Verify(src.key, manifest, sig) {
		return "", "", errSignature
	}
	lines := strings.Split(strings.TrimSpace(string(manifest)), "\n")
	header := strings.Fields(lines[0])
	if len(header) != 4 || header[0] != "#" || header[1] != "Beam2PK" || header[2] != src.repo || !versionPattern.MatchString(header[3]) {
		return "", "", errSignature
	}
	tag := header[3]
	if current == tag {
		return "", "", errSame
	}
	if !newer(tag, current) {
		return "", "", errSignature
	}
	var digest string
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return "", "", errSignature
		}
		if fields[1] != name {
			continue
		}
		d, e := hex.DecodeString(fields[0])
		if digest != "" || e != nil || len(d) != sha256.Size {
			return "", "", errSignature
		}
		digest = hex.EncodeToString(d)
	}
	if digest == "" {
		return "", "", errSignature
	}
	return tag, digest, nil
}

func stage(dir string, body io.Reader, digest string) (name string, err error) {
	f, e := os.CreateTemp(dir, ".upgrade-")
	if e != nil {
		return "", errDisk
	}
	path := f.Name()
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(path)
		}
	}()
	h := sha256.New()
	size, e := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, maxBinary+1))
	if e != nil {
		return "", errDisk
	}
	if size == 0 || size > maxBinary || hex.EncodeToString(h.Sum(nil)) != digest {
		return "", errSignature
	}
	if f.Chmod(0700) != nil || f.Sync() != nil || f.Close() != nil {
		return "", errDisk
	}
	return path, nil
}

func releaseClient() *http.Client {
	tr := &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 32768, TLSHandshakeTimeout: 6 * time.Second, ResponseHeaderTimeout: 10 * time.Second}
	c := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || !allowed(req.URL) {
			return errSource
		}
		return nil
	}}
	return c
}

// Bound at build time for stable packages. Never take a trust key from
// the downloaded metadata or from a subscription.
var releaseRepo, releaseKey string

func LatestRelease(floor string) (string, error) {
	src, e := parseSource([]byte(releaseRepo + " " + releaseKey))
	current := verifierFloor()
	if e != nil || !versionPattern.MatchString(floor) || !versionPattern.MatchString(current) {
		return "", errDisabled
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	c := releaseClient()
	defer c.CloseIdleConnections()
	root := "https://github.com/" + src.repo + "/releases/latest/download/"
	manifest, e := small(ctx, c, root+"checksums.txt", 32768)
	if e != nil {
		return "", e
	}
	sig, e := small(ctx, c, root+"checksums.sig", ed25519.SignatureSize)
	if e != nil {
		return "", e
	}
	return installerTarget(src, manifest, sig, runtime.GOARCH, floor, current)
}

func panelTarget(src source, manifest, sig []byte, name string) (string, string, error) {
	floor := verifierFloor()
	if !versionPattern.MatchString(floor) {
		return "", "", errDisabled
	}
	tag, digest, err := verify(src, manifest, sig, name, buildTag)
	if err != nil {
		return "", "", err
	}
	if newer(floor, tag) {
		return "", "", errors.New("Стабильный выпуск для этой версии ещё не опубликован. Текущая панель сохранена.")
	}
	return tag, digest, nil
}

func installerTarget(src source, manifest, sig []byte, arch, floor, current string) (string, error) {
	name := "beam2pk-linux-" + arch
	tag, archive, e := verify(src, manifest, sig, name+".tar.gz", "")
	if e != nil || !versionPattern.MatchString(floor) || !versionPattern.MatchString(current) || newer(floor, tag) || newer(current, tag) {
		return "", errSignature
	}
	_, binary, e := verify(src, manifest, sig, name, "")
	if e != nil {
		return "", e
	}
	return strings.Join([]string{src.repo, tag, archive, binary}, " "), nil
}

func helper(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/opt/bin/sh", append([]string{"-c", strings.ReplaceAll(replace, "\r\n", "\n"), "beam2pk-update"}, args...)...)
	cmd.Dir = base
	cmd.Env = []string{"PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin", "HOME=/opt/root", "TMPDIR=/tmp", "LC_ALL=C"}
	return cmd
}

// Apply must run under the action lock while no trial, VPN or retry is active.
// Success hands the restart to a short-lived independent process. The HTTP
// handler must reject new operations until the panel restarts.
func Apply(parent context.Context) (string, error) {
	return ApplyWithFailure(parent, nil)
}

// If the helper aborts before stopping the old process, notify that
// process so it can accept commands again. Never retry an update here.
func ApplyWithFailure(parent context.Context, failed func()) (string, error) {
	src, e := trusted()
	if e != nil {
		return "", e
	}
	if MaintenanceActive() {
		return "", errMaintenance
	}
	if e := checkIdle(base + "/data"); e != nil {
		return "", e
	}
	ctx, cancel := context.WithTimeout(parent, 75*time.Second)
	defer cancel()
	c := releaseClient()
	defer c.CloseIdleConnections()
	root := "https://github.com/" + src.repo + "/releases/"
	name := "beam2pk-linux-" + runtime.GOARCH
	manifest, e := small(ctx, c, root+"latest/download/checksums.txt", 32768)
	if e != nil {
		return "", e
	}
	sig, e := small(ctx, c, root+"latest/download/checksums.sig", ed25519.SignatureSize)
	if e != nil {
		return "", e
	}
	tag, digest, e := panelTarget(src, manifest, sig, name)
	if e != nil {
		return "", e
	}
	old, e := os.Open(base + "/beam2pk")
	if e != nil {
		return "", errDisk
	}
	h := sha256.New()
	_, e = io.Copy(h, old)
	old.Close()
	if e != nil {
		return "", errDisk
	}
	if hex.EncodeToString(h.Sum(nil)) == digest {
		return "", errSame
	}
	// Fail before touching the backup or starting an independent helper
	// if the service has entered a wait while the release was fetched.
	if e := checkIdle(base + "/data"); e != nil {
		return "", e
	}
	bak, e := helper(ctx, "backup").Output()
	backup := strings.TrimSpace(string(bak))
	if e != nil || !regexp.MustCompile("^/opt/root/backup-beam2pk-[0-9]{8}-[0-9]{4}$").MatchString(backup) {
		return "", errBackup
	}
	body, e := download(ctx, c, root+"download/"+tag+"/"+name)
	if e != nil {
		return "", e
	}
	defer body.Close()
	path, e := stage(base, body, digest)
	if e != nil {
		return "", e
	}
	done := false
	defer func() {
		if !done {
			os.Remove(path)
		}
	}()
	if ctx.Err() != nil {
		return "", errDisk
	}
	// No request context inheritance after a successful handoff.
	cmd := helper(context.Background(), "apply", filepath.Base(path), backup, digest)
	if cmd.Start() != nil {
		return "", errDisk
	}
	done = true
	go func() {
		if cmd.Wait() != nil && failed != nil {
			failed()
		}
	}()
	return fmt.Sprintf("Релиз %s проверен. После перезапуска войдите заново и проверьте версию. При ошибке запуска панель попробует вернуть прежнюю программу. Резервная копия %s.", tag, backup), nil
}
