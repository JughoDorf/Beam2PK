package keenetic

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"beam2pk/internal/wg"
)

// A separately provisioned kernel interface. Do not adopt a pre-existing
// WireGuard interface, NDM service or unrelated peer.
const (
	shareDev       = "b2wg0"
	sharePort      = 51828
	sharePeer      = "10.214.84.2"
	shareCIDR      = sharePeer + "/32"
	shareGW        = "10.214.84.1"
	legacyShareWAN = "ppp0" // migration of the old opt-in and its existing rules only
	shareKey       = "share-server.key"
	peerFile       = "peers.json"
)

var (
	errNoShareRule   = errors.New("правило WireGuard отсутствует")
	errCheckShareNAT = errors.New("нужна сверка правила WireGuard с таблицей NAT")
	ErrShare         = errors.New("Вход WireGuard недоступен. Проверьте интерфейс, порт и настройки сервера.")
	ErrTaken         = errors.New("Конфигурация уже выдана. Для замены сначала отзовите доступ.")
	ErrEndpoint      = errors.New("Укажите публичный IPv4 или прямое DNS-имя без схемы и порта.")
)

type ShareStatus struct {
	WAN           string `json:"wan,omitempty"`
	Guarded       bool   `json:"guarded,omitempty"`
	Enabled       bool   `json:"enabled"`
	Ready         bool   `json:"ready"`
	Endpoint      string `json:"endpoint"`
	Port          uint16 `json:"port"`
	Address       string `json:"address"`
	Active        bool   `json:"active"`
	Connected     bool   `json:"connected"`
	LastHandshake int64  `json:"lastHandshake"`
	ViaVPN        bool   `json:"viaVPN"`
	PathUnknown   bool   `json:"pathUnknown,omitempty"`
	Message       string `json:"message"`
}
type sharePeerRecord struct {
	Public   string `json:"public"`
	Endpoint string `json:"endpoint"`
}
type Sharing struct {
	discover func() (shareUplink, error)
	binding  string
	legacy   bool
	linkUp   func() bool
	mu       sync.Mutex
	dir      string
	server   string
	command  func(string) (string, error)
}

func shareCommand(line string) (string, error) {
	if strings.HasPrefix(line, "iptables -t ") && strings.Contains(line, " -C ") {
		return executeOperation(context.Background(), line, true)
	}
	if !strings.HasPrefix(line, "wg ") {
		return execute(line)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	b, e := exec.CommandContext(ctx, "/opt/bin/wg", strings.Fields(line)[1:]...).Output()
	if e != nil {
		return "", ErrShare
	}
	return strings.TrimSpace(string(b)), nil
}
func sharePermission(path string) bool {
	st, e := os.Lstat(path)
	return e == nil && st.Mode().IsRegular() && (runtime.GOOS == "windows" || st.Mode().Perm()&0077 == 0)
}
func shareFlag(dir string) (legacy, enabled bool) {
	path := filepath.Join(dir, "share-wan")
	if !sharePermission(path) {
		return false, false
	}
	b, e := readShareLine(path)
	if e != nil {
		return false, false
	}
	return b == legacyShareWAN, b == legacyShareWAN || b == "auto"
}
func (s *Sharing) readPeer() (sharePeerRecord, error) {
	var p sharePeerRecord
	path := filepath.Join(s.dir, peerFile)
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		return p, nil
	}
	if !sharePermission(path) {
		return p, ErrShare
	}
	b, e := os.ReadFile(path)
	if e != nil || len(b) > 1024 || json.Unmarshal(b, &p) != nil || !wg.ValidPublic(p.Public) || !wg.ValidEndpoint(p.Endpoint) {
		return sharePeerRecord{}, ErrShare
	}
	return p, nil
}
func (s *Sharing) savePeer(p sharePeerRecord) error {
	f, e := os.CreateTemp(s.dir, ".wg-peer-*")
	if e != nil {
		return ErrShare
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(p)
	if e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil {
		return ErrShare
	}
	path := filepath.Join(s.dir, peerFile)
	if _, e = os.Lstat(path); !os.IsNotExist(e) {
		return ErrTaken
	}
	if os.Rename(f.Name(), path) != nil {
		return ErrShare
	}
	return nil
}
func (s *Sharing) key(create bool) error {
	path := filepath.Join(s.dir, shareKey)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if _, e := os.Lstat(path); os.IsNotExist(e) && create {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return ErrShare
		}
		cmd := exec.CommandContext(ctx, "/opt/bin/wg", "genkey")
		cmd.Stdout = f
		e = cmd.Run()
		if e == nil {
			e = f.Sync()
		}
		if f.Close() != nil || e != nil {
			os.Remove(path)
			return ErrShare
		}
	}
	if !sharePermission(path) {
		return ErrShare
	}
	f, e := os.Open(path)
	if e != nil {
		return ErrShare
	}
	defer f.Close()
	cmd := exec.CommandContext(ctx, "/opt/bin/wg", "pubkey")
	cmd.Stdin = f
	b, e := cmd.Output()
	s.server = strings.TrimSpace(string(b))
	if e != nil || !wg.ValidPublic(s.server) {
		return ErrShare
	}
	return nil
}
func (s *Sharing) owned() bool {
	k, e := s.command("wg show " + shareDev + " public-key")
	if e != nil || k != s.server || !wg.ValidPublic(k) {
		return false
	}
	port, e := s.command("wg show " + shareDev + " listen-port")
	return e == nil && port == strconv.Itoa(sharePort)
}
func (s *Sharing) matches(p sharePeerRecord) bool {
	allowed, e := s.command("wg show " + shareDev + " allowed-ips")
	if e != nil {
		return false
	}
	if p.Public == "" {
		return allowed == ""
	}
	v := strings.Fields(allowed)
	return len(v) == 2 && v[0] == p.Public && v[1] == shareCIDR
}
func (s *Sharing) bind(p sharePeerRecord) error {
	if _, e := s.command("wg set " + shareDev + " peer " + p.Public + " allowed-ips " + shareCIDR); e != nil || !s.matches(p) {
		return ErrShare
	}
	return nil
}
func (s *Sharing) Status(tun bool) ShareStatus {
	out := ShareStatus{Enabled: s != nil, Port: sharePort, Address: shareCIDR}
	if s == nil {
		out.Message = "Раздача на этом роутере не настроена."
		return out
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, e := s.readPeer()
	out.Guarded = s.Guarded()
	out.Active = p.Public != ""
	out.Endpoint = p.Endpoint
	up, err := s.currentWAN()
	if err != nil {
		out.Message, out.PathUnknown = err.Error(), true
		return out
	}
	out.WAN = up.name
	current := up.public
	if !out.Active {
		out.Endpoint = current
		if current == "" {
			out.Message = "Публичный IPv4 не определён. За NAT потребуется доступный извне адрес и проброс UDP у провайдера или на вышестоящем роутере."
		}
	}
	if e != nil || !s.owned() || !s.matches(p) || !s.rulesPresent(up.name) || !s.linkUp() {
		out.Message = ErrShare.Error()
		return out
	}
	out.Ready = true
	if out.Active {
		h, err := s.command("wg show " + shareDev + " latest-handshakes")
		v := strings.Fields(h)
		if err == nil && len(v) == 2 && v[0] == p.Public {
			ts, _ := strconv.ParseInt(v[1], 10, 64)
			age := time.Now().Unix() - ts
			out.LastHandshake = ts
			out.Connected = ts > 0 && age >= 0 && age < 180
		}
		if a, err := netip.ParseAddr(p.Endpoint); err == nil && a.String() != current {
			out.Message = "Внешний IP изменился или недоступен. Проверьте адрес сервера в клиенте WireGuard."
		}
	}
	out.ViaVPN = tun && s.tunActive()
	if check, e := s.currentWAN(); e != nil || check != up {
		out.Ready, out.Connected, out.ViaVPN, out.PathUnknown = false, false, false, true
		out.WAN, out.Message = "", errChangedWAN.Error()
	}
	return out
}
func (s *Sharing) Create(endpoint string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !wg.ValidEndpoint(endpoint) {
		return nil, ErrEndpoint
	}
	p, e := s.readPeer()
	if e != nil {
		return nil, e
	}
	if p.Public != "" {
		return nil, ErrTaken
	}
	up, e := s.currentWAN()
	if e != nil {
		return nil, e
	}
	if !s.owned() || !s.matches(p) || !s.rulesPresent(up.name) || !s.linkUp() {
		return nil, ErrShare
	}
	if check, e := s.currentWAN(); e != nil || check != up {
		return nil, errChangedWAN
	}
	pub, cfg, e := wg.Issue(s.server, endpoint, sharePort, netip.MustParseAddr(sharePeer), netip.MustParseAddr(shareGW))
	if e != nil {
		return nil, ErrShare
	}
	p = sharePeerRecord{Public: pub, Endpoint: endpoint}
	if e = s.savePeer(p); e != nil {
		clear(cfg)
		return nil, e
	}
	if e = s.bind(p); e != nil {
		clear(cfg)
		if _, err := s.command("wg set " + shareDev + " peer " + p.Public + " remove"); err == nil && s.matches(sharePeerRecord{}) {
			os.Remove(filepath.Join(s.dir, peerFile))
		}
		return nil, e
	}
	return cfg, nil
}
func (s *Sharing) Revoke() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, e := s.readPeer()
	if e != nil || p.Public == "" || !s.owned() {
		return ErrShare
	}
	if !s.matches(sharePeerRecord{}) {
		if !s.matches(p) {
			return ErrShare
		}
		if _, e = s.command("wg set " + shareDev + " peer " + p.Public + " remove"); e != nil || !s.matches(sharePeerRecord{}) {
			return ErrShare
		}
	}
	if os.Remove(filepath.Join(s.dir, peerFile)) != nil {
		return ErrShare
	}
	return nil
}
func openSharing(dir string) (*Sharing, error) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 || !filepath.IsAbs(dir) || strings.ContainsAny(dir, " \t\n\r") {
		return nil, ErrShare
	}
	legacy, enabled := shareFlag(dir)
	if !enabled {
		return nil, ErrShare
	}
	binding, err := shareRuntimeFile()
	if err != nil {
		return nil, ErrShare
	}
	s := &Sharing{dir: dir, command: shareCommand, linkUp: shareLinkUp, legacy: legacy, binding: binding}
	s.discover = func() (shareUplink, error) { return detectShareWAN(s.command) }
	return s, nil
}
