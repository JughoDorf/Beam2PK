package keenetic

import (
	"context"
	"encoding/json"
	"errors"
	"net"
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
	shareDev  = "b2wg0"
	sharePort = 51828
	sharePeer = "10.214.84.2"
	shareCIDR = sharePeer + "/32"
	shareGW   = "10.214.84.1"
	shareWAN  = "ppp0"
	shareKey  = "share-server.key"
	peerFile  = "peers.json"
)

var (
	ErrShare    = errors.New("Вход WireGuard недоступен. Проверьте интерфейс, порт и настройки сервера.")
	ErrTaken    = errors.New("Конфигурация уже выдана. Для замены сначала отзовите доступ.")
	ErrEndpoint = errors.New("Укажите публичный IPv4 или прямое DNS-имя без схемы и порта.")
)

type ShareStatus struct {
	Enabled       bool   `json:"enabled"`
	Ready         bool   `json:"ready"`
	Endpoint      string `json:"endpoint"`
	Port          uint16 `json:"port"`
	Address       string `json:"address"`
	Active        bool   `json:"active"`
	Connected     bool   `json:"connected"`
	LastHandshake int64  `json:"lastHandshake"`
	ViaVPN        bool   `json:"viaVPN"`
	Message       string `json:"message"`
}
type sharePeerRecord struct {
	Public   string `json:"public"`
	Endpoint string `json:"endpoint"`
}
type Sharing struct {
	linkUp  func() bool
	mu      sync.Mutex
	dir     string
	server  string
	command func(string) (string, error)
}

func shareCommand(line string) (string, error) {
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
func shareFlag(dir string) bool {
	path := filepath.Join(dir, "share-wan")
	if !sharePermission(path) {
		return false
	}
	b, e := os.ReadFile(path)
	return e == nil && string(b) == shareWAN+"\n"
}
func shareWANAddr() string {
	n, e := net.InterfaceByName(shareWAN)
	if e != nil {
		return ""
	}
	list, _ := n.Addrs()
	for _, v := range list {
		p, e := netip.ParsePrefix(v.String())
		if e == nil && p.Addr().Is4() && wg.ValidEndpoint(p.Addr().String()) {
			return p.Addr().String()
		}
	}
	return ""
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
	out.Active = p.Public != ""
	out.Endpoint = p.Endpoint
	current := shareWANAddr()
	if !out.Active {
		out.Endpoint = current
	}
	if e != nil || !s.owned() || !s.matches(p) || !s.rulesPresent() || !s.linkUp() {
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
	if !s.owned() || !s.matches(p) || !s.rulesPresent() || !s.linkUp() {
		return nil, ErrShare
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
	if runtime.GOOS != "linux" || os.Geteuid() != 0 || !shareFlag(dir) || !filepath.IsAbs(dir) || strings.ContainsAny(dir, " \t\n\r") {
		return nil, ErrShare
	}
	return &Sharing{dir: dir, command: shareCommand, linkUp: shareLinkUp}, nil
}
