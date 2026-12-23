package probe

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const controllerAddress = "127.0.0.1:9090"

var ErrGatewayPort = errors.New("Локальный порт 9090 или 17892 занят. Другие службы оставлены без изменений.")

func gatewayPortsFree() bool {
	addr := "127.0.0.1:" + strconv.Itoa(TrialPort)
	for _, port := range []string{addr, controllerAddress} {
		l, e := net.Listen("tcp4", port)
		if e != nil {
			return false
		}
		l.Close()
	}
	u, e := net.ListenPacket("udp4", addr)
	if e != nil {
		return false
	}
	u.Close()
	return true
}

// Only the final catch-all may fall back to DIRECT. The HTTPS validation
// targets always use the selected VLESS exit and cannot pass through DIRECT.
func configureFallback(cfg map[string]any, addr, target string) string {
	secret := rand.Text()
	cfg["external-controller"] = addr
	cfg["secret"] = secret
	cfg["proxy-groups"] = []map[string]any{
		{"name": "PROXY", "type": "select", "proxies": []string{"selected-vless"}},
		{"name": "AUTO_OUT", "type": "fallback", "lazy": true, "url": target, "interval": 180, "timeout": 3000, "proxies": []string{"PROXY", "DIRECT"}},
	}
	rules := cfg["rules"].([]string)
	rules[len(rules)-1] = "MATCH,AUTO_OUT"
	return secret
}

type GatewaySession interface {
	Session
	Path(context.Context) (string, error)
	Done() <-chan struct{}
}

func (s *localSession) Done() <-chan struct{} { return s.done }
func (s *localSession) Path(ctx context.Context) (string, error) {
	if !s.Alive() || (s.mihomo && s.controllerKey == "") || !s.runner.Gateway || s.runner.LocalOnly {
		return "", ErrCore
	}
	if s.runner.phoneTUN {
		if s.mihomo || !TUNUp() {
			return "", ErrTUN
		}
		return "PROXY", nil
	}
	// Never open a connection to TPROXY itself: verify both local binds.
	addr := "127.0.0.1:" + strconv.Itoa(TrialPort)
	if l, e := net.Listen("tcp4", addr); e == nil {
		l.Close()
		return "", ErrCore
	} else if !errors.Is(e, syscall.EADDRINUSE) {
		return "", ErrCore
	}
	if u, e := net.ListenPacket("udp4", addr); e == nil {
		u.Close()
		return "", ErrCore
	} else if !errors.Is(e, syscall.EADDRINUSE) {
		return "", ErrCore
	}
	if !s.mihomo {
		return "PROXY", nil
	} // Xray has no Clash controller. Check() verifies the pinned outbound over SOCKS.
	return controllerPath(ctx, controllerAddress, s.controllerKey)
}
func controllerPath(ctx context.Context, addr, key string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "GET", "http://"+addr+"/proxies/AUTO_OUT", nil)
	if e != nil {
		return "", ErrCore
	}
	req.Header.Set("Authorization", "Bearer "+key)
	transport := http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}
	defer transport.CloseIdleConnections()
	res, e := transport.RoundTrip(req)
	if e != nil {
		return "", ErrCore
	}
	defer res.Body.Close()
	var group struct{ Now, Type string }
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 16384)).Decode(&group) != nil || !strings.EqualFold(group.Type, "fallback") || (group.Now != "PROXY" && group.Now != "DIRECT") {
		return "", ErrCore
	}
	return group.Now, nil
}
