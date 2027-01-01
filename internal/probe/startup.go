package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

// One upper bound from spawning a core through feeding stdin and opening
// the local listener. A shorter caller deadline always wins.
const startupLimit = 15 * time.Second

var (
	ErrCoreSlow      = errors.New("Ядро не успело запуститься за 15 секунд. Проверьте нагрузку и свободную память.")
	ErrCoreHandshake = errors.New("Порт открылся, но локальный прокси не подтвердил готовность. Проверьте версию ядра и занятость порта.")
)

type listenerKind uint8

const (
	tcpListener listenerKind = iota // Xray, followed by its own authenticated check.
	authenticatedHTTP
	mixedListener
	transparentListener
)

// These exchanges never specify an upstream destination or send secrets.
// An OPTIONS challenge proves that the HTTP authentication handler is up.
// For mixed-port only negotiate SOCKS5, without issuing CONNECT. Neither
// response can count as a working node, which still requires HTTPS 204.
func (kind listenerKind) handshake(c net.Conn) bool {
	switch kind {
	case mixedListener:
		if _, err := c.Write([]byte{5, 1, 0}); err != nil {
			return false
		}
		var reply [2]byte
		_, err := io.ReadFull(c, reply[:])
		return err == nil && reply == [2]byte{5, 0}
	case authenticatedHTTP:
		const options = "OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
		if _, err := io.WriteString(c, options); err != nil {
			return false
		}
		var status [len("HTTP/1.1 407 ")]byte
		_, err := io.ReadFull(c, status[:])
		return err == nil && (string(status[:]) == "HTTP/1.1 407 " || string(status[:]) == "HTTP/1.0 407 ")
	}
	return false
}

func (kind listenerKind) check(ctx context.Context, address string) (opened, ready bool) {
	if kind == transparentListener {
		return false, transparentBound(address)
	}
	dialer := net.Dialer{Timeout: 150 * time.Millisecond}
	c, err := dialer.DialContext(ctx, "tcp4", address)
	if err != nil {
		return false, false
	}
	defer c.Close()
	if kind == tcpListener {
		return true, true
	}
	// A stalled listener cannot hold up an explicit stop. Allow a cold
	// handler to reply on the first connection before trying another.
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return true, false
	}
	return true, kind.handshake(c)
}

func (p *process) ready(parent context.Context, address string) error {
	if err := parent.Err(); err != nil {
		return err
	}
	if !p.Alive() {
		return errRejected
	}
	addr, err := netip.ParseAddrPort(address)
	if err != nil || !addr.Addr().Is4() || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return ErrCore
	}
	return p.waitListener(parent, func(ctx context.Context) (bool, bool) {
		return p.listener.check(ctx, address)
	})
}

func (p *process) waitListener(parent context.Context, check func(context.Context) (opened, ready bool)) error {
	deadline := p.startBy
	if deadline.IsZero() {
		deadline = time.Now().Add(startupLimit)
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	delay := 15 * time.Millisecond
	if p.router {
		delay = 45 * time.Millisecond
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	opened := false
	for {
		select {
		case <-ctx.Done():
			if err := parent.Err(); err != nil {
				return err
			}
			if opened {
				return ErrCoreHandshake
			}
			return ErrCoreSlow
		case <-p.done:
			return errRejected
		case <-timer.C:
			up, ok := check(ctx)
			opened = opened || up
			if ok && ctx.Err() == nil && p.Alive() {
				return nil
			}
			delay = min(250*time.Millisecond, delay*2)
			timer.Reset(delay)
		}
	}
}
