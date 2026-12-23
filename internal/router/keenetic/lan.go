package keenetic

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
)

const homeBridge = "br0"

// Return the actual address, not just the subnet. Reject ambiguous networks.
func HomeIPv4() (netip.Prefix, error) {
	iface, e := net.InterfaceByName(homeBridge)
	if e != nil || iface.Flags&net.FlagUp == 0 {
		return netip.Prefix{}, ErrConflict
	}
	list, e := iface.Addrs()
	if e != nil {
		return netip.Prefix{}, ErrConflict
	}
	var home netip.Prefix
	for _, a := range list {
		p, e := netip.ParsePrefix(a.String())
		if e != nil || !p.Addr().Is4() || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		if !p.Addr().IsPrivate() || p.Bits() < 16 || p.Bits() > 30 || home.IsValid() {
			return netip.Prefix{}, ErrConflict
		}
		home = p
	}
	if !home.IsValid() {
		return netip.Prefix{}, ErrConflict
	}
	return home, nil
}

func HomeClient(home netip.Prefix, addr netip.Addr) bool {
	if !home.IsValid() || !home.Addr().Is4() || !home.Addr().IsPrivate() || home.Bits() < 16 || home.Bits() > 30 || !home.Contains(addr) || addr == home.Addr() || addr == home.Masked().Addr() {
		return false
	}
	return home.Contains(addr.Next())
}

// Reject non-home clients before doing a TLS handshake. There is deliberately
// no fallback to all interfaces, even if bind-to-device is unavailable.
func ListenHome(home netip.Prefix, port uint16) (net.Listener, error) {
	actual, err := HomeIPv4()
	if err != nil || actual != home || port < 1024 {
		return nil, ErrConflict
	}
	cfg := net.ListenConfig{Control: bindHome}
	l, err := cfg.Listen(context.Background(), "tcp4", netip.AddrPortFrom(home.Addr(), port).String())
	if err != nil {
		return nil, err
	}
	return &homeListener{Listener: l, home: home, slots: make(chan struct{}, 12)}, nil
}

type homeListener struct {
	net.Listener
	home  netip.Prefix
	slots chan struct{}
}
type limitedConn struct {
	firstRead bool
	net.Conn
	once  sync.Once
	slots chan struct{}
}

// A browser may try HTTP when the user types just the address. Respond to
// plaintext navigation with a fixed HTTPS location from the bound socket,
// never using a supplied Host/path. Never serve a form, API or cookie here.
// Read runs under the TLS server's per-connection handshake deadline.
func (c *limitedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if !c.firstRead && n > 0 {
		c.firstRead = true
		if bytes.HasPrefix(p[:n], []byte("GET /")) || bytes.HasPrefix(p[:n], []byte("HEAD /")) {
			io.WriteString(c.Conn, "HTTP/1.1 308 Permanent Redirect\r\nLocation: https://"+c.LocalAddr().String()+"/\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return 0, io.EOF
		}
	}
	return n, err
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { <-c.slots })
	return err
}
func (l *homeListener) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		remote, ok := c.RemoteAddr().(*net.TCPAddr)
		if !ok || !HomeClient(l.home, remote.AddrPort().Addr().Unmap()) {
			c.Close()
			continue
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: c, slots: l.slots}, nil
		default:
			c.Close()
		}
	}
}
