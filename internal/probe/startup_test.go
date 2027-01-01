package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestLocalStartupHandshake(t *testing.T) {
	const options = "OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
	for _, tc := range []struct {
		name           string
		kind           listenerKind
		want, response string
		ready          bool
	}{
		{"batch", authenticatedHTTP, options, "HTTP/1.1 407 ", true},
		{"other HTTP service", authenticatedHTTP, options, "HTTP/1.1 204 ", false},
		{"short reply", authenticatedHTTP, options, "HTTP/1.1 40", false},
		{"mixed", mixedListener, "\x05\x01\x00", "\x05\x00", true},
		{"mixed requiring auth", mixedListener, "\x05\x01\x00", "\x05\x02", false},
		{"wrong protocol", mixedListener, "\x05\x01\x00", "HT", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			server.SetDeadline(time.Now().Add(2 * time.Second))
			result := make(chan bool, 1)
			go func() { result <- tc.kind.handshake(client) }()
			buf := make([]byte, len(tc.want))
			if _, err := io.ReadFull(server, buf); err != nil || string(buf) != tc.want {
				t.Fatal("unexpected startup request", err)
			}
			if _, err := io.WriteString(server, tc.response); err != nil {
				t.Fatal(err)
			}
			server.Close()
			if <-result != tc.ready {
				t.Fatal("incorrect readiness")
			}
		})
	}
}

func TestLocalStartupWaitsForHandler(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	p := &process{listener: mixedListener, done: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- p.ready(ctx, ln.Addr().String()) }()
	for attempt := 0; attempt < 2; attempt++ {
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		var greeting [3]byte
		if _, err := io.ReadFull(c, greeting[:]); err != nil || greeting != [3]byte{5, 1, 0} {
			c.Close()
			t.Fatal("no SOCKS greeting", err)
		}
		if attempt == 0 {
			// A recently bound socket can close before the handler is ready.
			c.Close()
			continue
		}
		select {
		case <-result:
			c.Close()
			t.Fatal("accepted a port without a reply")
		default:
		}
		_, err = c.Write([]byte{5, 0})
		c.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

func TestLocalStartupCancellationAndDeadlines(t *testing.T) {
	p := &process{listener: mixedListener, done: make(chan struct{})}
	if err := p.ready(t.Context(), "192.0.2.1:8080"); err != ErrCore {
		t.Fatal("non-local startup check")
	}
	p.startBy = time.Now().Add(-time.Second)
	if err := p.ready(t.Context(), "127.0.0.1:1"); err != ErrCoreSlow {
		t.Fatal(err)
	}
	for _, cancelEarly := range []bool{false, true} {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
		ctx, cancel := context.WithCancel(t.Context())
		p.startBy = time.Now().Add(500 * time.Millisecond)
		if cancelEarly {
			p.startBy = time.Now().Add(10 * time.Second)
		}
		result := make(chan error, 1)
		go func() { result <- p.ready(ctx, ln.Addr().String()) }()
		c, err := ln.Accept()
		ln.Close()
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		var greeting [3]byte
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(c, greeting[:]); err != nil {
			c.Close()
			cancel()
			t.Fatal(err)
		}
		if cancelEarly {
			cancel()
		}
		err = <-result
		c.Close()
		cancel()
		if cancelEarly && !errors.Is(err, context.Canceled) || !cancelEarly && err != ErrCoreHandshake {
			t.Fatal("wrong reason for stopping a silent listener", err)
		}
	}
}

func TestCoreStartupBlockedInput(t *testing.T) {
	// This child deliberately never reads stdin. The parent's deadline
	// must terminate it even though the session would otherwise be durable.
	if os.Getenv("BEAM2PK_TEST_STALLED_STDIN") == "yes" {
		time.Sleep(15 * time.Second)
		return
	}
	t.Setenv("BEAM2PK_TEST_STALLED_STDIN", "yes")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 750*time.Millisecond)
	defer cancel()
	start := time.Now()
	p, err := runProcess(ctx, context.Background(), dir, exe, []string{"-test.run=^TestCoreStartupBlockedInput$"}, make([]byte, 1<<20), 0, nil, "")
	if p != nil {
		p.Stop()
		t.Fatal("blocked child unexpectedly ready")
	}
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatal("startup cancellation lost during stdin write", err, time.Since(start))
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("startup files left behind", err)
	}
}
