package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"time"
)

const UDPBudget = 4 * time.Second
const stunCookie = 0x2112a442

var (
	ErrUDPRelay = errors.New("Не удалось подтвердить локальные порты UDP этого ядра. Настройки VPN не менялись.")
	ErrUDPPath  = errors.New("Маршрут через выбранный сервер не подтверждён. Результат UDP не сохранён.")
	ErrUDPRead  = errors.New("Не удалось завершить локальный замер UDP. Обновите сводку.")
)

type UDPSiteResult struct {
	Site string `json:"site"`
	Sent int    `json:"sent"`
	MS   []int  `json:"ms"`
}

type UDPReport struct {
	At      int64          `json:"at"`
	Primary UDPSiteResult  `json:"primary"`
	Backup  *UDPSiteResult `json:"backup,omitempty"`
}

func (s *localSession) UDPAvailable() bool {
	return s != nil && s.process != nil && s.router && s.runner.Gateway && !s.runner.LocalOnly &&
		!s.via && s.udp[0] >= 1024 && s.udp[1] >= 1024 && s.udp[0] != s.udp[1] && s.Alive()
}

// STUN Binding success with a complete XOR-MAPPED-ADDRESS. Validate the
// address family and attribute framing, but never decode or store the IP.
func stunReply(b []byte) (id [12]byte, ok bool) {
	if len(b) < 20 || len(b) > 1024 || len(b)%4 != 0 || binary.BigEndian.Uint16(b) != 0x0101 ||
		int(binary.BigEndian.Uint16(b[2:])) != len(b)-20 || binary.BigEndian.Uint32(b[4:]) != stunCookie {
		return id, false
	}
	copy(id[:], b[8:20])
	for rest := b[20:]; len(rest) > 0; {
		if len(rest) < 4 {
			return id, false
		}
		kind := binary.BigEndian.Uint16(rest)
		size := int(binary.BigEndian.Uint16(rest[2:]))
		padded := (size + 3) &^ 3
		rest = rest[4:]
		if padded > len(rest) {
			return id, false
		}
		if kind == 0x0020 {
			if ok || size < 4 || rest[0] != 0 || binary.BigEndian.Uint16(rest[2:]) == stunCookie>>16 {
				return id, false
			}
			ok = rest[1] == 1 && size == 8 || rest[1] == 2 && size == 20
			if !ok {
				return id, false
			}
		}
		rest = rest[padded:]
	}
	return id, ok
}

// The only destination from this process is a verified loopback relay.
// A single connected socket per site rejects packets from any other peer.
func (s *localSession) udpSeries(ctx context.Context, site, count int, until time.Time) (UDPSiteResult, error) {
	out := UDPSiteResult{Site: udpSites[site].label, MS: make([]int, 0, count)}
	if ctx.Err() != nil || !s.UDPAvailable() || !time.Now().Before(until) {
		return out, ErrUDPPath
	}
	c, err := net.DialUDP("udp4", udpLocal(0), udpLocal(s.udp[site]))
	if err != nil {
		return out, ErrUDPRelay
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if c.SetWriteDeadline(until) != nil {
		return out, ErrUDPRead
	}
	var sent [3]struct {
		id [12]byte
		at time.Time
	}
	var buf [1025]byte
	var request [20]byte
	binary.BigEndian.PutUint16(request[:], 1)
	binary.BigEndian.PutUint32(request[4:], stunCookie)
	next := time.Now()
	for reads := 0; reads < 16 && len(out.MS) < count; {
		now := time.Now()
		if ctx.Err() != nil || !s.Alive() {
			return out, ErrUDPPath
		}
		if !now.Before(until) {
			break
		}
		if out.Sent < count && !now.Before(next) {
			p := &sent[out.Sent]
			if _, err := rand.Read(p.id[:]); err != nil {
				return out, ErrUDPRead
			}
			copy(request[8:], p.id[:])
			p.at = time.Now()
			if _, err := c.Write(request[:]); err != nil {
				return out, ErrUDPRead
			}
			out.Sent++
			next = p.at.Add(250 * time.Millisecond)
		}
		wake := until
		if out.Sent < count && next.Before(until) {
			wake = next
		}
		if c.SetReadDeadline(wake) != nil {
			return out, ErrUDPRead
		}
		n, err := c.Read(buf[:])
		if err != nil {
			if e, ok := err.(net.Error); ok && e.Timeout() {
				continue
			}
			return out, ErrUDPRead
		}
		reads++
		at := time.Now()
		id, valid := stunReply(buf[:n])
		if !valid || !at.Before(until) {
			continue
		}
		for i := 0; i < out.Sent; i++ {
			p := &sent[i]
			if p.id == id && !p.at.IsZero() {
				out.MS = append(out.MS, max(1, int(at.Sub(p.at).Milliseconds())))
				p.at = time.Time{} // Ignore duplicate replies.
				break
			}
		}
	}
	if out.Sent != count {
		return out, ErrUDPRead
	}
	return out, nil
}

// This method is deliberately separate from CheckHealth. A failed manual
// measurement cannot renew a lease, count a failure or change the exit.
func (s *localSession) CheckUDP(parent context.Context) (UDPReport, error) {
	ctx, cancel := context.WithTimeout(parent, UDPBudget)
	defer cancel()
	if !s.ownsRelays(ctx) {
		return UDPReport{}, ErrUDPRelay
	}
	pathOK := func() bool {
		c, done := context.WithTimeout(ctx, 450*time.Millisecond)
		defer done()
		path, err := s.Path(c)
		return err == nil && path == "PROXY" && c.Err() == nil && s.Alive()
	}
	if !pathOK() {
		return UDPReport{}, ErrUDPPath
	}
	end, _ := ctx.Deadline()
	end = end.Add(-500 * time.Millisecond)
	primary, err := s.udpSeries(ctx, 0, 3, minTime(end, time.Now().Add(2*time.Second)))
	if err != nil {
		return UDPReport{}, err
	}
	report := UDPReport{Primary: primary}
	if !pathOK() {
		return UDPReport{}, ErrUDPPath
	}
	if len(primary.MS) == 0 && time.Until(end) >= 500*time.Millisecond {
		backup, err := s.udpSeries(ctx, 1, 1, end)
		if err != nil {
			return UDPReport{}, err
		}
		if !pathOK() {
			return UDPReport{}, ErrUDPPath
		}
		report.Backup = &backup
	}
	report.At = time.Now().Unix()
	return report, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
