//go:build arm64 && beam_guest

package keenetic

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestGuestNetfilterReload is restricted to the disposable ARM64 lab VM.
// The peer and artificial service are in the VM, which has no external NIC.
func TestGuestNetfilterReload(t *testing.T) {
	if os.Getenv("BEAM2PK_GUEST_RELOAD") != "1" {
		t.Skip("isolated guest only")
	}
	boot, _ := os.ReadFile("/proc/cmdline")
	dt, _ := os.ReadFile("/sys/firmware/devicetree/base/compatible")
	scope, e := home()
	if _, err := os.Stat("/beam-lab-isolated"); err != nil || !bytes.Contains(boot, []byte("beam.lab=isolated beam.reload=1")) || !bytes.Contains(dt, []byte("linux,dummy-virt")) || e != nil || scope != "192.168.9.0/24" {
		t.Fatal("wrong guest")
	}
	tr := &Trial{run: execute, profiles: true, scope: scope, policy: &networkPolicy{mode: "tun", scope: "home", sample: netip.MustParseAddr("192.168.9.21")}, sharing: true}
	tr, e = tr.WithOverlay(&Overlay{Target: "scope", Presets: []string{"radmin", "tailscale", "easytier"}})
	if e != nil {
		t.Fatal(e)
	}
	path := func(want string) {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "/bin/ip", "netns", "exec", "c21", "/bin/traffic", "check", "93.184.216.34", want).CombinedOutput()
		if err != nil {
			t.Fatalf("client path: %v %s", err, out)
		}
	}
	path("192.168.9.21")
	f, e := tr.forward(t.Context())
	if e != nil {
		t.Fatal("initial lease", e)
	}
	defer f.Close()
	path("10.77.0.2")
	if e = f.extend(false); e != nil {
		t.Fatal("baseline", e)
	}
	if f.traffic.tcp == 0 || f.traffic.udp == 0 {
		t.Fatal("no MARK baseline")
	}
	// Download across the output repair and reuse the same socket after
	// resetting MARK. The client verifies the source on every segment.
	long := os.Getenv("BEAM_LAB_SUSTAIN") == "1"
	budget := 22 * time.Second
	if long {
		budget = 400 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	media := exec.CommandContext(ctx, "/bin/ip", "netns", "exec", "c21", "/bin/traffic", "reload-media")
	media.Stderr = os.Stderr
	in, err := media.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := media.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err := media.Start(); err != nil {
		t.Fatal("media client", err)
	}
	defer func() {
		if media.ProcessState == nil {
			cancel()
			_ = media.Wait()
		}
	}()
	var segments uint16
	checkpoint := func(phase byte) {
		t.Helper()
		if _, err := in.Write([]byte{phase}); err != nil {
			t.Fatal("media signal", phase, err)
		}
		var ack [3]byte
		_, err := io.ReadFull(out, ack[:])
		n := uint16(ack[1])<<8 | uint16(ack[2])
		if err != nil || ack[0] != phase || n <= segments {
			t.Fatal("media segment not confirmed", phase, ack, err)
		}
		segments = n
	}
	checkpoint(1)
	until := f.until
	run := func(cmd string) {
		t.Helper()
		if _, err := tr.run(cmd); err != nil {
			t.Fatal(cmd, err)
		}
	}
	// This disposable guest otherwise defaults to ACCEPT. Without a drop
	// policy, removing the output rules would not interrupt any packets.
	run("iptables -t filter -P FORWARD DROP")
	removeOutputs := func() error {
		t.Helper()
		deleted := 0
		for _, op := range tr.plan() {
			if strings.Contains(op.undo, " -D FORWARD ") || strings.Contains(op.undo, " -D POSTROUTING ") {
				run(op.undo)
				deleted++
			}
		}
		cause := f.CheckFirewall()
		if deleted != 5 || !errors.Is(cause, errFilter) {
			t.Fatal("unexpected output state", deleted, cause)
		}
		return cause
	}
	cause := removeOutputs()
	// Drop the first snapshot during the reload. Never fabricate a valid reply.
	protocol, snapshot := "HTTP/2", "iptables -t filter -S FORWARD"
	if os.Getenv("BEAM_LAB_TRANSPORT") == "h3" {
		protocol, snapshot = "HTTP/3", "iptables -t mangle -S"
	}
	lost := false
	tr.run = func(cmd string) (string, error) {
		if cmd == snapshot && !lost {
			lost = true
			return "", ErrHooks
		}
		return execute(cmd)
	}
	if n, ok := f.RepairFirewallChecked(t.Context(), cause, func() bool { return true }); !ok || n != 5 || !lost || !f.until.Equal(until) {
		for _, cmd := range []string{"ipset save " + gate, "iptables -t mangle -S", "iptables -t nat -S", "iptables -t filter -S"} {
			data, err := execute(cmd)
			t.Log(cmd, data, err)
		}
		t.Fatal("repair", lost, tr.activeGates(), tr.intactIngress())
	}
	tr.run = execute
	if e = f.CheckFirewall(); e != nil {
		t.Fatal(e)
	}
	last := byte(3)
	if long {
		begin := time.Now()
		repairs := 1
		for tick := 1; tick <= 24; tick++ {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(time.Until(begin.Add(time.Duration(tick) * 15 * time.Second))):
			}
			if tick%3 == 0 && tick < 24 {
				deadline := f.until
				cause := removeOutputs()
				if n, ok := f.RepairFirewallChecked(ctx, cause, func() bool { return true }); !ok || n != 5 || !f.until.Equal(deadline) || f.CheckFirewall() != nil {
					t.Fatal("repeat repair", tick)
				}
				repairs++
			}
			if err := f.extend(false); err != nil {
				t.Fatal("sustained renewal", tick, err)
			}
			checkpoint(byte(tick + 1))
			t.Logf("LAB_SUSTAIN tick=%d segments=%d repairs=%d elapsed=%s", tick, segments, repairs, time.Since(begin))
		}
		if repairs != 8 || time.Since(begin) < 6*time.Minute || segments < 240 {
			t.Fatal("short transfer", repairs, segments, time.Since(begin))
		}
		t.Logf("LAB_SUSTAIN_OK duration=%s", time.Since(begin))
		last = 27
	}
	checkpoint(last - 1)
	path("10.77.0.2")
	if e = f.extend(false); e != nil {
		t.Fatal("renewal", e)
	}
	marks := 0
	for _, op := range tr.plan() {
		if strings.Contains(op.add, " -j MARK ") {
			run(op.undo)
			run(op.add)
			marks++
		}
	}
	if marks != 2 {
		t.Fatal("MARK count", marks)
	}
	if e = f.extendAttempt(leaseRetry); e != nil {
		t.Fatal("counter reset", e)
	}
	checkpoint(last)
	if err := media.Wait(); err != nil {
		t.Fatal("media client exit", err)
	}
	t.Logf("LAB_RELOAD_MEDIA_OK %s single connection, %d segments of 32 KiB", protocol, segments)
	path("10.77.0.2")
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if e = tr.CheckDetached(); e != nil {
		t.Fatal(e)
	}
	run("iptables -t filter -P FORWARD ACCEPT")
	path("192.168.9.21")
}
