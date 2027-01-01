package keenetic

import (
	"strings"
	"testing"
)

func TestHopperQUICDelivery(t *testing.T) {
	const rows = "4 240 RETURN udp -- br0 * 0.0.0.0/0 0.0.0.0/0 udp spt:41641\n" +
		"0 0 MARK tcp -- * * 0.0.0.0/0 0.0.0.0/0\n" +
		"9 900 MARK udp -- * * 0.0.0.0/0 0.0.0.0/0\n"
	const last = "  9   900 RETURN udp -- br0 * 0.0.0.0/0 0.0.0.0/0 udp dpt:443 MARK match 0x4250\n"
	tr, _ := repairFixture(t, true, 0)
	tr.rejectQUIC = true
	raw := rows + last
	tr.run = func(line string) (string, error) {
		if line != "iptables -t mangle -nvx -L B2PK_TRIAL" {
			t.Fatal(line)
		}
		return raw, nil
	}
	var sample tunTraffic
	var excluded uint64
	tcp, udp, ok := tr.packetCounts(nil, &excluded)
	if !ok || excluded != 9 || tcp != 0 || udp != 0 || sample.evaluate(tcp, udp, 0, 0, false) != nil {
		t.Fatal("intentional rejection treated as a stalled TUN", tcp, udp, ok, excluded)
	}
	raw = rows + strings.Replace(last, "9 ", "8 ", 1)
	tcp, udp, ok = tr.counts()
	if !ok || udp != 1 || sample.evaluate(tcp, udp, 0, 0, false) != noDelivery {
		t.Fatal("unrelated UDP was ignored")
	}
	for _, wrong := range []string{"", last + last, strings.Replace(last, "br0", "b2wg0", 1),
		strings.Replace(last, "443", "4430", 1), strings.Replace(last, "4250", "4251", 1),
		strings.Replace(last, "9 ", "10 ", 1)} {
		raw = rows + wrong
		if _, _, ok := tr.counts(); ok {
			t.Fatal("unproven exclusion", wrong)
		}
	}
	tr.rejectQUIC = false
	raw = rows
	if _, udp, ok := tr.counts(); !ok || udp != 9 {
		t.Fatal("plain TUN changed")
	}
}

func TestHopperQUICPlan(t *testing.T) {
	tr, _ := hopperTables(t, true, 0, 0)
	tr.rejectQUIC = true
	run := tr.run
	tr.run = func(cmd string) (string, error) {
		out, err := run(cmd)
		if cmd == "iptables -t mangle -S" {
			out += "\n-A B2PK_TRIAL -i br0 -p udp -m udp --dport 443 -m mark --mark 0x4250 -j RETURN"
		}
		return out, err
	}
	var gaps reloadPlan
	if !tr.intactIngress() || !tr.ingressGaps(tr.plan(), &gaps) || !gaps.empty() {
		t.Fatal("could not recognize the same plan after reload")
	}
	tr.run = run
	if tr.intactIngress() || tr.ingressGaps(tr.plan(), &gaps) {
		t.Fatal("missing accounting rule went unnoticed")
	}
	tr.policy.mode = "tproxy"
	for _, op := range tr.plan() {
		if strings.Contains(op.add, quicTail) {
			t.Fatal("TUN-only rule found in TProxy")
		}
	}
}
