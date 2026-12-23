package probe

import (
	"beam2pk/internal/subs"
	"context"
	"testing"
)

func TestNativeBalancerScope(t *testing.T) {
	p := nativePlan{exits: []subs.NativeExit{{Tag: "a1"}, {Tag: "b1"}, {Tag: "b2"}}, outs: []object{{"tag": "exit-0"}, {"tag": "exit-1"}, {"tag": "exit-2"}}, timings: map[int]int{0: 2, 1: 100, 2: 40}}
	data := []byte(`{"routing":{"balancers":[{"tag":"other","selector":["b"]}],"rules":[{"balancerTag":"other","domain":["domain:example.net"]},{"outboundTag":"local","inboundTag":["old"]}]},"outbounds":[{"tag":"local","protocol":"freedom"}],"inbounds":[{"listen":"0.0.0.0"}],"api":{},"burstObservatory":{}}`)
	if e := p.provider(context.Background(), data, t.TempDir()); e != nil {
		t.Fatal(e)
	}
	cfg := p.config([]object{xInbound(11111, "local-client", nil)}, nil, "exit-0")
	routes := cfg["routing"].(object)["rules"].([]object)
	if len(routes) != 1 || routes[0]["outboundTag"] != "exit-2" || p.skipped != 1 {
		t.Fatal("balancer used wrong group", routes)
	}
	if cfg["api"] != nil || cfg["burstObservatory"] != nil || cfg["inbounds"].([]object)[0]["listen"] != "127.0.0.1" {
		t.Fatal("control settings inherited")
	}
	if e := p.provider(context.Background(), []byte(`{"outbounds":[{"tag":"free","protocol":"freedom"}],"routing":{"rules":[{"domain":["ext:untrusted.dat:ru"],"outboundTag":"free"}]}}`), t.TempDir()); e == nil {
		t.Fatal("accepted external database")
	}
}
