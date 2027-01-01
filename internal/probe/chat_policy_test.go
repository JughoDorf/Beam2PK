package probe

import "testing"

func TestOptInChatPolicy(t *testing.T) {
	for _, mode := range []string{"ru", "custom", "global", "services", ""} {
		if (RouteOptions{Mode: mode, ChatVPN: true}).Validate() == nil {
			t.Fatal("unexpected policy", mode)
		}
	}
	for _, in := range []object{tunInbound(), transparentXray(TrialPort, "provider")} {
		p := &nativePlan{outs: []object{{"tag": "chosen", "protocol": "vless"}}, rules: []object{
			{"type": "field", "domain": []string{"full:blocked.chatgpt.com"}, "outboundTag": "deny"},
			{"type": "field", "domain": []string{"domain:openai.com", "domain:chatgpt.com", "domain:unrelated.org"}, "outboundTag": "local"},
			{"type": "field", "network": "tcp,udp", "outboundTag": "chosen"},
		}}
		r := Runner{Gateway: true, Routing: RouteOptions{Mode: "provider", ChatVPN: true}}
		policy, err := r.sessionPolicy(p, "chosen")
		if err != nil || len(policy.rules) != 4 || len(p.rules) != 3 {
			t.Fatal("bad override", err)
		}
		idx := indexXrayRoutes(policy.config([]object{in}, nil, "chosen"), "")
		rows := idx.explain(t.Context(), []string{"desktop.chat.openai.com", "ws.chatgpt.com", "blocked.chatgpt.com", "unrelated.org", "notchatgpt.com",
			"auth.openai.com", "api.openai.com", "status.openai.com"})
		for i, want := range []string{"vpn", "vpn", "blocked", "direct", "vpn", "vpn", "direct", "direct"} {
			if rows[i].Route != want {
				t.Fatal(i, rows[i])
			}
		}
		if rows[4].Rule != 4 {
			t.Fatal("false suffix match")
		}
		r.Routing.ChatVPN = false
		original, err := r.sessionPolicy(p, "chosen")
		if err != nil || len(original.rules) != 3 || original.rules[1]["outboundTag"] != "local" {
			t.Fatal("profile mutated", err)
		}
	}
}
