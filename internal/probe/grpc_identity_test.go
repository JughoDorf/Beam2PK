package probe

import (
	"context"
	"strings"
	"testing"

	"beam2pk/internal/subs"
)

func TestXrayPinnedGRPCTransport(t *testing.T) {
	const one = `{"protocol":"vless","tag":"one","settings":{"address":"one.invalid","port":443,"id":"11111111-2222-4333-8444-555555555555"},"streamSettings":{"network":"grpc","security":"tls","grpcSettings":{"serviceName":"svc","authority":"a.invalid","multiMode":false}}}`
	two := strings.NewReplacer(`"tag":"one"`, `"tag":"two"`, "false", "true").Replace(one)
	three := strings.NewReplacer(`"tag":"one"`, `"tag":"three"`, "a.invalid", "b.invalid").Replace(one)
	s, err := subs.Parse([]byte(`{"remarks":"group","outbounds":[` + strings.Join([]string{one, two, three}, ",") + `]}`))
	if err != nil || len(s.Profiles) != 1 || len(s.Nodes) != 3 || len(s.Profiles[0].Members) != 3 {
		t.Fatal("gRPC exits merged or dropped", err)
	}
	for i, n := range s.Nodes {
		r := Runner{Gateway: true, Routing: RouteOptions{Mode: "global"}}
		r.pin = func(_ context.Context, node subs.Node) (subs.Node, error) {
			if node.Name != n.Name {
				t.Fatal("resolved a different exit")
			}
			node.Host = "127.0.0.1"
			return node, nil
		}
		p := s.Profiles[0]
		p.Pinned = n.Name
		plan, err := r.nativePlan(t.Context(), p, s.Nodes, true)
		if err != nil || len(plan.outs) != 1 {
			t.Fatal("expected exactly one selected gRPC outbound", err)
		}
		stream := plan.outs[0]["streamSettings"].(object)
		grpc := stream["grpcSettings"].(object)
		if grpc["authority"] != []string{"a.invalid", "a.invalid", "b.invalid"}[i] || grpc["multiMode"] != (i == 1) || grpc["serviceName"] != "svc" {
			t.Fatal("selected gRPC parameters changed")
		}
	}
}
