package subs

import (
	"sync"
	"testing"
)

// Several profile labels can reference one node. Pinning a copy must
// neither mutate its source nor compete with another pin of that node.
func TestConcurrentSharedWS(t *testing.T) {
	for _, host := range []string{"", "remote.invalid"} {
		// Literal address: no DNS or connection. Only build the pinned node.
		shared := Node{Type: "vless", UUID: uuid, Host: "1.1.1.1", Port: 443, Network: "ws", TLS: true, SNI: "tls.invalid", WS: &WS{Path: "/ws"}}
		want := "tls.invalid"
		if host != "" {
			shared.WS.Headers = map[string]string{"host": host, "ignored": "value"}
			want = host
		}
		var workers sync.WaitGroup
		begin := make(chan struct{})
		for i := 0; i < 8; i++ {
			workers.Add(1)
			go func() {
				defer workers.Done()
				<-begin
				pinned, err := Pin(t.Context(), shared)
				if err != nil || pinned.WS == nil || pinned.WS.Path != "/ws" || len(pinned.WS.Headers) != 1 || pinned.WS.Headers["Host"] != want {
					t.Error("pinned WebSocket host lost", err)
				}
			}()
		}
		close(begin)
		workers.Wait()
		if shared.WS.Headers["host"] != host || shared.WS.Headers["Host"] != "" || host != "" && shared.WS.Headers["ignored"] != "value" {
			t.Error("input WS headers changed")
		}
	}
}
