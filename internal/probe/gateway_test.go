package probe

import (
	"beam2pk/internal/routing"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHomeFallback(t *testing.T) {
	allVPN := baseConfig(nil, nil)
	if e := routing.ConfigureVPN(allVPN, endpoint, secondEndpoint); e != nil {
		t.Fatal(e)
	}
	configureFallback(allVPN, controllerAddress, endpoint)
	if rules := allVPN["rules"].([]string); len(rules) != 3 || rules[2] != "MATCH,AUTO_OUT" || !strings.HasSuffix(rules[0], ",selected-vless") || !strings.HasSuffix(rules[1], ",selected-vless") {
		t.Fatal("gateway validation can use DIRECT without split routing", rules)
	}
	cfg := baseConfig(nil, nil)
	if e := routing.Configure(cfg, endpoint, secondEndpoint); e != nil {
		t.Fatal(e)
	}
	key := configureFallback(cfg, controllerAddress, endpoint)
	rules := cfg["rules"].([]string)
	if len(key) < 20 || rules[len(rules)-1] != "MATCH,AUTO_OUT" || !strings.HasSuffix(rules[0], ",selected-vless") || !strings.HasSuffix(rules[1], ",selected-vless") {
		t.Fatal("validation subject to fallback")
	}
	for _, path := range []string{"PROXY", "DIRECT", "other"} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+key || r.URL.Path != "/proxies/AUTO_OUT" {
				w.WriteHeader(401)
				return
			}
			fmt.Fprintf(w, "{\"type\":\"Fallback\",\"now\":%q}", path)
		}))
		addr := strings.TrimPrefix(ts.URL, "http://")
		result, err := controllerPath(context.Background(), addr, key)
		if (path == "other") != (err != nil) || err == nil && result != path {
			t.Fatal("invalid group")
		}
		if _, e := controllerPath(context.Background(), addr, ""); e == nil {
			t.Fatal("missing authorization")
		}
		ts.Close()
	}
}
