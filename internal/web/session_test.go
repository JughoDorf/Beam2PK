package web

import (
	"beam2pk/internal/probe"
	"beam2pk/internal/router/mock"
	"beam2pk/internal/subs"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestConnectionActions(t *testing.T) {
	dir := t.TempDir()
	a, e := NewWithPort(dir, 17890)
	if e != nil {
		t.Fatal(e)
	}
	var auth string
	denied := false
	expires := time.Now().Unix() + 300
	input := func(_ context.Context, src subs.Source) (subs.Subscription, error) {
		if src.HWID == "" || src.OS == "" || !strings.HasPrefix(src.Agent, "Beam2PK/") {
			t.Fatal("missing explicit identity")
		}
		if auth != "" && src.HWID != auth {
			t.Fatal("identity changed")
		}
		auth = src.HWID
		if denied {
			return subs.Subscription{}, subs.ErrDenied
		}
		v, e := subs.Parse([]byte(exampleData))
		v.Kind = "url"
		v.Source = src
		v.Title = "Local test"
		v.Expires = expires
		return v, e
	}
	a.fetch = input
	a.run = func(context.Context, []subs.Node) ([]probe.Result, error) {
		t.Fatal("manual launch scanned the group")
		return nil, nil
	}
	handle := &mock.Router{Result: probe.Result{HTTPStatus: 204, MS: 24}}
	a.start = func(_ context.Context, n subs.Node, port int, expires int64) (probe.Session, probe.Result, error) {
		if n.Host != "north.invalid" || port != 17890 || expires <= 0 {
			t.Fatal("unexpected target")
		}
		handle.Running = true
		return handle, probe.Result{HTTPStatus: 204, MS: 25}, nil
	}
	call := func(cmd command, code int) map[string]any {
		t.Helper()
		cmd.Revision = a.lib.Revision
		buf, _ := json.Marshal(cmd)
		req := httptest.NewRequest("POST", "http://127.0.0.1:8088/api/action", strings.NewReader(string(buf)))
		req.Header.Set("X-Beam2PK", "1")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != code {
			t.Fatalf("%s status %d", cmd.Action, rec.Code)
		}
		if auth != "" && strings.Contains(rec.Body.String(), auth) {
			t.Fatal("leaked id")
		}
		var out map[string]any
		if json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatal("bad response")
		}
		return out
	}
	call(command{Action: "start", ID: "auto"}, 400)
	call(command{Action: "import", Text: exampleData}, 200)
	src := subs.Source{URL: "https://test.invalid/token"}
	preview := call(command{Action: "preview", Device: true, Source: src}, 200)
	call(command{Action: "commit", ID: preview["id"].(string)}, 200)
	id := a.lib.Current().Profiles[0].ID
	if a.lib.Current().Selected != "" {
		t.Fatal("implicit selection on import")
	}
	call(command{Action: "select", ID: id}, 400)
	call(command{Action: "select", ID: id, Member: 2}, 200)
	start := command{Action: "start", ID: id}
	call(start, 400) // a persistent loopback session is not an HTTP action
	if _, _, err := a.sessionAction(t.Context(), a.lib.Current(), start); err != nil || !a.active() {
		t.Fatal("inactive")
	}
	call(command{Action: "select", ID: a.lib.Current().Profiles[1].ID}, 409)
	call(command{Action: "toggle"}, 409)
	call(command{Action: "delete", ID: a.lib.Active}, 409)
	call(command{Action: "delete", ID: a.lib.Items[0].ID}, 200)
	if !handle.Running || len(a.lib.Items) != 1 {
		t.Fatal("inactive deletion stopped proxy")
	}
	call(command{Action: "recheck", ID: id}, 200)
	if !handle.Running {
		t.Fatal("lost session")
	}
	call(command{Action: "stop"}, 200)
	if handle.Running {
		t.Fatal("still running")
	}
	if _, _, err := a.sessionAction(t.Context(), a.lib.Current(), start); err != nil || !a.active() {
		t.Fatal("restart", err)
	}
	denied = true
	call(command{Action: "recheck", ID: id}, 200)
	if handle.Running || a.lib.Current().Status() != "revoked" {
		t.Fatal("denial did not stop session")
	}
	call(start, 400)
	again, err := deviceSource(dir, src)
	if err != nil || again.HWID != auth {
		t.Fatal("identity was not retained")
	}
	if _, err = deviceSource(dir, again); err == nil {
		t.Fatal("mixed IDs")
	}
}

// Reserved, non-routable example names. The example is never staged or probed.
const sampleUser = `"users":[{"id":"11111111-2222-4333-8444-555555555555"}]`
const west = `{"address":"west.invalid","port":443,` + sampleUser + `}`
const north = `{"address":"north.invalid","port":443,` + sampleUser + `}`
const outbound = `"protocol":"vless","streamSettings":{"security":"tls","network":"tcp"},"settings":{"vnext":[`
const exampleData = `[
 {"remarks":"🇪🇺 Автовыбор","outbounds":[{` + outbound + west + "," + north + "," + west + `]} }]},
 {"remarks":"🇩🇪 Германия","outbounds":[{` + outbound + west + `]} }]},
 {"remarks":"🇸🇪 Швеция","outbounds":[{` + outbound + north + `]} }]},
 {"remarks":"Не поддерживается","outbounds":[{"protocol":"freedom"}]}
]`

// This legacy helper is not the router action. The action above must
// never delegate manual selection to the historical ranking algorithm.
func TestLegacyGroupHelper(t *testing.T) {
	nodes := []subs.Node{{Name: "slow"}, {Name: "fast"}, {Name: "spare"}}
	var tried []string
	runs := 0
	a := app{run: func(ctx context.Context, ns []subs.Node) ([]probe.Result, error) {
		runs++
		var results []probe.Result
		for _, n := range ns {
			results = append(results, probe.Result{HTTPStatus: 204, MS: map[string]int{"slow": 100, "fast": 5, "spare": 24}[n.Name]})
		}
		return results, nil
	}}
	a.start = func(ctx context.Context, n subs.Node, port int, expires int64) (probe.Session, probe.Result, error) {
		tried = append(tried, n.Name)
		if n.Name == "fast" {
			return nil, probe.Result{}, probe.ErrAccess
		}
		return &mock.Router{Running: true}, probe.Result{HTTPStatus: 204, MS: 23}, nil
	}
	for _, hint := range []string{"", "fast", "unknown", "spare"} {
		tried = nil
		runs = 0
		c, _, best, e := a.startGroup(context.Background(), nodes, hint, 0)
		if e != nil || best != "spare" || !c.Alive() {
			t.Fatal("failed selection", e)
		}
		if hint == "spare" {
			if runs != 0 || len(tried) != 1 {
				t.Fatal("redundant measurement")
			}
		} else if runs != 1 || strings.Join(tried, ",") != "fast,spare" {
			t.Fatal("retry", tried)
		}
		c.Stop()
	}
	a.start = func(context.Context, subs.Node, int, int64) (probe.Session, probe.Result, error) {
		return nil, probe.Result{}, probe.ErrPort
	}
	if _, _, _, e := a.startGroup(context.Background(), nodes, "fast", 0); e != probe.ErrPort {
		t.Fatal("local error suppressed")
	}
}
