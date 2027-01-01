package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/router/mock"
	"beam2pk/internal/subs"
)

func TestRouterImportAndRotation(t *testing.T) {
	a, err := NewWithPort(t.TempDir(), DefaultProxyPort)
	if err != nil {
		t.Fatal(err)
	}
	a.trial = &keenetic.Trial{}
	const old = "vless://11111111-2222-4333-8444-555555555555@unit.invalid:443?security=tls#A"
	raw := old
	a.fetch = func(_ context.Context, src subs.Source) (subs.Subscription, error) {
		fresh, err := subs.Parse([]byte(raw))
		fresh.Source = src
		fresh.Kind = "url"
		fresh.Used = 124
		return fresh, err
	}
	act := func(c command, want int) {
		t.Helper()
		c.Revision = a.lib.Revision
		payload, _ := json.Marshal(c)
		req := httptest.NewRequest("POST", "http://127.0.0.1:8088/api/action", bytes.NewReader(payload))
		req.RemoteAddr = "127.0.0.1:9876"
		req.Header.Set("X-Beam2PK", "1")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != want || strings.Contains(rec.Body.String(), "private-url") {
			t.Fatalf("status %d for %s", rec.Code, c.Action)
		}
	}
	act(command{Action: "import", Source: subs.Source{URL: "https://unit.invalid/private-url"}}, 200)
	if a.lib.Current().Selected != "" {
		t.Fatal("unrequested selection")
	}
	act(command{Action: "select", ID: a.lib.Current().Profiles[0].ID}, 200)
	initial := *a.lib.Current()
	path := filepath.Join(a.dir, initial.Provider, "sub_main.yaml")
	act(command{Action: "favorite", ID: initial.Selected}, 200)
	act(command{Action: "check"}, 200)
	if a.lib.Current().Provider != initial.Provider || a.lib.Current().Selected != initial.Selected {
		t.Fatal("unnecessary replacement")
	}
	rev := a.lib.Revision
	a.run = func(context.Context, []subs.Node) ([]probe.Result, error) { return []probe.Result{ok204(45)}, nil }
	act(command{Action: "probe"}, 200)
	if a.lib.Revision != rev {
		t.Fatal("probe wrote flash")
	}
	raw = strings.Replace(old, "unit.invalid", "next.invalid", 1)
	starts := 0
	a.start = func(_ context.Context, n subs.Node, _ int, _ int64) (probe.Session, probe.Result, error) {
		starts++
		if n.Host != "next.invalid" {
			t.Fatal("stale server used")
		}
		return &mock.Router{Running: true}, ok204(11), nil
	}
	act(command{Action: "diagnose", ID: initial.Selected}, 200)
	act(command{Action: "diagnoseAuto"}, 400)
	if a.active() || a.lib.Current().Status() != "unknown" || a.lib.Current().Notice == "" || len(a.live) > 0 || starts != 0 {
		t.Fatal("unreported change or launch before confirmation")
	}
	if _, err := os.Stat(path); err != nil || a.lib.Current().Provider != initial.Provider || a.lib.Current().Selected != initial.Selected {
		t.Fatal("discarded working list")
	}
	act(command{Action: "check"}, 200)
	if a.lib.Current().Selected != "" || a.lib.Current().Notice == "" || starts != 0 {
		t.Fatal("changed endpoint selected automatically")
	}
	next := a.lib.Current().Profiles[0].ID
	act(command{Action: "select", ID: next}, 200)
	act(command{Action: "diagnose", ID: next}, 200)
	l, err := subs.Open(a.dir)
	if err != nil || a.active() || l.Current().Provider == initial.Provider || l.Current().Selected != next || starts != 1 {
		t.Fatal("rotation not committed", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("orphaned old YAML")
	}
	act(command{Action: "stop"}, 200)
	a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
		return subs.Subscription{}, subs.ErrDenied
	}
	act(command{Action: "diagnose", ID: next}, 200)
	l, err = subs.Open(a.dir)
	if err != nil || !l.Current().Revoked || a.active() || len(a.live) > 0 {
		t.Fatal("revocation not persisted")
	}
}

func TestDeleteWriteFailureKeepsOtherSubscription(t *testing.T) {
	a, err := NewWithPort(t.TempDir(), DefaultProxyPort)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, _, err := a.apply(context.Background(), &a.lib, command{Action: "import", Text: exampleData}); err != nil {
			t.Fatal(err)
		}
	}
	// Make the destination unusable without touching the actual data folders.
	dest := filepath.Join(a.dir, "subs.json")
	if err := os.Rename(dest, dest+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dest, 0700); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(command{Action: "delete", ID: a.lib.Active, Revision: a.lib.Revision})
	req := httptest.NewRequest("POST", "http://127.0.0.1:8088/api/action", bytes.NewReader(data))
	req.Header.Set("X-Beam2PK", "1")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	if w.Code != 500 || len(a.lib.Items) != 2 {
		t.Fatal("failed commit should not apply")
	}
	for _, s := range a.lib.Items {
		if _, e := s.ProviderNodes(a.dir); e != nil {
			t.Fatal("lost unrelated file")
		}
	}
}
