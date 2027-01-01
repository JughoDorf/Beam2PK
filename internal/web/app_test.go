package web

import (
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalAPI(t *testing.T) {
	dir := t.TempDir()
	h, e := New(dir)
	if e != nil {
		t.Fatal(e)
	}
	a := h.(*app)
	call := func(c command, code int) string {
		t.Helper()
		c.Revision = a.lib.Revision
		b, _ := json.Marshal(c)
		req := httptest.NewRequest("POST", "http://127.0.0.1:8088/api/action", strings.NewReader(string(b)))
		req.Header.Set("X-Beam2PK", "1")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != code {
			t.Fatal(c.Action, rec.Code)
		}
		return rec.Body.String()
	}
	if a.lib.Current() != nil || len(a.lib.Items) != 0 {
		t.Fatal("initial library must be empty")
	}
	const secret = "11111111-2222-4333-8444-555555555555"
	text := "vless://" + secret + "@unit.invalid:443#Profile"
	a.fetch = func(_ context.Context, src subs.Source) (subs.Subscription, error) {
		s, err := subs.Parse([]byte(text))
		s.Source = src
		s.Kind = "url"
		s.Title = "Test"
		return s, err
	}
	got := call(command{Action: "import", Source: subs.Source{URL: "https://unit.invalid/secret", HWID: "private-device"}}, 200)
	for _, k := range []string{"private-device", "unit.invalid", secret} {
		if strings.Contains(got, k) {
			t.Fatal("leak")
		}
	}
	orig := a.lib.Current()
	path := filepath.Join(dir, orig.Provider, "sub_main.yaml")
	if _, e = os.Stat(path); e != nil {
		t.Fatal(e)
	}
	meta, e := os.ReadFile(filepath.Join(dir, "subs.json"))
	if e != nil || strings.Contains(string(meta), secret) || len(orig.Nodes) != 0 {
		t.Fatal("duplicate connection data")
	}
	reopened, e := New(dir)
	if e != nil || reopened.(*app).lib.Current().Profiles[0].Network != "tcp" {
		t.Fatal("profile metadata")
	}
	call(command{Action: "connect"}, 400)
	call(command{Action: "measure"}, 400)
	for _, err := range []error{subs.ErrDenied, subs.ErrNetwork, subs.ErrFormat} {
		a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) { return subs.Subscription{}, err }
		call(command{Action: "check"}, 200)
		l, e := subs.Open(dir)
		if e != nil || l.Current().Status() != "revoked" || l.Current().Provider != orig.Provider {
			t.Fatal("cache or access")
		}
	}
	call(command{Action: "delete", ID: orig.ID}, 200)
	if _, e = os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("file remains")
	}
	if len(a.lib.Items) != 0 || a.lib.Active != "" {
		t.Fatal("not empty")
	}
	restart, err := New(dir)
	if err != nil || len(restart.(*app).lib.Items) != 0 {
		t.Fatal("demo came back on restart")
	}
	call(command{Action: "restoreDemo"}, 400)
	call(command{Action: "import", Text: text}, 200)
	call(command{Action: "toggle"}, 200)
	call(command{Action: "import", Text: text}, 200)
	realID := a.lib.Active
	call(command{Action: "delete", ID: a.lib.Items[0].ID}, 200)
	if a.lib.Active != realID || len(a.lib.Items) != 1 {
		t.Fatal("removed wrong item")
	}
	call(command{Action: "import", Text: text}, 200)
	call(command{Action: "delete", ID: a.lib.Active}, 200)
	reloaded, err := subs.Open(dir)
	if err != nil || reloaded.Current() != nil || reloaded.Active != "" || len(reloaded.Items) != 1 || reloaded.Items[0].ID != realID {
		t.Fatal("removing active subscription selected another one", err)
	}
	call(command{Action: "activate", ID: realID}, 200)
	if len(a.lib.Items) != 1 || a.lib.Current() == nil {
		t.Fatal("import into empty library")
	}
}
func TestLocalOrigin(t *testing.T) {
	h, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	for _, url := range []string{"http://127.0.0.1:8088/", "http://unit.invalid:8088/"} {
		req := httptest.NewRequest("GET", url, nil)
		if strings.Contains(url, "127.") {
			req.Header.Set("Origin", "https://unit.invalid")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Fatal("origin accepted")
		}
	}
}

func TestLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	l := subs.Library{Active: "example", Revision: "old", Items: []subs.Subscription{{ID: "example", Kind: "demo"}, {ID: "mine", Kind: "url", Selected: "choice", Source: subs.Source{HWID: "same"}}}}
	if e := l.Save(dir); e != nil {
		t.Fatal(e)
	}
	for range 2 {
		next, err := subs.Open(dir)
		if err != nil || next.Revision == "old" || len(next.Items) != 1 || next.Active != "" || next.Current() != nil ||
			next.Items[0].ID != "mine" || next.Items[0].Selected != "choice" || next.Items[0].Source.HWID != "same" {
			t.Fatal("migration failed")
		}
	}
}

func TestNativeFormatReturnMustBeExplicit(t *testing.T) {
	a, err := NewWithPort(t.TempDir(), DefaultProxyPort)
	if err != nil {
		t.Fatal(err)
	}
	a.trial = &keenetic.Trial{}
	a.trial.UseProfiles()
	v, err := subs.Parse([]byte(exampleData))
	if err != nil {
		t.Fatal(err)
	}
	v.ID, v.Kind = "item", "url"
	v.Source = subs.Source{URL: "https://provider.invalid/feed", XrayJSON: true, HWID: "device"}
	v.Selected = v.Profiles[1].ID
	a.policy(&v)
	if err := v.Stage(a.dir); err != nil {
		t.Fatal(err)
	}
	a.lib.Items, a.lib.Active = []subs.Subscription{v}, v.ID
	a.fetch = func(_ context.Context, src subs.Source) (subs.Subscription, error) {
		if src.URL != v.Source.URL || src.HWID != v.Source.HWID {
			t.Fatal("source changed")
		}
		next, err := subs.Parse([]byte("vless://11111111-2222-4333-8444-555555555555@west.invalid:443?security=tls&type=tcp#West"))
		if err != nil {
			t.Fatal(err)
		}
		next.Kind, next.Source = "url", src
		return next, nil
	}
	if ok, _, e := a.apply(t.Context(), &a.lib, command{Action: "check"}); e == nil || ok || !a.lib.Current().NativeXray || a.lib.Current().Selected != v.Selected {
		t.Fatal("implicit downgrade accepted")
	}
	ok, _, err := a.apply(t.Context(), &a.lib, command{Action: "check", ID: "original"})
	next := a.lib.Current()
	if err != nil || !ok || next.NativeXray || !next.SplitRU || next.Source.XrayJSON || next.Selected != "" || next.Member != 0 || next.Notice != formatChanged {
		t.Fatal("explicit return must require a deliberate selection", err)
	}
}

func TestFormatSwitch(t *testing.T) {
	dir := t.TempDir()
	a, e := NewWithPort(dir, 17890)
	if e != nil {
		t.Fatal(e)
	}
	original := subs.Source{URL: "https://site.invalid/feed", HWID: "same"}
	v, e := subs.Parse([]byte(exampleData))
	if e != nil {
		t.Fatal(e)
	}
	v.Kind = "url"
	v.ID = "item"
	v.Source = original
	v.Profiles[1].Favorite = true
	v.Selected = v.Profiles[1].ID
	if v.Stage(dir) != nil {
		t.Fatal("stage")
	}
	a.lib.Items = []subs.Subscription{v}
	a.lib.Active = v.ID
	fail := true
	a.fetch = func(_ context.Context, src subs.Source) (subs.Subscription, error) {
		if !src.XrayJSON || src.HWID != original.HWID || src.URL != original.URL {
			t.Fatal("lost original or device")
		}
		if fail {
			return subs.Subscription{}, subs.ErrFormat
		}
		r, e := subs.Parse([]byte(exampleData))
		r.Kind = "url"
		r.Source = src
		return r, e
	}
	c := command{Action: "check", ID: "json"}
	if ok, _, e := a.apply(context.Background(), &a.lib, c); e == nil || ok || a.lib.Current().Source.XrayJSON || v.Provider != a.lib.Current().Provider {
		t.Fatal("lost copy")
	}
	fail = false
	ok, drop, e := a.apply(context.Background(), &a.lib, c)
	current := a.lib.Current()
	if e != nil || !ok || drop != v.Provider || !current.Source.XrayJSON || current.Selected != current.Profiles[1].ID || !current.Profiles[1].Favorite {
		t.Fatal("format switch")
	}
}
