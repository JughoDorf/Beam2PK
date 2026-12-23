package web

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/subs"
)

func TestPreviewLifecycle(t *testing.T) {
	dir := t.TempDir()
	h, e := New(dir)
	if e != nil {
		t.Fatal(e)
	}
	a := h.(*app)
	count := 0
	const secret = "11111111-2222-4333-8444-555555555555"
	a.fetch = func(_ context.Context, s subs.Source) (subs.Subscription, error) {
		count++
		v, e := subs.Parse([]byte("vless://" + secret + "@west.invalid:443?security=tls#Example"))
		v.Kind = "url"
		v.Source = s
		return v, e
	}
	call := func(cmd command, code int) map[string]any {
		t.Helper()
		cmd.Revision = a.lib.Revision
		body, _ := json.Marshal(cmd)
		req := httptest.NewRequest("POST", "http://127.0.0.1:8088/api/action", strings.NewReader(string(body)))
		req.Header.Set("X-Beam2PK", "1")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		if rec.Code != code {
			t.Fatalf("%s status %d", cmd.Action, rec.Code)
		}
		for _, s := range []string{"private-id", secret, ".invalid", "token-private"} {
			if strings.Contains(rec.Body.String(), s) {
				t.Fatal("secret in response")
			}
		}
		var out map[string]any
		if e := json.Unmarshal(rec.Body.Bytes(), &out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	call(command{Action: "example"}, 400)
	preview := command{Action: "preview", Source: subs.Source{URL: "https://host.invalid/token-private", HWID: "private-id"}}
	token := call(preview, 200)["id"].(string)
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || len(a.lib.Items) != 0 || a.draft == nil {
		t.Fatal("preview was persisted")
	}
	call(command{Action: "discard", ID: token}, 200)
	call(command{Action: "commit", ID: token}, 400)
	token = call(preview, 200)["id"].(string)
	a.draft.until = time.Now().Add(-time.Second)
	call(command{Action: "commit", ID: token}, 400)
	token = call(preview, 200)["id"].(string)
	call(command{Action: "commit", ID: token}, 200)
	if len(a.lib.Items) != 1 || count != 3 || a.draft != nil {
		t.Fatal("commit re-fetched or leaked state")
	}
	call(command{Action: "commit", ID: token}, 400)
	req := httptest.NewRequest("GET", "http://127.0.0.1:8088/api/diagnostics", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != 200 || count != 3 {
		t.Fatal("diagnostics contacted the provider")
	}
	for _, private := range []string{"private-id", secret, ".invalid", "token-private", "Example", token, dir} {
		if strings.Contains(rec.Body.String(), private) {
			t.Fatal("unexpected identifiers in diagnostics")
		}
	}
	var report struct {
		Profiles, Nodes int
		Files           bool
	}
	if json.Unmarshal(rec.Body.Bytes(), &report) != nil || report.Nodes != 1 || report.Profiles != 1 || !report.Files {
		t.Fatal("invalid diagnostics")
	}
}
