package web

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLiveStatus(t *testing.T) {
	a, core := diagnosticFixture(t)
	a.lib.Revision = "one"
	a.conn.since = 42
	link := a.vpn.link.(*fakeForward)
	read := func(key string, code int) obj {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/state", nil)
		r.Header.Set("X-Beam2PK-Status", "live")
		r.Header.Set("X-Beam2PK-View", key)
		w := httptest.NewRecorder()
		a.panel(w, r)
		var d obj
		if w.Code != code || json.Unmarshal(w.Body.Bytes(), &d) != nil {
			t.Fatalf("status %d, expected %d", w.Code, code)
		}
		return d
	}
	const key = "one/active/true/42"
	d := read(key, 200)
	p := d["proxy"].(map[string]any)
	if d["live"] != true || d["current"] != nil || d["library"] != nil || p["network"] != nil ||
		p["confirmed"] != true || p["route"] != "PROXY" || p["guardChecked"] == nil {
		t.Fatal("expected compact confirmed status", d)
	}
	for _, stale := range []string{"", "one/active/true/41", "two/active/true/42", "one/old/true/42", "one/active/false/42"} {
		full := read(stale, 200)
		if full["live"] != nil || full["current"] == nil || full["library"] == nil {
			t.Fatal("expected coherent full state on change", stale)
		}
	}
	a.vpn.ndmMissed.Add(1)
	if read(key, 200)["proxy"].(map[string]any)["confirmed"] != false || a.vpn.ndmMissed.Load() != 1 {
		t.Fatal("browser acknowledged an unverified filter")
	}
	a.vpn.ndmMissed.Store(0)
	a.conn.checked = time.Now().Unix() - 40
	if read(key, 200)["proxy"].(map[string]any)["confirmed"] != false {
		t.Fatal("browser extended the watchdog deadline")
	}
	a.mu.Lock()
	busy := read(key, 409)
	a.mu.Unlock()
	if busy["busy"] != true || busy["proxy"] != nil {
		t.Fatal(busy)
	}
	core.Stop()
	read(key, 409)
	if link.closed || link.count != 0 || a.conn.core == nil || a.vpn == nil {
		t.Fatal("status request modified the capture")
	}
}
