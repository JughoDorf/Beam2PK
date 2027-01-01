package web

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"beam2pk/internal/probe"
)

func TestPreviousOptionsStaySeparatePerEngine(t *testing.T) {
	for _, engine := range []string{"mihomo", "xray"} {
		t.Run(engine, func(t *testing.T) {
			a, _ := recoveryPanel(t, engine)
			defer a.Shutdown()
			first := networkOptions{
				Mode: "tun", Scope: "selected", Clients: []string{"02:00:00:00:00:11"}, Reconnect: true,
				Routing: probe.RouteOptions{Mode: "services", Presets: []string{"ai", "work"}, Direct: []string{"chatgpt.com"}},
				Groups:  []routeGroup{{Name: "Свой список", Enabled: true, Entries: []string{"project.invalid"}}},
			}
			if err := a.storeOptions(first); err != nil {
				t.Fatal(err)
			}
			file := "network.json"
			if engine == "mihomo" {
				file = "network-mihomo.json"
			}
			path := filepath.Join(a.dir, file)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			second := first
			second.Mode = "tproxy"
			for range 2 {
				if err := a.storeOptions(second); err != nil {
					t.Fatal(err)
				}
				prev, err := os.ReadFile(path + ".previous")
				if err != nil || !bytes.Equal(before, prev) || !reflect.DeepEqual(a.networkSettings(), second) {
					t.Fatal("previous settings lost during repeat save", err)
				}
			}
			invalid := second
			invalid.Mode = "invalid"
			if a.storeOptions(invalid) == nil || !reflect.DeepEqual(a.networkSettings(), second) {
				t.Fatal("invalid edit replaced current settings")
			}
			prev, err := os.ReadFile(path + ".previous")
			if err != nil || !bytes.Equal(before, prev) {
				t.Fatal("invalid edit replaced backup", err)
			}
		})
	}
}

func TestChatOptionPreservesDefaultAndRollsBack(t *testing.T) {
	a, _ := recoveryPanel(t, "xray")
	defer a.Shutdown()
	o := networkOptions{Mode: "tproxy", Scope: "client", Routing: probe.RouteOptions{Mode: "provider"}}
	if err := a.storeOptions(o); err != nil {
		t.Fatal(err)
	}
	path := a.networkFile()
	first, err := os.ReadFile(path)
	if err != nil || bytes.Contains(first, []byte("chatVPN")) {
		t.Fatal("new default must not alter existing JSON")
	}
	o.Routing.ChatVPN = true
	if err := a.storeOptions(o); err != nil || !a.networkSettings().Routing.ChatVPN {
		t.Fatal("lost explicit option", err)
	}
	previous, err := os.ReadFile(path + ".previous")
	if err != nil || !bytes.Equal(previous, first) {
		t.Fatal("old policy not preserved", err)
	}
	o.Routing.Mode = "ru"
	if a.storeOptions(o) == nil || !a.networkSettings().Routing.ChatVPN {
		t.Fatal("accepted contradictory mode")
	}
}

func TestUpgradePreservesRouterSettings(t *testing.T) {
	for _, mode := range []string{"tun", "tproxy"} {
		t.Run(mode, func(t *testing.T) {
			a := mihomoFixture(t, testURI, true)
			s := a.lib.Current()
			s.Profiles[0].Favorite = true
			s.Source.HWID = "fixture-device"
			o := networkOptions{Mode: mode, Scope: "selected", Clients: []string{"02:00:00:00:00:11"},
				Routing: probe.RouteOptions{Mode: "ru"}, Reconnect: true, AutoStart: false}
			if o.validate() != nil || a.storeOptions(o) != nil || a.lib.Save(a.dir) != nil {
				t.Fatal("cannot create upgrade fixture")
			}
			other := filepath.Join(a.dir, "network.json")
			if err := os.WriteFile(other, []byte(`{"mode":"tun","scope":"home","routing":{"mode":"provider"}}`), 0600); err != nil {
				t.Fatal(err)
			}
			files := map[string][]byte{}
			for _, name := range []string{"subs.json", "network.json", "network-mihomo.json", filepath.Join(s.Provider, "sub_main.yaml")} {
				data, err := os.ReadFile(filepath.Join(a.dir, name))
				if err != nil {
					t.Fatal(err)
				}
				files[name] = data
			}
			next := reopenVPN(t, a, "same-boot")
			defer next.Shutdown()
			got := next.lib.Current()
			if got == nil || got.Selected != s.Selected || got.Source != s.Source || len(got.Profiles) != 1 || !got.Profiles[0].Favorite {
				t.Fatal("subscription or identity changed")
			}
			if next.vpn != nil || !reflect.DeepEqual(next.networkSettings(), o) {
				t.Fatal("mode, scope, reconnect or autostart changed")
			}
			for name, before := range files {
				after, err := os.ReadFile(filepath.Join(next.dir, name))
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("unexpected rewrite", name, err)
				}
			}
		})
	}
}
