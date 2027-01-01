package subs

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestIncompleteVLESSParameters(t *testing.T) {
	for _, q := range []string{
		"security=tls%ZZ",
		"security=tls&type=ws&path=%ZZ",
		"security=none&security=tls",
		"security=tls&type=tcp&type=ws",
		"security=tls&type=tcp&headerType=http",
		"security=tls&type=raw&headerType=http",
	} {
		bad := strings.Replace(uri, "security=tls", q, 1)
		resp := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(bad))}
		s, err := readResponse(resp, Source{}, "unit.invalid")
		if !errors.Is(err, ErrFormat) || len(s.Profiles) != 0 || len(s.Nodes) != 0 {
			t.Errorf("%s unexpectedly produced a usable subscription", q)
		}
		good := strings.Replace(uri, "security=tls", "type=ws&security=tls&path=%2Fx%3Bq%3D1&headerType=none", 1)
		payload := base64.RawURLEncoding.EncodeToString([]byte(bad + "\n" + good))
		s, err = Parse([]byte(payload))
		if err != nil || len(s.Profiles) != 1 || len(s.Nodes) != 1 || s.Skipped != 1 || s.Selected != "" || s.Member != 0 {
			t.Errorf("%s mixed list returned %d profiles, skipped %d (%v)", q, len(s.Profiles), s.Skipped, err)
			continue
		}
		if n := s.Nodes[0]; !n.TLS || n.WS == nil || n.WS.Path != "/x;q=1" {
			t.Error("valid WS transport was changed")
		}
	}
}

func TestRawTransportHeader(t *testing.T) {
	raw := strings.Replace(nativeExample, `"network":"tcp"`, `"network":"raw","rawSettings":{"header":{"type":"http"}}`, 1)
	if _, err := Parse([]byte(raw)); !errors.Is(err, ErrFormat) {
		t.Fatal("RAW header incorrectly imported as ordinary TCP")
	}
	good := strings.Replace(raw, `"type":"http"`, `"type":"none"`, 1)
	s, err := Parse([]byte("[" + raw + "," + good + "]"))
	if err != nil || len(s.Profiles) != 1 || len(s.Nodes) != 1 || s.Skipped != 1 || s.Nodes[0].Network != "tcp" {
		t.Fatalf("mixed RAW list returned %d profiles, skipped %d (%v)", len(s.Profiles), s.Skipped, err)
	}
	if _, err := s.Profiles[0].NativeExits(s.Nodes); err != nil {
		t.Fatal("valid RAW profile cannot start", err)
	}
}
