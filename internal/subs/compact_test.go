package subs

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestGroupedOffsetAndMalformedImport(t *testing.T) {
	raw := " \n[ \n" + nativeExample + " ,  \r\n" + nativeExample + " ]"
	s, e := Parse([]byte(raw))
	if e != nil || len(s.Profiles) != 2 {
		t.Fatal("grouped", e)
	}
	for _, p := range s.Profiles {
		if !json.Valid(p.XrayJSON) || string(p.XrayJSON) != strings.TrimSpace(nativeExample) {
			t.Fatal("raw object changed")
		}
	}
	for _, bad := range []string{raw + "{}", raw + "tail", strings.TrimSuffix(raw, "]"), strings.TrimSuffix(raw, "]") + ",]", nativeExample + " false"} {
		if _, e := Parse([]byte(bad)); e == nil {
			t.Fatal("incomplete or trailing JSON accepted")
		}
	}
	encoded := base64.URLEncoding.EncodeToString([]byte("\ufeff" + uri))
	if s, e := Parse([]byte(" \n\ufeff" + encoded[:16] + " \r\n" + encoded[16:])); e != nil || len(s.Profiles) != 1 {
		t.Fatal("BOM", e)
	}
}
func BenchmarkGroupedImport(b *testing.B) {
	raw := []byte("[" + strings.Repeat(nativeExample+",", 15) + nativeExample + "]")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Parse(raw); err != nil {
			b.Fatal(err)
		}
	}
}
