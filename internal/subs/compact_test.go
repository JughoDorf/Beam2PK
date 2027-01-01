package subs

import (
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func TestGroupedOffsetAndMalformedImport(t *testing.T) {
	// Retain the original bytes at both offsets, even when both documents
	// refer to the same exit. An exact repeated document is a duplicate.
	second := strings.Replace(nativeExample, `"concurrency":4`, `"concurrency":8`, 1)
	raw := " \n[ \n" + nativeExample + " ,  \r\n" + second + " , \n" + nativeExample + " ]"
	s, e := Parse([]byte(raw))
	if e != nil || len(s.Profiles) != 2 || len(s.Nodes) != 1 || s.Duplicates != 1 || s.Skipped != 0 {
		t.Fatalf("grouped import: profiles=%d nodes=%d duplicates=%d skipped=%d err=%v", len(s.Profiles), len(s.Nodes), s.Duplicates, s.Skipped, e)
	}
	for i, want := range []string{nativeExample, second} {
		p := s.Profiles[i]
		if !json.Valid(p.XrayJSON) || string(p.XrayJSON) != want || len(p.Members) != 1 || p.Members[0] != 0 {
			t.Fatalf("raw object or exit changed at index %d", i)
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
	var docs [16]string
	for i := range docs {
		docs[i] = strings.Replace(nativeExample, "profile", "profile-"+strconv.Itoa(i), 1)
	}
	raw := []byte("[" + strings.Join(docs[:], ",") + "]")
	b.ReportAllocs()
	for b.Loop() {
		if s, err := Parse(raw); err != nil || len(s.Profiles) != len(docs) {
			b.Fatalf("expected %d grouped profiles, got %d: %v", len(docs), len(s.Profiles), err)
		}
	}
}
