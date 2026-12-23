package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHomeHTTPSPort(t *testing.T) {
	dir := t.TempDir()
	const listen = "127.0.0.1:8088"
	for _, addr := range []string{listen, "127.0.0.1:18088"} {
		port, err := homeHTTPSPort(dir, addr)
		if err != nil || (addr == listen && port != 8088) || (addr != listen && port != 18088) {
			t.Fatalf("default %s: %d %v", addr, port, err)
		}
	}
	file := filepath.Join(dir, "home-port")
	for _, test := range []struct {
		value string
		want  uint16
	}{
		{"8443", 8443}, {"8443\n", 8443}, {"1024", 1024}, {"65535\n", 65535},
		{"", 0}, {"8088\n\n", 0}, {"1023", 0}, {"65536", 0}, {"0", 0}, {"08443", 0},
		{"8443\r\n", 0}, {"8443 ", 0}, {"+8443", 0}, {"8088\n8443", 0}, {"abcde", 0},
	} {
		if err := os.WriteFile(file, []byte(test.value), 0600); err != nil {
			t.Fatal(err)
		}
		port, err := homeHTTPSPort(dir, listen)
		if port != test.want || (err != nil) != (test.want == 0) {
			t.Fatalf("%q: %d %v", test.value, port, err)
		}
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := homeHTTPSPort(dir, listen); err == nil {
		t.Fatal("directory accepted")
	}
}
