package main

import (
	"crypto/rand"
	"strings"
	"testing"
)

func TestSetup(t *testing.T) {
	p := rand.Text() + "ключ"
	for _, input := range []string{"", "\n\n", p + "\n", p + "\nother\n", p + "\r\n" + p + "\r\n", strings.Repeat("x", 1300) + "\n"} {
		var out strings.Builder
		b, e := promptPassword(strings.NewReader(input), &out)
		if (e == nil) != (input == p+"\r\n"+p+"\r\n") || (e == nil && string(b) != p) || strings.Contains(out.String(), p) {
			t.Fatal("setup prompt")
		}
	}
}
