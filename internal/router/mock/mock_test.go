package mock

import (
	"beam2pk/internal/probe"
	"context"
	"testing"
)

func TestStop(t *testing.T) {
	var r probe.Session = &Router{Running: true, Result: probe.Result{MS: 24}}
	if !r.Alive() || r.Check(context.Background()).MS != 24 {
		t.Fatal("missing result")
	}
	r.Stop()
	if r.Alive() || r.Check(context.Background()).MS != 0 {
		t.Fatal("stale result")
	}
}
