package keenetic

import (
	"context"
	"testing"
)

func TestLocalNoNetwork(t *testing.T) {
	a := Local()
	a.run = func(string) (string, error) { t.Fatal("command issued in local mode"); return "", nil }
	if !a.LocalOnly() || a.Dry(context.Background()) != ErrConflict || a.Run(context.Background(), nil, nil) != ErrConflict {
		t.Fatal("trial permitted")
	}
}
