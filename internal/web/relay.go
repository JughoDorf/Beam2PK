package web

import (
	"context"
	"errors"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
)

var errNoExit = errors.New("В группе нет доступных узлов. Запустите «Пинг всех» для диагностики.")

func eligible(p subs.Profile) bool {
	return len(p.Members) == 1 && (p.Security == "TLS" || p.Security == "REALITY")
}

func relayNode(s *subs.Subscription, nodes []subs.Node) *subs.Node {
	if s.RelayID == "" {
		return nil
	}
	for _, p := range s.Profiles {
		if p.ID != s.RelayID || !eligible(p) {
			continue
		}
		i := p.Members[0]
		if i >= 0 && i < len(nodes) && nodes[i].TLS {
			return &nodes[i]
		}
	}
	return nil
}

func relayed(n subs.Node, hop *subs.Node) (subs.Node, bool) {
	if hop == nil || !n.TLS || !hop.TLS || n.Via != nil || hop.Via != nil || n.Name == hop.Name || (n.Host == hop.Host && n.Port == hop.Port) {
		return n, false
	}
	n.Via = hop
	return n, true
}

// Use a separate result set: a node shared by a healthy and an unavailable
// group must never displace a working one-hop route in the healthy group.
func (a *app) retryUnavailable(ctx context.Context, s *subs.Subscription, nodes []subs.Node, profiles []subs.Profile, slots map[int]int, first []probe.Result) map[int]probe.Result {
	hop := relayNode(s, nodes)
	if hop == nil || ctx.Err() != nil {
		return nil
	}
	var retry []subs.Node
	var index []int
	seen := map[int]bool{}
	for _, p := range profiles {
		ok := false
		for _, i := range p.Members {
			if r := first[slots[i]]; r.Accessible() {
				ok = true
				break
			}
		}
		if ok {
			continue
		}
		for _, i := range p.Members {
			if seen[i] {
				continue
			}
			seen[i] = true
			if n, allowed := relayed(nodes[i], hop); allowed {
				retry = append(retry, n)
				index = append(index, i)
			}
		}
	}
	if len(retry) == 0 {
		return nil
	}
	second, err := a.run(ctx, retry)
	if err != nil || len(second) != len(retry) {
		return nil
	}
	out := map[int]probe.Result{}
	for k, i := range index {
		out[i] = second[k]
	}
	return out
}

func (a *app) startWithRelay(ctx context.Context, options []subs.Node, hop *subs.Node, hint sample, expires int64) (probe.Session, probe.Result, string, error) {
	// Reuse a recent successful path for startup only, never its authorization.
	retryable := func(e error) bool {
		return errors.Is(e, probe.ErrAccess) || errors.Is(e, errNoExit) || errors.Is(e, probe.ErrAddress)
	}
	var via []subs.Node
	for _, n := range options {
		if v, ok := relayed(n, hop); ok {
			via = append(via, v)
		}
	}
	// Always retry the original path, even after a successful relayed probe.
	if hint.ViaRelay {
		hint.BestNode = ""
	}
	c, r, name, e := a.startGroup(ctx, options, hint.BestNode, expires)
	if len(via) == 0 || !retryable(e) || ctx.Err() != nil {
		return c, r, name, e
	}
	if expires > 0 && time.Now().Unix() >= expires {
		return nil, probe.Result{}, "", subs.ErrExpired
	}
	return a.startGroup(ctx, via, "", expires)
}
