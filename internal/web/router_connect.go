package web

import (
	"context"
	"errors"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
)

var errUnsupportedNode = errors.New("Для перехвата нужен сервер с UDP без промежуточного узла. Выберите его вручную.")

// The only exit supplied to Mihomo is the manually selected one. Samples,
// favorites and previous failures have no effect on the connection.
func (a *app) mihomoExit(ctx context.Context, s *subs.Subscription, target subs.Profile, nodes []subs.Node, exclude string,
	start func(context.Context, subs.Node) (probe.Session, probe.Result, error)) (probe.Session, probe.Result, string, error) {
	if target.ID != s.Selected || exclude != "" {
		return nil, probe.Result{}, "", errMember
	}
	if target.Pinned == "" {
		if err := pinSelected(s, &target, nodes, s.Member); err != nil {
			return nil, probe.Result{}, "", err
		}
	}
	for _, i := range target.Members {
		if i < 0 || i >= len(nodes) {
			return nil, probe.Result{}, "", subs.ErrFormat
		}
		n := nodes[i]
		if n.Name != target.Pinned {
			continue
		}
		if (!a.trial.LocalOnly() && !n.UDP) || n.Via != nil {
			return nil, probe.Result{}, "", errUnsupportedNode
		}
		if ctx.Err() != nil {
			return nil, probe.Result{}, "", ctx.Err()
		}
		if !canProbe(s) {
			return nil, probe.Result{}, "", subs.ErrExpired
		}
		session, res, err := start(ctx, n)
		if err == nil && ctx.Err() == nil && canProbe(s) && session != nil && session.Alive() && res.Accessible() && !res.ViaRelay {
			return session, res, n.Name, nil
		}
		if session != nil {
			session.Stop()
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		} else if err == nil {
			err = probe.ErrAccess
		}
		return nil, res, "", err
	}
	return nil, probe.Result{}, "", errCatalogChanged
}

func (a *app) routerConnect(ctx context.Context, s *subs.Subscription, profiles []subs.Profile, nodes []subs.Node, auto bool, _ sample) (bool, string, error) {
	if auto || len(profiles) != 1 {
		return false, "", errMember
	}
	target := profiles[0]
	handle, r, name, err := a.mihomoExit(ctx, s, target, nodes, "", func(ctx context.Context, n subs.Node) (probe.Session, probe.Result, error) {
		return a.start(ctx, n, a.port, s.Expires)
	})
	if err != nil {
		a.recordFailure(target.ID, r, err)
		return false, "", err
	}
	a.conn = connection{core: handle, since: time.Now().Unix(), expires: s.Expires, best: name}
	a.confirm(target.ID, r)
	return s.Kind == "url", "", nil
}
