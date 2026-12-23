package web

import (
	"context"
	"errors"
	"sort"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
)

// Only called after verifiedNodes. Remember the profile owning each candidate,
// never credentials or authorization. The requested group bounds manual choice.
type exit struct {
	index           int
	profile         string
	priority, delay int
}

func (a *app) routerQueue(s *subs.Subscription, profiles []subs.Profile, nodes []subs.Node, manual sample) ([]exit, error) {
	var order []exit
	for _, p := range profiles {
		hint := a.recent(s, p.ID)
		if manual.At != 0 {
			hint = manual
		}
		for _, i := range p.Members {
			if i < 0 || i >= len(nodes) {
				return nil, subs.ErrFormat
			}
			if (!a.trial.LocalOnly() && !nodes[i].UDP) || nodes[i].Via != nil {
				continue
			}
			v := exit{index: i, profile: p.ID, priority: 3}
			switch {
			case hint.Accessible() && !hint.ViaRelay && hint.BestNode == nodes[i].Name:
				v.priority = 0
				v.delay = hint.MS
			case hint.Problem != "" && len(p.Members) == 1:
				v.priority = 4
			case s.Selected == p.ID:
				v.priority = 1
			case p.Favorite:
				v.priority = 2
			}
			order = append(order, v)
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		x, y := order[i], order[j]
		if x.priority != y.priority {
			return x.priority < y.priority
		}
		return x.delay < y.delay
	})
	seen := make([]bool, len(nodes))
	q := order[:0]
	for _, v := range order {
		if !seen[v.index] {
			q = append(q, v)
			seen[v.index] = true
		}
	}
	if len(q) == 0 {
		return nil, probe.ErrProfile
	}
	return q, nil
}

// Try the preferred node directly in the final process. Only if that fails
// probe small batches, one core at a time. Never use a batch result as proof
// of connectivity in the final session.
func (a *app) routerConnect(ctx context.Context, s *subs.Subscription, profiles []subs.Profile, nodes []subs.Node, auto bool, manual sample) (bool, string, error) {
	q, e := a.routerQueue(s, profiles, nodes, manual)
	if e != nil {
		return false, "", e
	}
	last := errNoExit
	first := true
	for len(q) > 0 && ctx.Err() == nil && canProbe(s) {
		count := 1
		if !first {
			count = min(len(q), 4)
		}
		first = false
		candidates := q[:count]
		q = q[count:]
		if count > 1 {
			batch := make([]subs.Node, count)
			for i, x := range candidates {
				batch[i] = nodes[x.index]
			}
			measured, err := a.run(ctx, batch)
			if err != nil {
				return false, "", err
			}
			if len(measured) != count {
				return false, "", probe.ErrCore
			}
			valid := candidates[:0]
			for i, x := range candidates {
				if r := measured[i]; r.Accessible() && !r.ViaRelay {
					x.delay = r.MS
					valid = append(valid, x)
				}
			}
			candidates = valid
			sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].delay < candidates[j].delay })
		}
		for _, x := range candidates {
			if ctx.Err() != nil || !canProbe(s) {
				break
			}
			n := nodes[x.index]
			handle, r, err := a.start(ctx, n, a.port, s.Expires)
			if err == nil && ctx.Err() == nil && canProbe(s) && handle != nil && handle.Alive() && r.Accessible() && !r.ViaRelay {
				changed := s.Selected != x.profile
				s.Selected = x.profile
				a.conn = connection{core: handle, automatic: auto, since: time.Now().Unix(), expires: s.Expires, best: n.Name}
				a.confirm(x.profile, r)
				return changed || s.Kind == "url", "", nil
			}
			if handle != nil {
				handle.Stop()
			}
			if err == nil {
				err = probe.ErrAccess
			}
			if !errors.Is(err, probe.ErrAccess) && !errors.Is(err, probe.ErrAddress) && !errors.Is(err, probe.ErrProfile) {
				return false, "", err
			}
			last = err
			// A failure of one member says nothing about the rest of its group.
			for _, p := range profiles {
				if len(p.Members) == 1 && p.Members[0] == x.index {
					a.recordFailure(p.ID, r, err)
				}
			}
		}
	}
	if ctx.Err() != nil {
		return false, "", errors.New("Подключение отменено или истекло время проверки. Прокси остановлен.")
	}
	if !canProbe(s) {
		return true, "", nil
	}
	if !auto && len(profiles) == 1 && len(profiles[0].Members) == 1 {
		return false, "", last
	}
	a.conn = connection{message: errNoExit.Error()}
	return s.Kind == "url", "", nil
}
