package web

import (
	"context"
	"errors"
	"sort"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
)

// Explicitly requested actions only. Never change a manually chosen profile.
func (a *app) autoStart(ctx context.Context, s *subs.Subscription) (bool, string, error) {
	if a.trial == nil {
		a.live = nil
	}
	a.conn = connection{}
	profiles := append([]subs.Profile(nil), s.Profiles...)
	var next *subs.Subscription
	if a.trial != nil && s.Kind == "url" {
		next = new(subs.Subscription)
	}
	nodes, e := a.verifyProvider(ctx, s, next, profiles...)
	if e != nil {
		return false, "", e
	}
	if nodes == nil {
		return true, "", nil
	}
	if next != nil && len(next.Nodes) > 0 {
		// Stage a replacement only after the actual new route works. A failed
		// request, TLS check, disk write or library commit keeps the old file.
		_, _, err := a.chooseVerified(ctx, next, next.Profiles, nodes)
		if err != nil || !a.active() || ctx.Err() != nil {
			a.stop("Обновлённые серверы не прошли проверку. Сохранён предыдущий список.")
			a.live = nil
			if err != nil {
				return false, "", err
			}
			failure(s, errors.New(a.conn.message))
			return true, "", nil
		}
		if next.Stage(a.dir) != nil {
			a.stop(errDisk.Error())
			a.live = nil
			return false, "", errDisk
		}
		old := s.Provider
		*s = *next
		return true, old, nil
	}
	return a.chooseVerified(ctx, s, profiles, nodes)
}

func (a *app) chooseVerified(parent context.Context, s *subs.Subscription, profiles []subs.Profile, nodes []subs.Node) (bool, string, error) {
	ctx, cancel := context.WithTimeout(parent, 80*time.Second)
	defer cancel()
	if a.trial != nil && !s.NativeXray {
		return a.routerConnect(ctx, s, profiles, nodes, true, sample{})
	}
	var runner *probe.Runner
	if s.NativeXray {
		r, e := a.nativeRunner(s)
		if e != nil {
			return false, "", e
		}
		cached := r.WithBatchCache()
		runner = &cached
	}
	a.live = nil
	if _, _, e := a.measureVerified(ctx, s, profiles, nodes, true, runner); e != nil {
		return false, "", e
	}
	var choices []subs.Profile
	for _, p := range profiles {
		if a.recent(s, p.ID).Accessible() {
			choices = append(choices, p)
		}
	}
	sort.SliceStable(choices, func(i, j int) bool {
		x, y := a.live[choices[i].ID], a.live[choices[j].ID]
		if x.ViaRelay != y.ViaRelay {
			return !x.ViaRelay
		}
		if x.MS != y.MS {
			return x.MS < y.MS
		}
		return len(choices[i].Members) < len(choices[j].Members)
	})
	tried := map[struct {
		index int
		relay bool
	}]probe.Result{}
	for _, p := range choices {
		if ctx.Err() != nil {
			break
		}
		if !canProbe(s) {
			return true, "", nil
		}
		hint := a.live[p.ID]
		var session probe.Session
		var result probe.Result
		var err error
		best := hint.BestNode
		if runner != nil {
			session, result, best, err = runner.StartXray(ctx, p, nodes, s.ProviderRules, a.port, s.Expires)
		} else {
			candidates := hint.candidates
			if len(candidates) == 0 && len(p.Members) == 1 {
				candidates = []rankedNode{{p.Members[0], hint.MS}}
			}
			sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].ms < candidates[j].ms })
			for _, choice := range candidates {
				if ctx.Err() != nil || !canProbe(s) {
					break
				}
				k := struct {
					index int
					relay bool
				}{choice.index, hint.ViaRelay}
				if prev, ok := tried[k]; ok {
					result = prev
					err = probe.ErrAccess
					continue
				}
				n := nodes[choice.index]
				best = n.Name
				if hint.ViaRelay {
					var ok bool
					n, ok = relayed(n, relayNode(s, nodes))
					if !ok {
						continue
					}
				}
				session, result, err = a.start(ctx, n, a.port, s.Expires)
				if !errors.Is(err, probe.ErrAccess) && !errors.Is(err, probe.ErrAddress) {
					break
				}
				if session != nil {
					session.Stop()
					session = nil
				}
				tried[k] = result
			}
		}
		if ctx.Err() != nil || !canProbe(s) || err != nil || session == nil || !session.Alive() || !result.Accessible() || result.ViaRelay != hint.ViaRelay {
			if session != nil {
				session.Stop()
			}
			if ctx.Err() != nil {
				break
			}
			if err != nil && !errors.Is(err, probe.ErrAccess) && !errors.Is(err, probe.ErrAddress) && !errors.Is(err, probe.ErrProfile) {
				return false, "", err
			}
			if err == nil {
				err = probe.ErrAccess
			}
			a.recordFailure(p.ID, result, err)
			continue
		}
		s.Selected = p.ID
		a.conn = connection{core: session, automatic: true, omitted: result.Omitted, viaRelay: result.ViaRelay, since: time.Now().Unix(), expires: s.Expires, best: best}
		a.confirm(p.ID, result)
		return true, "", nil
	}
	if ctx.Err() != nil {
		return false, "", errors.New("Автоподбор прерван или истекло время проверки. Прокси остановлен.")
	}
	a.conn = connection{message: "Ни один профиль не подтвердил доступ через VLESS. Прокси остановлен."}
	return s.Kind == "url", "", nil
}
