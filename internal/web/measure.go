package web

import (
	"context"
	"errors"
	"reflect"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
)

// Live measurements never enter the persistent library.
type sample struct {
	OnlyDirect    bool
	DirectProblem string
	Issues        map[string]int
	BestNode      string
	candidates    []rankedNode
	probe.Result
	Session bool
	At      int64
	Passed  int
}
type rankedNode struct{ index, ms int }
type measureFunc func(context.Context, []subs.Node) ([]probe.Result, error)

const lifetime = 120

func canProbe(s *subs.Subscription) bool {
	if s == nil || s.Kind != "local" && s.Kind != "url" {
		return false
	}
	switch s.Status() {
	case "disabled", "revoked", "expired":
		return false
	}
	return true
}
func (a *app) recent(s *subs.Subscription, id string) sample {
	v := a.live[id]
	if !canProbe(s) || s.Status() == "unknown" || time.Now().Unix()-v.At >= lifetime {
		return sample{}
	}
	return v
}
func failure(s *subs.Subscription, e error) {
	s.Checked = time.Now().Unix()
	s.Access = "unknown"
	s.Notice = e.Error()
	if errors.Is(e, subs.ErrDenied) {
		s.Revoked = true
	}
	if errors.Is(e, subs.ErrExpired) {
		s.Expires = s.Checked
	}
}

func (a *app) measure(ctx context.Context, s *subs.Subscription, only string) (bool, string, error) {
	return a.measureRoutes(ctx, s, only, true)
}

func (a *app) measureRoutes(ctx context.Context, s *subs.Subscription, only string, allowRelay bool) (bool, string, error) {
	if !canProbe(s) {
		return false, "", errAction
	}
	var profiles []subs.Profile
	for _, p := range s.Profiles {
		if only == "" || p.ID == only {
			profiles = append(profiles, p)
		}
	}
	if len(profiles) == 0 {
		return false, "", errAction
	}
	if only == "" {
		a.live = nil
	} else {
		delete(a.live, only)
	}
	nodes, e := a.verifiedNodes(ctx, s, profiles...)
	if e != nil {
		return false, "", e
	}
	if nodes == nil {
		return true, "", nil
	}
	return a.measureVerified(ctx, s, profiles, nodes, allowRelay, nil)
}

func (a *app) measureVerified(ctx context.Context, s *subs.Subscription, profiles []subs.Profile, nodes []subs.Node, allowRelay bool, batch *probe.Runner) (bool, string, error) {
	measureCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	if s.NativeXray {
		if batch == nil {
			runner, err := a.nativeRunner(s)
			if err != nil {
				return false, "", err
			}
			batch = &runner
		}
		results, err := batch.MeasureXray(measureCtx, profiles, nodes, s.ProviderRules)
		if measureCtx.Err() != nil {
			return false, "", errors.New("Проверка Xray отменена или истекло время. Попробуйте проверить один профиль.")
		}
		if err != nil {
			return false, "", err
		}
		if a.live == nil {
			a.live = map[string]sample{}
		}
		now := time.Now().Unix()
		for id, v := range results {
			v.Result.Omitted = v.Skipped
			a.live[id] = sample{OnlyDirect: true, At: now, BestNode: v.Best, Passed: v.Passed, Issues: v.Issues, Result: v.Result}
		}
		return true, "", nil
	}
	slots := map[int]int{}
	var unique []subs.Node
	for _, p := range profiles {
		for _, i := range p.Members {
			if i < 0 || i >= len(nodes) {
				return false, "", subs.ErrFormat
			}
			if _, exists := slots[i]; !exists {
				slots[i] = len(unique)
				unique = append(unique, nodes[i])
			}
		}
	}
	measured, e := a.run(measureCtx, unique)
	if e != nil {
		if a.trial != nil {
			return false, "", e
		}
		return false, "", probe.ErrCore
	}
	if ctx.Err() != nil {
		return false, "", errors.New("Проверка отменена.")
	}
	if len(measured) != len(unique) {
		return false, "", probe.ErrCore
	}
	var retries map[int]probe.Result
	if allowRelay {
		retries = a.retryUnavailable(measureCtx, s, nodes, profiles, slots, measured)
	}
	if ctx.Err() != nil {
		return false, "", errors.New("Проверка отменена.")
	}
	if a.live == nil {
		a.live = map[string]sample{}
	}
	now := time.Now().Unix()
	for _, p := range profiles {
		value := sample{At: now, OnlyDirect: !allowRelay}
		useRetry := len(retries) > 0
		if useRetry {
			for _, i := range p.Members {
				if v := measured[slots[i]]; v.Accessible() {
					useRetry = false
					break
				}
			}
		}
		for _, i := range p.Members {
			v := measured[slots[i]]
			if useRetry {
				if r, ok := retries[i]; ok {
					v = r
				}
			}
			if v.Accessible() {
				value.Passed++
				if len(p.Members) > 1 {
					value.candidates = append(value.candidates, rankedNode{i, v.MS})
				}
				if value.MS == 0 || value.MS > v.MS {
					value.Result = v
					value.BestNode = nodes[i].Name
					value.DirectProblem = measured[slots[i]].Problem
				}
			} else {
				reason := v.Problem
				if reason == "" {
					reason = probe.Failed
				}
				if value.Issues == nil {
					value.Issues = make(map[string]int)
				}
				value.Issues[reason]++
				if value.MS == 0 {
					value.Result = v
					value.MS = 0
					value.Problem = reason
					if len(value.Issues) > 1 {
						value.Problem = "mixed"
					}
				}
			}
		}
		a.live[p.ID] = value
	}
	return s.Kind == "url", "", nil
}

const profilesChanged = "Провайдер изменил профили. Обновите подписку и повторите проверку."

// A nil list without an error means that the new refusal must be persisted.
func (a *app) verifiedNodes(ctx context.Context, s *subs.Subscription, targets ...subs.Profile) ([]subs.Node, error) {
	return a.verifyProvider(ctx, s, nil, targets...)
}

// Only an explicit automatic start may propose a rotation. Manual starts,
// measurements and LAN trials must keep the selection pinned.
func (a *app) verifyProvider(ctx context.Context, s *subs.Subscription, rotation *subs.Subscription, targets ...subs.Profile) ([]subs.Node, error) {
	nodes, e := s.ProviderNodes(a.dir)
	if e != nil {
		a.live = nil
		return nil, errors.New("Локальная копия профилей повреждена. Обновите подписку.")
	}
	if s.NativeXray && (s.Kind != "url" || s.Format != "Xray JSON") {
		return nil, probe.ErrProfile
	}
	if s.Kind == "url" {
		// Never send a cached credential to a node after a failed provider check.
		fresh, err := a.fetch(ctx, s.Source)
		if ctx.Err() != nil {
			return nil, errors.New("Проверка отменена.")
		}
		if err != nil {
			a.live = nil
			failure(s, err)
			return nil, nil
		}
		if !sameProfiles(s.Profiles, nodes, fresh) {
			a.live = nil
			if rotation != nil && fresh.Kind == "url" && fresh.Source == s.Source && fresh.Format == s.Format &&
				len(fresh.Nodes) > 0 && len(fresh.Profiles) > 0 && canProbe(&fresh) {
				retainChoices(s, &fresh, time.Now().Unix())
				a.policy(&fresh)
				*rotation = fresh
				return fresh.Nodes, nil
			}
			failure(s, errors.New(profilesChanged))
			return nil, nil
		}
		s.Checked = time.Now().Unix()
		s.Used = fresh.Used
		s.Total = fresh.Total
		s.Expires = fresh.Expires
		s.Notice = ""
		s.Access = ""
		if s.NativeXray {
			docs := map[string][]byte{}
			for _, p := range fresh.Profiles {
				docs[p.Name] = p.XrayJSON
			}
			for i, p := range targets {
				if len(docs[p.Name]) == 0 {
					return nil, probe.ErrProfile
				}
				targets[i].XrayJSON = docs[p.Name]
			}
		}
	}
	return nodes, nil
}

func sameNodes(saved, fresh []subs.Node) bool {
	return len(saved) > 0 && reflect.DeepEqual(saved, fresh)
}

// Node names are derived from normalized connection parameters during import.
// Provider reordering is harmless, while a changed credential requires a refresh.
func sameProfiles(saved []subs.Profile, nodes []subs.Node, fresh subs.Subscription) bool {
	if len(saved) != len(fresh.Profiles) || len(nodes) != len(fresh.Nodes) {
		return false
	}
	current := make(map[string]int, len(fresh.Nodes))
	for i, n := range fresh.Nodes {
		current[n.Name] = i
	}
	for _, n := range nodes {
		i, ok := current[n.Name]
		if !ok || !reflect.DeepEqual(n, fresh.Nodes[i]) {
			return false
		}
	}
	byName := make(map[string]subs.Profile, len(fresh.Profiles))
	for _, q := range fresh.Profiles {
		byName[q.Name] = q
	}
	for _, p := range saved {
		q, ok := byName[p.Name]
		if !ok || q.Country != p.Country || len(p.Members) != len(q.Members) {
			return false
		}
		keys := map[string]bool{}
		for _, i := range q.Members {
			if i < 0 || i >= len(fresh.Nodes) {
				return false
			}
			keys[fresh.Nodes[i].Name] = true
		}
		for _, i := range p.Members {
			if i < 0 || i >= len(nodes) || !keys[nodes[i].Name] {
				return false
			}
		}
	}
	return true
}
