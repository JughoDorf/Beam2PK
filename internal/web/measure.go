package web

import (
	"context"
	"errors"
	"reflect"
	"slices"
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
	Partial bool // A single successful exit does not measure the remaining group members.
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
	if !canProbe(s) || s.Status() == "unknown" || !v.fresh(time.Now().Unix()) {
		return sample{}
	}
	return v
}

func (v sample) fresh(now int64) bool {
	return v.At > 0 && v.At <= now && now-v.At < lifetime
}

// Under a.mu, once per snapshot. Release expired candidate lists without
// a background sweeper. Never return the map to the HTTP encoder.
func (a *app) recentSamples(s *subs.Subscription, now int64) map[string]sample {
	if !canProbe(s) || s.Status() == "unknown" {
		a.live = nil
		return nil
	}
	for id, v := range a.live {
		if !v.fresh(now) {
			delete(a.live, id)
		}
	}
	if len(a.live) == 0 {
		a.live = nil
	}
	return a.live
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
	return a.measureRoutes(ctx, s, only, false)
}

func (a *app) measureRoutes(ctx context.Context, s *subs.Subscription, only string, allowRelay bool) (bool, string, error) {
	if !canProbe(s) {
		return false, "", errAction
	}
	var profiles []subs.Profile
	for _, p := range s.Profiles {
		if only == "" || p.ID == only {
			if len(p.Members) > 1 && (p.ID != s.Selected || s.Member == 0) {
				if only != "" {
					return false, "", errMember
				}
				continue
			}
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
	if !s.NativeXray {
		for i, p := range profiles {
			if p.Pinned != "" {
				for _, j := range p.Members {
					if j >= 0 && j < len(nodes) && nodes[j].Name == p.Pinned {
						profiles[i].Members = []int{j}
						break
					}
				}
			}
		}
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
		if a.trial != nil || errors.Is(e, probe.ErrCoreSlow) || errors.Is(e, probe.ErrCoreHandshake) {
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

const profilesChanged = "Список профилей изменился. Обновите подписку и проверьте выбор профиля."

var errCatalogChanged = errors.New(profilesChanged)
var errLocalCatalog = errors.New("Не удалось прочитать сохранённые профили. Проверьте накопитель или восстановите копию данных.")

// A provider may reorder profiles, renew a UUID or add unrelated servers.
// Only request-local copies can refer to the freshly downloaded generation.
func bindFreshProfiles(s, fresh *subs.Subscription, saved []subs.Node, targets []subs.Profile) bool {
	if len(targets) == 0 || !canProbe(s) || !canProbe(fresh) ||
		fresh.Kind != "url" || fresh.Source != s.Source || !sameFormat(fresh.Format, s.Format) || len(fresh.Nodes) == 0 {
		return false
	}
	pairs := pairProfiles(s.Profiles, saved, fresh)
	for i, p := range targets {
		q := pairs[p.Name]
		if q == nil || len(q.Members) == 0 || s.NativeXray && len(q.XrayJSON) == 0 {
			return false
		}
		next := *q
		next.ID, next.Favorite = p.ID, p.Favorite
		if p.ID == s.Selected {
			member, ok := matchMember(p, s.Member, saved, next, fresh.Nodes)
			if !ok || pinSelected(s, &next, fresh.Nodes, member) != nil {
				return false
			}
		} else {
			// A latency result must not be attributed to a different server.
			a, b := nativeMembers(p, saved), nativeMembers(next, fresh.Nodes)
			if len(a) == 0 || !slices.Equal(a, b) {
				return false
			}
		}
		targets[i] = next
	}
	return true
}

// A nil list without an error means that the new refusal must be persisted.
func (a *app) verifiedNodes(ctx context.Context, s *subs.Subscription, targets ...subs.Profile) ([]subs.Node, error) {
	return a.verifyProvider(ctx, s, false, targets...)
}

// Only a manual refresh can replace the catalog.
func (a *app) verifyProvider(ctx context.Context, s *subs.Subscription, launch bool, targets ...subs.Profile) ([]subs.Node, error) {
	// Measurements return the updated subscription. Router launches also
	// need the typed reason for retry scheduling, never parsed UI text.
	reject := func(err error) ([]subs.Node, error) {
		a.live = nil
		failure(s, err)
		if launch {
			return nil, err
		}
		a.noteFailure(err)
		return nil, nil
	}
	nodes, e := s.ProviderNodes(a.dir)
	if e != nil {
		a.live = nil
		return nil, errLocalCatalog
	}
	for i := range targets {
		if err := pinSelected(s, &targets[i], nodes, s.Member); err != nil {
			return nil, err
		}
	}
	if s.NativeXray && (s.Kind != "url" || s.Format != "Xray JSON") {
		return nil, probe.ErrProfile
	}
	if s.Kind == "url" {
		// Never send a cached credential to a node after a failed provider check.
		fresh, err := a.fetchSubscription(ctx, s.Source)
		if ctx.Err() != nil {
			if launch {
				return nil, ctx.Err()
			}
			return nil, errors.New("Проверка отменена.")
		}
		if err != nil {
			return reject(err)
		}
		if fresh.Kind != "url" || !sameFormat(fresh.Format, s.Format) ||
			fresh.Source != s.Source || !canProbe(&fresh) {
			return reject(errCatalogChanged)
		}
		pairs := verifiedProfiles(s.Profiles, nodes, &fresh)
		rotated := pairs == nil
		if rotated {
			a.live = nil
			if a.trial == nil || !a.trial.Profiles() || !bindFreshProfiles(s, &fresh, nodes, targets) {
				return reject(errCatalogChanged)
			}
			nodes = fresh.Nodes
		}
		if a.conn.core != nil && s.NativeXray && a.trial.Profiles() {
			// A running local proxy cannot adopt new credentials in place.
			verified := false
			for _, p := range targets {
				if p.ID == s.Selected && len(a.conn.members) > 0 {
					verified = slices.Equal(a.conn.members, nativeMembers(p, nodes))
				}
			}
			if !verified {
				return reject(errCatalogChanged)
			}
		}
		s.Checked = time.Now().Unix()
		s.Used = fresh.Used
		s.UsageKnown = fresh.UsageKnown
		s.Total = fresh.Total
		s.Expires = fresh.Expires
		s.Notice = ""
		s.Access = ""
		if s.NativeXray && !rotated {
			for i, p := range targets {
				q := pairs[p.Name]
				if q == nil || len(q.XrayJSON) == 0 {
					return nil, probe.ErrProfile
				}
				targets[i].XrayJSON = q.XrayJSON
			}
		}
	}
	return nodes, nil
}

// YAML omits an empty ALPN list. Compare it like an absent list without
// modifying the provider's JSON, stored node names or credential checks.
func sameCatalogNode(a, b *subs.Node) bool {
	if len(a.ALPN) == 0 && len(b.ALPN) == 0 && (a.ALPN == nil) != (b.ALPN == nil) {
		left, right := *a, *b
		left.ALPN, right.ALPN = nil, nil
		return reflect.DeepEqual(left, right)
	}
	return reflect.DeepEqual(a, b)
}
