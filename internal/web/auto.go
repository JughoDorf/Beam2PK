package web

import (
	"errors"

	"beam2pk/internal/subs"
)

var errMember = errors.New("Выберите сервер внутри профиля. Автоматическое переключение отключено.")

// A single exit is already explicit when its profile is selected. Never
// interpret a missing choice in an older multi-exit catalog as server #1.
func memberIndex(p subs.Profile, member int) (int, bool) {
	if len(p.Members) == 1 && member == 0 {
		return p.Members[0], true
	}
	if member < 1 || member > len(p.Members) {
		return 0, false
	}
	return p.Members[member-1], true
}

// Ordinals are valid only in the revision the user saw. Match by normalized
// destination, including TLS, SNI, port, transport and all supported options.
// A renewed UUID is accepted only for an unambiguous unchanged destination.
func matchMember(old subs.Profile, member int, saved []subs.Node, next subs.Profile, fresh []subs.Node) (int, bool) {
	i, ok := memberIndex(old, member)
	if !ok || i < 0 || i >= len(saved) {
		return 0, false
	}
	unique := func(p subs.Profile, nodes []subs.Node, credentials bool) int {
		found := 0
		for pos, j := range p.Members {
			if j < 0 || j >= len(nodes) {
				return 0
			}
			n := nodes[j]
			if !credentials {
				n.Name, n.UUID = saved[i].Name, saved[i].UUID
			}
			if sameCatalogNode(&saved[i], &n) {
				if found != 0 {
					return 0
				}
				found = pos + 1
			}
		}
		return found
	}
	pos := unique(next, fresh, true)
	if pos == 0 && unique(old, saved, false) != 0 {
		pos = unique(next, fresh, false)
	}
	if pos == 0 {
		return 0, false
	}
	if len(next.Members) == 1 {
		pos = 0
	}
	return pos, true
}

func pinSelected(s *subs.Subscription, p *subs.Profile, nodes []subs.Node, member int) error {
	if p.ID != s.Selected {
		return nil
	}
	i, ok := memberIndex(*p, member)
	if !ok || i < 0 || i >= len(nodes) || nodes[i].Name == "" {
		return errMember
	}
	p.Pinned = nodes[i].Name
	return nil
}
