package web

import (
	"bytes"
	"slices"
	"strconv"
	"strings"

	"beam2pk/internal/subs"
)

const chooseAgain = "Прежний профиль или сервер исчез, изменился или совпадает с несколькими записями. Выберите профиль и сервер вручную."
const formatChanged = "Для нового формата используется другое ядро. Выберите сервер и проверьте настройки маршрутизации перед подключением."

// Some providers change the wrapper of an otherwise identical URI list.
// Never switch engines or accept a native document as a flat list here.
func sameFormat(a, b string) bool {
	links := func(v string) bool { return v == "Base64" || v == "VLESS" || v == "VLESS JSON" }
	return a == b || links(a) && links(b)
}

// Suffixes are assigned in order of arrival. They cannot identify a
// destination across two downloads, even if the labels look identical.
func profileBase(name string) (string, bool) {
	base := name
	if pos := strings.LastIndex(base, " · "); pos >= 0 {
		if suffix, err := strconv.Atoi(base[pos+len(" · "):]); err == nil && suffix >= 2 {
			base = base[:pos]
		}
	}
	if number, ok := strings.CutPrefix(base, "Профиль "); ok {
		if _, err := strconv.Atoi(number); err == nil {
			return "", false
		}
	}
	return base, base == name && base != ""
}

// Only bind a changed credential by a unique provider-supplied label.
func namedProfiles(profiles []subs.Profile) map[string]*subs.Profile {
	index := make(map[string]*subs.Profile, len(profiles))
	for i := range profiles {
		p := &profiles[i]
		base, named := profileBase(p.Name)
		if _, exists := index[base]; exists || !named {
			index[base] = nil
			continue
		}
		index[base] = p
	}
	return index
}

type memberKey struct{ base, country, members string }

func profileMemberKey(p *subs.Profile, nodes []subs.Node) (memberKey, bool) {
	members := nativeMembers(*p, nodes)
	if len(members) == 0 {
		return memberKey{}, false
	}
	base, _ := profileBase(p.Name)
	return memberKey{base, p.Country, strings.Join(members, "\x00")}, true
}

// For repeated or generated labels, match the entire normalized member
// set exactly once on BOTH sides. The full node comparison at launch is
// still mandatory. A saved name or favorite is never proof of access.
func ambiguousProfiles(profiles []subs.Profile, nodes []subs.Node, own, other map[string]*subs.Profile) map[memberKey]*subs.Profile {
	var index map[memberKey]*subs.Profile
	for i := range profiles {
		p := &profiles[i]
		if own[p.Name] != nil && other[p.Name] != nil {
			continue
		}
		k, ok := profileMemberKey(p, nodes)
		if !ok {
			continue
		}
		if index == nil {
			index = make(map[memberKey]*subs.Profile)
		}
		if _, exists := index[k]; exists {
			index[k] = nil
		} else {
			index[k] = p
		}
	}
	return index
}

// Return the new profile for each matched old display name. Names are
// unique within one catalog, including ordinal suffixes.
func pairProfiles(old []subs.Profile, nodes []subs.Node, fresh *subs.Subscription) map[string]*subs.Profile {
	previous, next := namedProfiles(old), namedProfiles(fresh.Profiles)
	pairs := make(map[string]*subs.Profile, len(old))
	for name, p := range previous {
		if q := next[name]; p != nil && q != nil && p.Country == q.Country {
			pairs[p.Name] = q
		}
	}
	if len(pairs) == len(old) {
		return pairs
	}
	a := ambiguousProfiles(old, nodes, previous, next)
	b := ambiguousProfiles(fresh.Profiles, fresh.Nodes, next, previous)
	for k, p := range a {
		if q := b[k]; p != nil && q != nil {
			pairs[p.Name] = q
		}
	}
	return pairs
}

// Map fresh indices to the on-disk generation. Reject repeated, missing
// or modified nodes even when their saved display keys happen to match.
func nodeOrder(saved, fresh []subs.Node) []int {
	if len(saved) == 0 || len(saved) != len(fresh) {
		return nil
	}
	order := make([]int, len(fresh))
	byName := make(map[string]int, len(saved))
	for i := range saved {
		byName[saved[i].Name] = i
	}
	for i := range fresh {
		j, ok := byName[fresh[i].Name]
		if !ok || !sameCatalogNode(&saved[j], &fresh[i]) {
			return nil
		}
		order[i] = j
		delete(byName, fresh[i].Name)
	}
	return order
}

// Restore saved indices only after validating the whole permutation.
func reuseNodes(saved []subs.Node, v *subs.Subscription) bool {
	order := nodeOrder(saved, v.Nodes)
	if order == nil {
		return false
	}
	for _, p := range v.Profiles {
		for _, i := range p.Members {
			if i < 0 || i >= len(order) {
				return false
			}
		}
	}
	for i := range v.Profiles {
		p := &v.Profiles[i]
		for j, id := range p.Members {
			p.Members[j] = order[id]
		}
		p.XrayJSON = nil
	}
	v.Nodes = nil
	return true
}

// Return original-to-fresh document bindings only if every member and
// connection parameter is unchanged. No cross-generation indices escape.
func verifiedProfiles(saved []subs.Profile, nodes []subs.Node, fresh *subs.Subscription) map[string]*subs.Profile {
	if len(saved) != len(fresh.Profiles) || nodeOrder(nodes, fresh.Nodes) == nil {
		return nil
	}
	pairs := pairProfiles(saved, nodes, fresh)
	// If multiple documents have the same label AND members, rechecking
	// an explicit choice is safe only when their original JSON is identical.
	// Never infer a new selection or favorite from such a tie on refresh.
	if len(pairs) != len(saved) {
		byName := make(map[string]*subs.Profile, len(fresh.Profiles))
		docs := map[memberKey][]byte{}
		for i := range fresh.Profiles {
			q := &fresh.Profiles[i]
			k, ok := profileMemberKey(q, fresh.Nodes)
			if !ok {
				return nil
			}
			if doc, seen := docs[k]; seen && !bytes.Equal(doc, q.XrayJSON) {
				return nil
			}
			docs[k] = q.XrayJSON
			byName[q.Name] = q
		}
		for _, p := range saved {
			if pairs[p.Name] == nil {
				q := byName[p.Name]
				if q == nil || p.Country != q.Country {
					return nil
				}
				pairs[p.Name] = q
			}
		}
	}
	seen := make(map[*subs.Profile]bool, len(saved))
	for _, p := range saved {
		q := pairs[p.Name]
		if q == nil || seen[q] || len(p.Members) == 0 || len(p.Members) != len(q.Members) {
			return nil
		}
		seen[q] = true
		if len(p.Members) == 1 {
			i, j := p.Members[0], q.Members[0]
			if i < 0 || i >= len(nodes) || j < 0 || j >= len(fresh.Nodes) || nodes[i].Name != fresh.Nodes[j].Name {
				return nil
			}
			continue
		}
		a, b := nativeMembers(p, nodes), nativeMembers(*q, fresh.Nodes)
		if a == nil || !slices.Equal(a, b) {
			return nil
		}
	}
	return pairs
}
