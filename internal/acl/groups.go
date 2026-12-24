package acl

import (
	"slices"
	"strings"
)

// Resolve implements ResolveFunc (stream G; docs/PROTOCOL-M5.md
// "Groups"): a copy of d where every "idp:<g>" member of a group becomes
// the people members(g) returns. Only "user:<email>" entries count (any
// other string members returns is dropped), so an identity provider group
// can only ever add people, never tags, nodes or other groups. A group
// whose members all resolve to nobody stays defined and empty. idp: is only
// valid inside groups (Parse refuses it anywhere else), so nothing else
// changes. d is not modified; the copy shares every field but Groups.
func Resolve(d *Doc, members func(idpGroup string) []string) *Doc {
	if d == nil {
		return nil
	}
	c := *d
	if d.Groups == nil {
		return &c
	}
	c.Groups = make(map[string][]string, len(d.Groups))
	c.resolvedIdP = map[string][]string{}
	for name, ms := range d.Groups {
		out := make([]string, 0, len(ms))
		for _, m := range ms {
			g, ok := strings.CutPrefix(m, IdPPrefix)
			if !ok {
				out = append(out, m)
				continue
			}
			c.resolvedIdP[name] = append(c.resolvedIdP[name], g)
			if members == nil {
				continue
			}
			for _, u := range members(g) {
				if e, ok := strings.CutPrefix(u, "user:"); ok && validEmail(e) {
					out = append(out, u)
				}
			}
		}
		c.Groups[name] = dedupe(out)
	}
	return &c
}

// UsesIdP reports whether some group of d has an idp: member (then it
// depends on the identity provider's groups).
func UsesIdP(d *Doc) bool {
	if d == nil {
		return false
	}
	for _, ms := range d.Groups {
		for _, m := range ms {
			if strings.HasPrefix(m, IdPPrefix) {
				return true
			}
		}
	}
	return false
}

// idpTestOwner is the synthetic person an ACL test "from": "idp:<g>"
// stands for: someone in provider group g (and in no other). It is never a
// real owner (no "@": owners are emails), so it only exists inside RunTests.
func idpTestOwner(g string) string { return "user:~" + IdPPrefix + g }

// withIdPTestPeople is d as RunTests evaluates it: every group that has
// (or, resolved, had) idp:<g> also holds idpTestOwner(g), so a test can
// name a provider group instead of a person. d is not modified.
func withIdPTestPeople(d *Doc) *Doc {
	uses := false
	for _, t := range d.Tests {
		uses = uses || strings.HasPrefix(t.From, IdPPrefix) || strings.HasPrefix(t.To, IdPPrefix)
	}
	if !uses {
		return d
	}
	c := *d
	c.Groups = make(map[string][]string, len(d.Groups))
	for name, ms := range d.Groups {
		out := slices.Clone(ms)
		for _, m := range ms {
			if g, ok := strings.CutPrefix(m, IdPPrefix); ok {
				out = append(out, idpTestOwner(g))
			}
		}
		for _, g := range d.resolvedIdP[name] {
			out = append(out, idpTestOwner(g))
		}
		c.Groups[name] = dedupe(out)
	}
	return &c
}
