// Code generated from internal/policy/compute.go at tag m5.1 (identifiers
// prefixed with m51) for SP10: M6 Compute against M5.1 Compute on the same
// input, in the same process. DO NOT EDIT.

package policy

import (
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// m51Compute returns self's view of the network: one View per peer self may
// exchange traffic with, sorted by peer name (then ID), and the next instant
// after now at which the result changes on its own because a visible peer or
// a rule expires (nil = none).
//
// Semantics (docs/PROTOCOL-M4.md §2, openapi "Network
// policy and rules"):
//
//   - Identity nodes (Subject set, joined with a grant's join key) only ever
//     see the targets of the grant they joined with (AccessID, P2/P27), in
//     any policy. No selector matches them (node:, tag:, user:, "*"), so
//     nobody else sees them either, and the ACL never applies to them (Q29).
//   - open: every pair of regular nodes gets the mesh rule {All} both ways.
//     Selector grants and ACL rules are not enforced (P26, Q2).
//   - grants (and any unknown policy, failing closed): only active grants
//     connect nodes, access grants and ACL rules alike (Q2: they add up). A
//     grant is one-way: the target sees the subject with an In rule (it
//     accepts the grant's ports from it), the subject sees the target with
//     an Out rule.
//   - Selectors: node:<name>, tag:<tag>, user:<email> (that person's
//     untagged SSO nodes, Node.Owner, Q3) and, for ACL grants only, "*"
//     (every regular node). group: never reaches m51Compute (acl.Compile
//     expands it); a group: ACL subject matches nothing.
//   - ACL grants (Source "acl") give rules with Source "acl", AccessID nil
//     and ACLRule = the grant ID; Permanent ones never expire. Identical
//     rules of one ACL rule (its src × dst expansion) appear once per peer.
//   - Routes (M5, docs/PROTOCOL-M5.md "m51Compute"): a grant with Dst (its
//     Target is then ignored) reaches prefixes behind subnet routers.
//     Every Dst prefix d is intersected with the routes of the regular
//     nodes (Node.Routes): d itself when a route contains it, and every
//     route inside d. Each resulting prefix goes to the live router whose
//     containing route is the most specific (ties: by name, then ID), so
//     two routers never get the same prefix. The subject sees that router
//     with View.Routes and an Out rule with Dst; the router sees the
//     subject with an In rule with the same Dst. A prefix whose router is
//     the subject itself is skipped. A grant with Internet reaches every
//     live exit node (Node.ExitNode): View.ExitNode and an Out rule with
//     Internet for the subject, an In rule with Internet for the exit.
//     Route grants apply in open networks too: a route is reached only
//     through a rule that names it (Q5). Routes and ExitNode of self are
//     those of its entry in nodes (a self not in nodes routes nothing).
//
// nodes may include self; nodes already expired at now are ignored, and so
// are grants that are not Active or already expired (unless Permanent).
//
// m51Compute keeps a small cache of per-network indexes keyed by the content
// of nodes and grants (never by identity), so computing every node's map
// of an unchanged network costs O(nodes + grants + output) per node instead
// of O(nodes × grants). Rules returned in one result may share their Ports
// slices; callers must treat results as read-only.
func m51Compute(policy string, self Node, nodes []Node, grants []Grant, now time.Time) ([]View, *time.Time) {
	if !m51aliveAt(self, now) {
		return []View{}, nil
	}
	return m51indexFor(nodes, grants).compute(policy, self, now)
}

func m51aliveAt(n Node, now time.Time) bool { return n.ExpiresAt == nil || n.ExpiresAt.After(now) }

// m51usable reports whether g counts at now.
func m51usable(g *Grant, now time.Time) bool {
	return g.Active && ((g.Permanent && g.Source == SourceACL) || g.ExpiresAt.After(now))
}

// Rule order within a view: the open-mesh rule first, then access grants
// by access ID, then ACL rules by ACL rule ID (by Source first, never by
// AccessID == nil alone); ties keep the grants' order. The m51index sorts the
// grants that way once (order, nSubj, nTarg), so views come out sorted
// with no per-view sort.
func m51grantRank(g *Grant) int {
	if g.Source == SourceACL {
		return 2
	}
	return 1
}

// m51isIdentity reports whether n joined with an identity grant's join key.
func m51isIdentity(n Node) bool { return n.Subject != nil }

// m51isSelector reports whether g's subject selects existing nodes (node:,
// tag:, user:; and for ACL grants also "*" and group:) rather than naming
// an identity whose join key registered a node (agent:x, service:y).
func m51isSelector(g *Grant) bool {
	s := g.Subject
	if strings.HasPrefix(s, "node:") || strings.HasPrefix(s, "tag:") || strings.HasPrefix(s, "user:") {
		return true
	}
	return g.Source == SourceACL // "*", group: (never an identity: Q29)
}

// m51SubjectMatches reports whether n is a subject of g: a regular node
// selected by g's subject, or the identity node that joined with g's join
// key (P27: only the grant it joined with, not every grant of its subject).
// ACL grants never match identity nodes.
func m51SubjectMatches(g Grant, n Node) bool {
	if !m51isSelector(&g) {
		return m51isIdentity(n) && n.AccessID != nil && *n.AccessID == g.ID
	}
	return m51selectorMatches(g.Subject, g.Source == SourceACL, n)
}

// m51TargetMatches reports whether the selector node:<name>, tag:<tag> or
// user:<email> matches n. Identity nodes are never selected (P2). "*" is
// only meaningful in ACL grants (see m51Compute).
func m51TargetMatches(selector string, n Node) bool {
	return m51selectorMatches(selector, false, n)
}

func m51selectorMatches(selector string, acl bool, n Node) bool {
	if m51isIdentity(n) {
		return false
	}
	if selector == "*" {
		return acl
	}
	if name, ok := strings.CutPrefix(selector, "node:"); ok {
		return n.Name == name
	}
	if tag, ok := strings.CutPrefix(selector, "tag:"); ok {
		return slices.Contains(n.Tags, tag)
	}
	if strings.HasPrefix(selector, "user:") {
		return len(n.Tags) == 0 && n.Owner != nil && *n.Owner == selector
	}
	return false
}

// ---- m51index ----

// m51index is what m51Compute derives from (nodes, grants) independently of self
// and now: which nodes each grant's subject and target select, and the
// reverse. It is immutable once built and shared between goroutines.
type m51index struct {
	srcNodes  []Node  // deep copy of the input, to compare with later inputs
	srcGrants []Grant // idem
	ready     chan struct{}

	nodes  []Node // srcNodes without duplicate IDs (the last one wins)
	grants []Grant
	byID   map[string]int32
	// gSubj[g], gTarg[g]: nodes matching grant g as subject / target.
	gSubj, gTarg [][]int32
	// nSubj[n], nTarg[n]: grants node n is a subject / target of.
	nSubj, nTarg [][]int32
	regular      []int32 // non-identity nodes
	// canon[g] is the first grant with the same ACL rule content as g
	// (ID, ports): duplicates of one ACL rule give one rule per peer.
	// dup[g] marks grants whose canon is shared.
	canon []int32
	dup   []bool
	// order is every grant in rule order (m51grantRank, then ID).
	order []int32
	rank  []int // rank[g]: position of g in order

	// M5 routes. isRoute[g]: g has Dst or Internet (route grant). rcands[g]
	// (Dst grants): the prefixes g reaches and, for each, the routers
	// that may serve it, most specific first. exits: regular nodes with
	// ExitNode. routedBy[n]: route grants node n may serve (as a candidate
	// router or exit), in rule order.
	isRoute  []bool
	anyRoute bool
	rcands   [][]m51routeCand
	exits    []int32
	routedBy [][]int32
}

// m51routeCand is a prefix a Dst grant reaches and its candidate routers
// (regular nodes), ordered by the specificity of their containing route.
type m51routeCand struct {
	p      netip.Prefix
	owners []int32
}

func m51cloneStr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func m51cloneNode(n Node) Node {
	n.Tags = slices.Clone(n.Tags)
	n.Routes = slices.Clone(n.Routes)
	n.Subject, n.AccessID, n.Owner = m51cloneStr(n.Subject), m51cloneStr(n.AccessID), m51cloneStr(n.Owner)
	if n.ExpiresAt != nil {
		t := *n.ExpiresAt
		n.ExpiresAt = &t
	}
	return n
}

func m51cloneGrant(g Grant) Grant {
	g.Ports = slices.Clone(g.Ports)
	g.Dst = slices.Clone(g.Dst)
	return g
}

func m51strPtrEqual(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// m51nodeEqual compares everything m51Compute reads of a node.
func m51nodeEqual(a, b *Node) bool {
	return m51sameIdentity(a, b) && a.ExitNode == b.ExitNode && slices.Equal(a.Routes, b.Routes)
}

// m51sameIdentity is m51nodeEqual without Routes and ExitNode (which m51Compute
// reads from the nodes entry, never from self).
func m51sameIdentity(a, b *Node) bool {
	if a.ID != b.ID || a.Name != b.Name || a.IP != b.IP || !slices.Equal(a.Tags, b.Tags) ||
		!m51strPtrEqual(a.Subject, b.Subject) || !m51strPtrEqual(a.AccessID, b.AccessID) || !m51strPtrEqual(a.Owner, b.Owner) {
		return false
	}
	if a.ExpiresAt == nil || b.ExpiresAt == nil {
		return a.ExpiresAt == b.ExpiresAt
	}
	return a.ExpiresAt.Equal(*b.ExpiresAt)
}

func m51grantEqual(a, b *Grant) bool {
	return a.ID == b.ID && a.Subject == b.Subject && a.Target == b.Target && a.All == b.All &&
		a.Active == b.Active && a.Permanent == b.Permanent && a.Source == b.Source &&
		a.ExpiresAt.Equal(b.ExpiresAt) && slices.Equal(a.Ports, b.Ports) &&
		a.Internet == b.Internet && slices.Equal(a.Dst, b.Dst)
}

// same reports whether ix was built from exactly this content.
func (ix *m51index) same(nodes []Node, grants []Grant) bool {
	if len(nodes) != len(ix.srcNodes) || len(grants) != len(ix.srcGrants) {
		return false
	}
	for i := range nodes {
		if !m51nodeEqual(&nodes[i], &ix.srcNodes[i]) {
			return false
		}
	}
	for i := range grants {
		if !m51grantEqual(&grants[i], &ix.srcGrants[i]) {
			return false
		}
	}
	return true
}

// m51newIndex copies the input; build fills the rest.
func m51newIndex(nodes []Node, grants []Grant) *m51index {
	ix := &m51index{srcNodes: make([]Node, len(nodes)), srcGrants: make([]Grant, len(grants)), ready: make(chan struct{})}
	for i, n := range nodes {
		ix.srcNodes[i] = m51cloneNode(n)
	}
	for i, g := range grants {
		ix.srcGrants[i] = m51cloneGrant(g)
	}
	return ix
}

func (ix *m51index) build() {
	defer close(ix.ready)
	ix.byID = make(map[string]int32, len(ix.srcNodes))
	ix.nodes = ix.srcNodes
	for i := range ix.srcNodes {
		if _, dup := ix.byID[ix.srcNodes[i].ID]; dup {
			ix.nodes = nil
			break
		}
		ix.byID[ix.srcNodes[i].ID] = int32(i)
	}
	if ix.nodes == nil { // duplicate IDs: keep the first position, the last content
		clear(ix.byID)
		for _, n := range ix.srcNodes {
			if i, ok := ix.byID[n.ID]; ok {
				ix.nodes[i] = n
				continue
			}
			ix.byID[n.ID] = int32(len(ix.nodes))
			ix.nodes = append(ix.nodes, n)
		}
	}
	ix.grants = ix.srcGrants

	var (
		byTag, byName, byOwner, byAccess = map[string][]int32{}, map[string][]int32{}, map[string][]int32{}, map[string][]int32{}
	)
	for i, n := range ix.nodes {
		i := int32(i)
		if m51isIdentity(n) {
			if n.AccessID != nil {
				byAccess[*n.AccessID] = append(byAccess[*n.AccessID], i)
			}
			continue
		}
		ix.regular = append(ix.regular, i)
		byName[n.Name] = append(byName[n.Name], i)
		for _, t := range n.Tags {
			if l := byTag[t]; len(l) == 0 || l[len(l)-1] != i { // a tag listed twice selects the node once
				byTag[t] = append(l, i)
			}
		}
		if len(n.Tags) == 0 && n.Owner != nil {
			byOwner[*n.Owner] = append(byOwner[*n.Owner], i)
		}
	}
	sel := func(s string, acl bool) []int32 {
		switch {
		case s == "*":
			if acl {
				return ix.regular
			}
		case strings.HasPrefix(s, "node:"):
			return byName[s[len("node:"):]]
		case strings.HasPrefix(s, "tag:"):
			return byTag[s[len("tag:"):]]
		case strings.HasPrefix(s, "user:"):
			return byOwner[s]
		}
		return nil
	}

	ix.order = make([]int32, len(ix.grants))
	for i := range ix.order {
		ix.order[i] = int32(i)
	}
	slices.SortStableFunc(ix.order, func(a, b int32) int {
		ga, gb := &ix.grants[a], &ix.grants[b]
		if ra, rb := m51grantRank(ga), m51grantRank(gb); ra != rb {
			return ra - rb
		}
		return strings.Compare(ga.ID, gb.ID)
	})
	ix.gSubj, ix.gTarg = make([][]int32, len(ix.grants)), make([][]int32, len(ix.grants))
	ix.nSubj, ix.nTarg = make([][]int32, len(ix.nodes)), make([][]int32, len(ix.nodes))
	ix.canon, ix.dup = make([]int32, len(ix.grants)), make([]bool, len(ix.grants))
	ix.rank = make([]int, len(ix.grants))
	for r, gi := range ix.order {
		ix.rank[gi] = r
	}
	canon := map[string]int32{}
	for _, gi := range ix.order { // so nSubj and nTarg come out in rule order
		g := &ix.grants[gi]
		acl := g.Source == SourceACL
		if m51isSelector(g) {
			ix.gSubj[gi] = sel(g.Subject, acl)
		} else {
			ix.gSubj[gi] = byAccess[g.ID]
		}
		if !m51isRouteGrant(g) {
			ix.gTarg[gi] = sel(g.Target, acl)
		}
		for _, n := range ix.gSubj[gi] {
			ix.nSubj[n] = append(ix.nSubj[n], gi)
		}
		for _, n := range ix.gTarg[gi] {
			ix.nTarg[n] = append(ix.nTarg[n], gi)
		}
		ix.canon[gi] = gi
		if acl {
			k := m51ruleContentKey(g)
			if c, ok := canon[k]; ok {
				ix.canon[gi], ix.dup[gi], ix.dup[c] = c, true, true
			} else {
				canon[k] = gi
			}
		}
	}
	ix.buildRoutes()
}

// m51ruleContentKey identifies the rule an ACL grant produces.
func m51ruleContentKey(g *Grant) string {
	var b strings.Builder
	b.WriteString(g.ID)
	b.WriteByte(0)
	if g.All {
		b.WriteString("all")
	}
	for _, p := range g.Ports {
		b.WriteByte(',')
		b.WriteString(strconv.Itoa(p))
	}
	if !g.Permanent {
		b.WriteByte(0)
		b.WriteString(strconv.FormatInt(g.ExpiresAt.UnixNano(), 10))
	}
	if g.Internet {
		b.WriteString("\x00internet")
	}
	for _, d := range g.Dst {
		b.WriteByte(0)
		b.WriteString(d.String())
	}
	return b.String()
}

// selfGrants returns the grants self is a subject / target of. When self
// is in the m51index unchanged, that is precomputed; otherwise (a hypothetical
// node, or a self that differs from its entry in nodes) it scans grants.
func (ix *m51index) selfGrants(self Node) (pos int32, subjOf, targOf []int32) {
	pos, ok := ix.byID[self.ID]
	if !ok {
		pos = -1
	} else if m51sameIdentity(&ix.nodes[pos], &self) {
		return pos, ix.nSubj[pos], ix.nTarg[pos]
	}
	for _, gi := range ix.order {
		g := ix.grants[gi]
		if m51SubjectMatches(g, self) {
			subjOf = append(subjOf, gi)
		}
		if !m51isRouteGrant(&g) && m51selectorMatches(g.Target, g.Source == SourceACL, self) {
			targOf = append(targOf, gi)
		}
	}
	return pos, subjOf, targOf
}

// rule is the Rule grant g gives (fresh memory for every m51Compute call).
func m51rule(g *Grant) Rule {
	ports := slices.Clone(g.Ports)
	if g.Source == SourceACL {
		if ports == nil {
			ports = []int{}
		}
		id := g.ID
		r := Rule{All: g.All, Ports: ports, Source: SourceACL, ACLRule: &id}
		if !g.Permanent {
			exp := g.ExpiresAt
			r.ExpiresAt = &exp
		}
		return r
	}
	id, exp := g.ID, g.ExpiresAt
	return Rule{AccessID: &id, All: g.All, Ports: ports, ExpiresAt: &exp, Source: SourceAccess}
}

func (ix *m51index) compute(policy string, self Node, now time.Time) ([]View, *time.Time) {
	pos, subjOf, targOf := ix.selfGrants(self)
	peerOK := func(p int32) bool { return p != pos && m51aliveAt(ix.nodes[p], now) }
	mesh := policy == Open && !m51isIdentity(self)

	// seen dedupes identical ACL rules per (canonical grant, peer, direction).
	type seenKey struct {
		canon, peer int32
		in          bool
	}
	var seen map[seenKey]bool
	first := func(gi, p int32, in bool) bool {
		if !ix.dup[gi] {
			return true
		}
		if seen == nil {
			seen = map[seenKey]bool{}
		}
		k := seenKey{ix.canon[gi], p, in}
		if seen[k] {
			return false
		}
		seen[k] = true
		return true
	}

	// Two passes over the same walk: the first counts each view's rules,
	// the second lays them all out in one backing array. A map of a dense
	// network holds thousands of rules; growing a slice per view and
	// direction, and sorting them, is what used to dominate. Grants are
	// walked in rule order (m51index.order), so views come out sorted.
	var (
		peers      []int32                        // in order of first appearance
		slot       = make([]int32, len(ix.nodes)) // peer → 1 + its m51index in peers
		nIn, nOut  []int32
		uses       []int32 // grants that give rules, out direction first
		usesIn     int     // uses[usesIn:] are the in direction
		made       []Rule  // made[i] is the rule of uses[i]
		meshRule   = Rule{All: true, Ports: []int{}, Source: SourceMesh}
		directions = [2]struct {
			list    []int32
			peersOf [][]int32
			in      bool
		}{{subjOf, ix.gTarg, false}, {targOf, ix.gSubj, true}}
	)
	count := func(p int32, in bool) {
		if slot[p] == 0 {
			peers = append(peers, p)
			nIn, nOut = append(nIn, 0), append(nOut, 0)
			slot[p] = int32(len(peers))
		}
		if in {
			nIn[slot[p]-1]++
		} else {
			nOut[slot[p]-1]++
		}
	}
	if mesh {
		for _, p := range ix.regular {
			if peerOK(p) {
				count(p, true)
				count(p, false)
			}
		}
	}
	for d, dir := range directions {
		if d == 1 {
			usesIn = len(uses)
		}
		for _, gi := range dir.list {
			g := &ix.grants[gi]
			if !m51usable(g, now) || (policy == Open && m51isSelector(g)) {
				continue // P26 / Q2: open already allows it
			}
			used := false
			for _, p := range dir.peersOf[gi] {
				if peerOK(p) && first(gi, p, dir.in) {
					count(p, dir.in)
					used = true
				}
			}
			if used {
				uses = append(uses, gi)
				made = append(made, m51rule(g))
			}
		}
	}

	total := 0
	for i := range peers {
		total += int(nIn[i] + nOut[i])
	}
	backing := make([]Rule, total)
	out := make([]View, len(peers))
	off := 0
	for i, p := range peers {
		in := backing[off : off : off+int(nIn[i])]
		off += int(nIn[i])
		o := backing[off : off : off+int(nOut[i])]
		off += int(nOut[i])
		out[i] = View{PeerID: ix.nodes[p].ID, In: in, Out: o}
	}
	if mesh {
		for _, p := range ix.regular {
			if peerOK(p) {
				v := &out[slot[p]-1]
				v.In = append(v.In, meshRule)
				v.Out = append(v.Out, meshRule)
			}
		}
	}
	seen = nil
	for i, gi := range uses {
		dir := directions[0]
		if i >= usesIn {
			dir = directions[1]
		}
		for _, p := range dir.peersOf[gi] {
			if peerOK(p) && first(gi, p, dir.in) {
				v := &out[slot[p]-1]
				if dir.in {
					v.In = append(v.In, made[i])
				} else {
					v.Out = append(v.Out, made[i])
				}
			}
		}
	}

	var next *time.Time
	consider := func(t *time.Time) {
		if t != nil && t.After(now) && (next == nil || t.Before(*next)) {
			c := *t
			next = &c
		}
	}
	if ix.anyRoute { // M5: subnet routes and exit nodes
		rpeers, rviews := ix.computeRoutes(self, pos, subjOf, now, consider)
		for _, p := range rpeers {
			if slot[p] == 0 {
				peers = append(peers, p)
				slot[p] = int32(len(peers))
				out = append(out, View{PeerID: ix.nodes[p].ID, In: []Rule{}, Out: []Rule{}})
			}
			rv, v := rviews[p], &out[slot[p]-1]
			if len(rv.in) > 0 {
				v.In = append(v.In, rv.in...)
				slices.SortStableFunc(v.In, m51compareRules)
			}
			if len(rv.out) > 0 {
				v.Out = append(v.Out, rv.out...)
				slices.SortStableFunc(v.Out, m51compareRules)
			}
			v.Routes, v.ExitNode = rv.routes, rv.exitNode
		}
	}
	for _, p := range peers {
		consider(ix.nodes[p].ExpiresAt)
	}
	for i := range made {
		consider(made[i].ExpiresAt)
	}
	sort.Sort(m51viewsByName{out, peers, ix.nodes})
	return out, next
}

type m51viewsByName struct {
	v     []View
	peer  []int32
	nodes []Node
}

func (s m51viewsByName) Len() int { return len(s.v) }
func (s m51viewsByName) Less(i, j int) bool {
	a, b := &s.nodes[s.peer[i]], &s.nodes[s.peer[j]]
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.ID < b.ID
}
func (s m51viewsByName) Swap(i, j int) {
	s.v[i], s.v[j] = s.v[j], s.v[i]
	s.peer[i], s.peer[j] = s.peer[j], s.peer[i]
}

// ---- m51index cache ----

// Indexes of small inputs are rebuilt on every call (cheaper than a
// m51lookup); bigger ones are cached, at most m51cacheSize, most recent first.
const (
	m51cacheMinItems = 64
	m51cacheSize     = 16
)

var m51ixCache struct {
	mu   sync.Mutex
	list []*m51index
}

// m51indexFor returns the m51index of (nodes, grants), from the cache when an
// m51index was built from equal content. Concurrent callers with the same new
// content wait for a single build (a bump wakes every long-poll at once).
func m51indexFor(nodes []Node, grants []Grant) *m51index {
	if len(nodes)+len(grants) < m51cacheMinItems {
		ix := m51newIndex(nodes, grants)
		ix.build()
		return ix
	}
	if ix := m51lookup(nodes, grants); ix != nil {
		<-ix.ready
		return ix
	}
	fresh := m51newIndex(nodes, grants)
	m51ixCache.mu.Lock()
	for _, c := range m51ixCache.list { // someone may have started the same build meanwhile
		if c.same(nodes, grants) {
			m51ixCache.mu.Unlock()
			<-c.ready
			return c
		}
	}
	m51ixCache.list = append([]*m51index{fresh}, m51ixCache.list...)
	if len(m51ixCache.list) > m51cacheSize {
		m51ixCache.list[m51cacheSize] = nil
		m51ixCache.list = m51ixCache.list[:m51cacheSize]
	}
	m51ixCache.mu.Unlock()
	fresh.build()
	return fresh
}

// m51lookup finds a cached m51index for this content and moves it to the front.
func m51lookup(nodes []Node, grants []Grant) *m51index {
	var cands [m51cacheSize]*m51index
	m51ixCache.mu.Lock()
	n := copy(cands[:], m51ixCache.list)
	m51ixCache.mu.Unlock()
	for _, c := range cands[:n] {
		if !c.same(nodes, grants) {
			continue
		}
		m51ixCache.mu.Lock()
		if i := slices.Index(m51ixCache.list, c); i > 0 {
			copy(m51ixCache.list[1:i+1], m51ixCache.list[:i])
			m51ixCache.list[0] = c
		}
		m51ixCache.mu.Unlock()
		return c
	}
	return nil
}

// ---- M5: subnet routes and exit nodes ----

func m51isRouteGrant(g *Grant) bool { return len(g.Dst) > 0 || g.Internet }

// buildRoutes fills the M5 part of the m51index: which routers each route
// grant's prefixes may go to. Routes are indexed by length (the routes
// that contain d: at most 33 lookups) and by address (the routes inside d:
// a binary search), so a dense ACL with many routers stays cheap (SP11).
func (ix *m51index) buildRoutes() {
	ix.isRoute = make([]bool, len(ix.grants))
	for gi := range ix.grants {
		ix.isRoute[gi] = m51isRouteGrant(&ix.grants[gi])
		ix.anyRoute = ix.anyRoute || ix.isRoute[gi]
	}
	if !ix.anyRoute {
		return
	}
	type route struct {
		p    netip.Prefix
		node int32
	}
	var (
		byLen  [33]map[netip.Prefix][]int32
		sorted []route
	)
	for _, n := range ix.regular {
		node := &ix.nodes[n]
		if node.ExitNode {
			ix.exits = append(ix.exits, n)
		}
		for _, p := range node.Routes {
			if !m51validRoute(p) {
				continue
			}
			p = p.Masked()
			if byLen[p.Bits()] == nil {
				byLen[p.Bits()] = map[netip.Prefix][]int32{}
			}
			if l := byLen[p.Bits()][p]; len(l) == 0 || l[len(l)-1] != n {
				byLen[p.Bits()][p] = append(l, n)
				sorted = append(sorted, route{p, n})
			}
		}
	}
	slices.SortFunc(sorted, func(a, b route) int { return m51comparePrefix(a.p, b.p) })
	ix.rcands = make([][]m51routeCand, len(ix.grants))
	ix.routedBy = make([][]int32, len(ix.nodes))
	type owner struct {
		node int32
		bits int
	}
	for _, gi := range ix.order { // so routedBy comes out in rule order
		g := &ix.grants[gi]
		if !ix.isRoute[gi] {
			continue
		}
		if g.Internet {
			for _, e := range ix.exits {
				ix.routedBy[e] = append(ix.routedBy[e], gi)
			}
		}
		var cands map[netip.Prefix][]owner
		add := func(p netip.Prefix, n int32, bits int) {
			if cands == nil {
				cands = map[netip.Prefix][]owner{}
			}
			cands[p] = append(cands[p], owner{n, bits})
		}
		for _, d := range g.Dst {
			if !m51validRoute(d) {
				continue
			}
			d = d.Masked()
			for bits := d.Bits(); bits >= 0; bits-- { // routes containing d
				if m := byLen[bits]; m != nil {
					for _, n := range m[netip.PrefixFrom(d.Addr(), bits).Masked()] {
						add(d, n, bits)
					}
				}
			}
			lo, hi := d.Addr(), m51lastAddr(d) // routes strictly inside d
			i, _ := slices.BinarySearchFunc(sorted, lo, func(r route, a netip.Addr) int { return r.p.Addr().Compare(a) })
			for ; i < len(sorted) && sorted[i].p.Addr().Compare(hi) <= 0; i++ {
				if r := sorted[i]; r.p.Bits() > d.Bits() {
					add(r.p, r.node, r.p.Bits())
				}
			}
		}
		if len(cands) == 0 {
			continue
		}
		list := make([]m51routeCand, 0, len(cands))
		var served []int32
		for p, os := range cands {
			slices.SortFunc(os, func(a, b owner) int {
				if a.bits != b.bits {
					return b.bits - a.bits
				}
				na, nb := &ix.nodes[a.node], &ix.nodes[b.node]
				if c := strings.Compare(na.Name, nb.Name); c != 0 {
					return c
				}
				return strings.Compare(na.ID, nb.ID)
			})
			c := m51routeCand{p: p}
			for _, o := range os {
				if !slices.Contains(c.owners, o.node) {
					c.owners = append(c.owners, o.node)
					served = append(served, o.node)
				}
			}
			list = append(list, c)
		}
		slices.SortFunc(list, func(a, b m51routeCand) int { return m51comparePrefix(a.p, b.p) })
		ix.rcands[gi] = list
		slices.Sort(served)
		for _, n := range slices.Compact(served) {
			if l := ix.routedBy[n]; len(l) == 0 || l[len(l)-1] != gi {
				ix.routedBy[n] = append(l, gi)
			}
		}
	}
}

// owner is the router that serves c at now: the first live candidate.
func (ix *m51index) owner(c *m51routeCand, now time.Time) int32 {
	for _, o := range c.owners {
		if m51aliveAt(ix.nodes[o], now) {
			return o
		}
	}
	return -1
}

// m51routeRule is the rule route grant g gives towards dst (or the Internet).
func m51routeRule(g *Grant, dst []netip.Prefix, internet bool) Rule {
	r := m51rule(g)
	r.Dst, r.Internet = dst, internet
	return r
}

// m51routeView is what the route pass adds to one peer's view.
type m51routeView struct {
	in, out  []Rule
	routes   []netip.Prefix
	exitNode bool
}

// computeRoutes is the route pass of compute: the rules route grants give
// self as a subject (towards routers and exit nodes) and as a router or
// exit node (from subjects). It returns them by peer, peers in order of
// first appearance, and reports to next what makes them change.
func (ix *m51index) computeRoutes(self Node, pos int32, subjOf []int32, now time.Time, next func(*time.Time)) ([]int32, map[int32]*m51routeView) {
	peerOK := func(p int32) bool { return p != pos && m51aliveAt(ix.nodes[p], now) }
	var (
		order []int32
		views map[int32]*m51routeView
		seen  map[[3]int32]bool // (canonical grant, peer, in): identical rules of one ACL rule once
	)
	get := func(p int32) *m51routeView {
		if views == nil {
			views = map[int32]*m51routeView{}
		}
		v := views[p]
		if v == nil {
			v = &m51routeView{}
			views[p] = v
			order = append(order, p)
		}
		return v
	}
	first := func(gi, p int32, in bool) bool {
		if !ix.dup[gi] {
			return true
		}
		if seen == nil {
			seen = map[[3]int32]bool{}
		}
		k := [3]int32{ix.canon[gi], p, 0}
		if in {
			k[2] = 1
		}
		if seen[k] {
			return false
		}
		seen[k] = true
		return true
	}
	// Self as a subject: towards the routers and exit nodes.
	for _, gi := range subjOf {
		g := &ix.grants[gi]
		if !ix.isRoute[gi] || !m51usable(g, now) {
			continue
		}
		if g.Internet {
			for _, e := range ix.exits {
				if peerOK(e) && first(gi, e, false) {
					v := get(e)
					v.out = append(v.out, m51routeRule(g, nil, true))
					v.exitNode = true
				}
			}
		}
		var (
			routers []int32
			per     map[int32][]netip.Prefix
		)
		for i := range ix.rcands[gi] {
			c := &ix.rcands[gi][i]
			o := ix.owner(c, now)
			if o < 0 || !peerOK(o) {
				continue // nobody serves it, or self does (its own LAN)
			}
			if per == nil {
				per = map[int32][]netip.Prefix{}
			}
			if _, ok := per[o]; !ok {
				routers = append(routers, o)
			}
			per[o] = append(per[o], c.p)
		}
		for _, o := range routers {
			if first(gi, o, false) {
				v := get(o)
				v.out = append(v.out, m51routeRule(g, per[o], false))
				v.routes = append(v.routes, per[o]...)
			}
		}
	}
	// Self as a router or exit node: from the subjects.
	if pos >= 0 && !m51isIdentity(self) {
		for _, gi := range ix.routedBy[pos] {
			g := &ix.grants[gi]
			if !m51usable(g, now) {
				continue
			}
			if g.Internet && ix.nodes[pos].ExitNode {
				for _, s := range ix.gSubj[gi] {
					if peerOK(s) && first(gi, s, true) {
						v := get(s)
						v.in = append(v.in, m51routeRule(g, nil, true))
					}
				}
			}
			var mine []netip.Prefix
			for i := range ix.rcands[gi] {
				c := &ix.rcands[gi][i]
				o := ix.owner(c, now)
				if o == pos {
					mine = append(mine, c.p)
				} else if o >= 0 && slices.Contains(c.owners, pos) {
					next(ix.nodes[o].ExpiresAt) // self may take it over then
				}
			}
			if len(mine) == 0 {
				continue
			}
			for _, s := range ix.gSubj[gi] {
				if peerOK(s) && first(gi, s, true) {
					v := get(s)
					v.in = append(v.in, m51routeRule(g, slices.Clone(mine), false))
				}
			}
		}
	}
	for _, v := range views {
		for i := range v.in {
			next(v.in[i].ExpiresAt)
		}
		for i := range v.out {
			next(v.out[i].ExpiresAt)
		}
		v.routes = m51outermost(v.routes)
	}
	return order, views
}

// m51outermost sorts ps and drops duplicates and prefixes inside another.
func m51outermost(ps []netip.Prefix) []netip.Prefix {
	if len(ps) == 0 {
		return nil
	}
	slices.SortFunc(ps, m51comparePrefix)
	out := ps[:0]
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1].Bits() <= p.Bits() && out[n-1].Contains(p.Addr()) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// m51ruleKey orders rules in a view like m51grantRank: the mesh rule, access
// grants by ID, ACL rules by ID.
func m51ruleKey(r *Rule) (int, string) {
	switch {
	case r.Source == SourceMesh:
		return 0, ""
	case r.Source == SourceACL && r.ACLRule != nil:
		return 2, *r.ACLRule
	case r.AccessID != nil:
		return 1, *r.AccessID
	}
	return 1, ""
}

func m51compareRules(a, b Rule) int {
	ra, ia := m51ruleKey(&a)
	rb, ib := m51ruleKey(&b)
	if ra != rb {
		return ra - rb
	}
	return strings.Compare(ia, ib)
}

// m51validRoute: a valid IPv4 prefix (m51Compute ignores anything else).
func m51validRoute(p netip.Prefix) bool { return p.IsValid() && p.Addr().Is4() }

func m51comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// m51lastAddr is the last address of the IPv4 prefix p.
func m51lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		a[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(a)
}

// m51Covers reports whether the union of ps covers every address of the IPv4
// prefix p.
func m51Covers(ps []netip.Prefix, p netip.Prefix) bool {
	if !m51validRoute(p) {
		return false
	}
	p = p.Masked()
	var inside []netip.Prefix
	for _, q := range ps {
		if !m51validRoute(q) {
			continue
		}
		q = q.Masked()
		if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
		if q.Bits() > p.Bits() && p.Contains(q.Addr()) {
			inside = append(inside, q)
		}
	}
	// Prefixes are nested or disjoint: keep the m51outermost ones and add up
	// their sizes.
	var total uint64
	for _, q := range m51outermost(inside) {
		total += 1 << (32 - q.Bits())
	}
	return total == 1<<(32-p.Bits())
}

// M51Compute is M5.1 Compute, for policy_test (SP10).
var M51Compute = m51Compute
