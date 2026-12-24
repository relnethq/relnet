package policy

import (
	"cmp"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Compute returns self's view of the network: one View per peer self may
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
//     (every regular node). group: never reaches Compute (acl.Compile
//     expands it); a group: ACL subject matches nothing.
//   - ACL grants (Source "acl") give rules with Source "acl", AccessID nil
//     and ACLRule = the grant ID; Permanent ones never expire. Identical
//     rules of one ACL rule (its src × dst expansion) appear once per peer.
//   - Routes (M5, docs/PROTOCOL-M5.md "Compute"): a grant with Dst (its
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
//   - Sites (M8, docs/PROTOCOL-M8.md "4via6"): a grant with DstSite
//     reaches prefixes of one site, the same way and through that site's
//     routers only (Node.SiteRoutes of nodes with that Site and Via6):
//     View.ViaRoutes and rules with DstSite, only for subjects with Via6.
//     "192.168.1.0/24" and the same prefix of site 8 are different
//     destinations: a grant on one never gives the other. A plain prefix
//     that routers of different sites (or with and without one) list in
//     Routes is served by nobody.
//
// nodes may include self; nodes already expired at now are ignored, and so
// are grants that are not Active or already expired (unless Permanent).
//
// Compute keeps a small cache of per-network indexes keyed by the content
// of nodes and grants (never by identity), so computing every node's map
// of an unchanged network costs O(nodes + grants + output) per node instead
// of O(nodes × grants). Rules returned in one result may share their Ports
// slices; callers must treat results as read-only.
func Compute(policy string, self Node, nodes []Node, grants []Grant, now time.Time) ([]View, *time.Time) {
	if !aliveAt(self, now) {
		return []View{}, nil
	}
	return indexFor(nodes, grants).compute(policy, self, now)
}

func aliveAt(n Node, now time.Time) bool { return n.ExpiresAt == nil || n.ExpiresAt.After(now) }

// usable reports whether g counts at now.
func usable(g *Grant, now time.Time) bool {
	return g.Active && ((g.Permanent && g.Source == SourceACL) || g.ExpiresAt.After(now))
}

// Rule order within a view: the open-mesh rule first, then access grants
// by access ID, then ACL rules by ACL rule ID (by Source first, never by
// AccessID == nil alone); ties keep the grants' order. The index sorts the
// grants that way once (order, nSubj, nTarg), so views come out sorted
// with no per-view sort.
func grantRank(g *Grant) int {
	if g.Source == SourceACL {
		return 2
	}
	return 1
}

// isIdentity reports whether n joined with an identity grant's join key.
func isIdentity(n Node) bool { return n.Subject != nil }

// isSelector reports whether g's subject selects existing nodes (node:,
// tag:, user:; and for ACL grants also "*" and group:) rather than naming
// an identity whose join key registered a node (agent:x, service:y).
func isSelector(g *Grant) bool {
	s := g.Subject
	if strings.HasPrefix(s, "node:") || strings.HasPrefix(s, "tag:") || strings.HasPrefix(s, "user:") {
		return true
	}
	return g.Source == SourceACL // "*", group: (never an identity: Q29)
}

// SubjectMatches reports whether n is a subject of g: a regular node
// selected by g's subject, or the identity node that joined with g's join
// key (P27: only the grant it joined with, not every grant of its subject).
// ACL grants never match identity nodes.
func SubjectMatches(g Grant, n Node) bool {
	if !isSelector(&g) {
		return isIdentity(n) && n.AccessID != nil && *n.AccessID == g.ID
	}
	return selectorMatches(g.Subject, g.Source == SourceACL, n)
}

// TargetMatches reports whether the selector node:<name>, tag:<tag> or
// user:<email> matches n. Identity nodes are never selected (P2). "*" is
// only meaningful in ACL grants (see Compute).
func TargetMatches(selector string, n Node) bool {
	return selectorMatches(selector, false, n)
}

func selectorMatches(selector string, acl bool, n Node) bool {
	if isIdentity(n) {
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

// ---- index ----

// index is what Compute derives from (nodes, grants) independently of self
// and now: which nodes each grant's subject and target select, and the
// reverse. It is immutable once built and shared between goroutines.
type index struct {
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
	// order is every grant in rule order (grantRank, then ID).
	order []int32
	rank  []int // rank[g]: position of g in order

	// M5 routes. isRoute[g]: g has Dst or Internet (route grant). rcands[g]
	// (Dst grants): the prefixes g reaches and, for each, the routers
	// that may serve it, most specific first. exits: regular nodes with
	// ExitNode. routedBy[n]: route grants node n may serve (as a candidate
	// router or exit), in rule order.
	isRoute  []bool
	anyRoute bool
	rcands   [][]routeCand
	exits    []int32
	routedBy [][]int32

	// M6 LAN → mesh. isLAN[g]: g is an ACL grant from a LAN prefix
	// (LANSubject). lcands[g]: that prefix and the routers whose
	// LANIngress contains it, most specific first. lanBy[n]: LAN grants
	// node n may serve, in rule order.
	isLAN  []bool
	anyLAN bool
	badLAN map[netip.Prefix]bool // M8: ambiguousLANs
	lcands []routeCand
	lanBy  [][]int32

	// M7 site-to-site. isSite[g]: g is an ACL grant from a LAN prefix
	// towards prefixes (Dst) behind other routers; lcands[g] are its
	// origin routers and rcands[g] its destination routers. siteFrom[n]
	// / siteTo[n]: site grants node n may serve as origin / destination
	// router, in rule order (indexed by router, SP8).
	isSite           []bool
	anySite          bool
	siteFrom, siteTo [][]int32
}

// routeCand is a prefix a Dst grant reaches and its candidate routers
// (regular nodes), ordered by the specificity of their containing route.
// site (M8) is the site of a DstSite grant's prefix; 0 = a plain one.
type routeCand struct {
	site   uint32
	p      netip.Prefix
	owners []int32
}

func cloneStr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneNode(n Node) Node {
	n.Tags = slices.Clone(n.Tags)
	n.Routes = slices.Clone(n.Routes)
	n.SiteRoutes = slices.Clone(n.SiteRoutes)
	n.LANIngress = slices.Clone(n.LANIngress)
	n.Subject, n.AccessID, n.Owner = cloneStr(n.Subject), cloneStr(n.AccessID), cloneStr(n.Owner)
	if n.SNATRoutes != nil {
		b := *n.SNATRoutes
		n.SNATRoutes = &b
	}
	if n.ExpiresAt != nil {
		t := *n.ExpiresAt
		n.ExpiresAt = &t
	}
	return n
}

func cloneGrant(g Grant) Grant {
	g.Ports = slices.Clone(g.Ports)
	g.Dst = slices.Clone(g.Dst)
	g.DstSite = slices.Clone(g.DstSite)
	return g
}

func strPtrEqual(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// nodeEqual compares everything Compute reads of a node.
func nodeEqual(a, b *Node) bool {
	return sameIdentity(a, b) && a.ExitNode == b.ExitNode && slices.Equal(a.Routes, b.Routes) &&
		a.IP6 == b.IP6 && a.ExitNodeV6 == b.ExitNodeV6 && a.DNSForwarder == b.DNSForwarder && slices.Equal(a.LANIngress, b.LANIngress) &&
		masquerades(a) == masquerades(b) && a.LANSrc == b.LANSrc &&
		a.LANSrc6 == b.LANSrc6 && a.Site == b.Site && a.Via6 == b.Via6 && slices.Equal(a.SiteRoutes, b.SiteRoutes)
}

// sameIdentity is nodeEqual without what Compute reads from the nodes
// entry only, never from self: Routes, ExitNode and (M6) IP6, LANIngress,
// ExitNodeV6, DNSForwarder (M7: SNATRoutes, LANSrc; M8: LANSrc6, Site,
// Via6, SiteRoutes).
func sameIdentity(a, b *Node) bool {
	if a.ID != b.ID || a.Name != b.Name || a.IP != b.IP || !slices.Equal(a.Tags, b.Tags) ||
		!strPtrEqual(a.Subject, b.Subject) || !strPtrEqual(a.AccessID, b.AccessID) || !strPtrEqual(a.Owner, b.Owner) {
		return false
	}
	if a.ExpiresAt == nil || b.ExpiresAt == nil {
		return a.ExpiresAt == b.ExpiresAt
	}
	return a.ExpiresAt.Equal(*b.ExpiresAt)
}

func grantEqual(a, b *Grant) bool {
	return a.ID == b.ID && a.Subject == b.Subject && a.Target == b.Target && a.All == b.All &&
		a.Active == b.Active && a.Permanent == b.Permanent && a.Source == b.Source &&
		a.ExpiresAt.Equal(b.ExpiresAt) && slices.Equal(a.Ports, b.Ports) &&
		a.Internet == b.Internet && slices.Equal(a.Dst, b.Dst) && slices.Equal(a.DstSite, b.DstSite)
}

// same reports whether ix was built from exactly this content.
func (ix *index) same(nodes []Node, grants []Grant) bool {
	if len(nodes) != len(ix.srcNodes) || len(grants) != len(ix.srcGrants) {
		return false
	}
	for i := range nodes {
		if !nodeEqual(&nodes[i], &ix.srcNodes[i]) {
			return false
		}
	}
	for i := range grants {
		if !grantEqual(&grants[i], &ix.srcGrants[i]) {
			return false
		}
	}
	return true
}

// newIndex copies the input; build fills the rest.
func newIndex(nodes []Node, grants []Grant) *index {
	ix := &index{srcNodes: make([]Node, len(nodes)), srcGrants: make([]Grant, len(grants)), ready: make(chan struct{})}
	for i, n := range nodes {
		ix.srcNodes[i] = cloneNode(n)
	}
	for i, g := range grants {
		ix.srcGrants[i] = cloneGrant(g)
	}
	return ix
}

func (ix *index) build() {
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
		if isIdentity(n) {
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
		if ra, rb := grantRank(ga), grantRank(gb); ra != rb {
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
		if isSelector(g) {
			ix.gSubj[gi] = sel(g.Subject, acl)
		} else {
			ix.gSubj[gi] = byAccess[g.ID]
		}
		if !isRouteGrant(g) {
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
			k := ruleContentKey(g)
			if c, ok := canon[k]; ok {
				ix.canon[gi], ix.dup[gi], ix.dup[c] = c, true, true
			} else {
				canon[k] = gi
			}
		}
	}
	ix.buildRoutes()
	ix.buildLAN()
}

// ruleContentKey identifies the rule an ACL grant produces.
func ruleContentKey(g *Grant) string {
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
	for _, d := range g.DstSite {
		b.WriteString("\x00@")
		b.WriteString(strconv.FormatUint(uint64(d.Site), 10))
		b.WriteByte(' ')
		b.WriteString(d.Prefix.String())
	}
	return b.String()
}

// selfGrants returns the grants self is a subject / target of. When self
// is in the index unchanged, that is precomputed; otherwise (a hypothetical
// node, or a self that differs from its entry in nodes) it scans grants.
func (ix *index) selfGrants(self Node) (pos int32, subjOf, targOf []int32) {
	pos, ok := ix.byID[self.ID]
	if !ok {
		pos = -1
	} else if sameIdentity(&ix.nodes[pos], &self) {
		return pos, ix.nSubj[pos], ix.nTarg[pos]
	}
	for _, gi := range ix.order {
		g := ix.grants[gi]
		if SubjectMatches(g, self) {
			subjOf = append(subjOf, gi)
		}
		if !isRouteGrant(&g) && selectorMatches(g.Target, g.Source == SourceACL, self) {
			targOf = append(targOf, gi)
		}
	}
	return pos, subjOf, targOf
}

// rule is the Rule grant g gives (fresh memory for every Compute call).
func rule(g *Grant) Rule {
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

func (ix *index) compute(policy string, self Node, now time.Time) ([]View, *time.Time) {
	pos, subjOf, targOf := ix.selfGrants(self)
	peerOK := func(p int32) bool { return p != pos && aliveAt(ix.nodes[p], now) }
	mesh := policy == Open && !isIdentity(self)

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
	// walked in rule order (index.order), so views come out sorted.
	var (
		peers      []int32                        // in order of first appearance
		slot       = make([]int32, len(ix.nodes)) // peer → 1 + its index in peers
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
			if !usable(g, now) || (policy == Open && isSelector(g)) {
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
				made = append(made, rule(g))
			}
		}
	}

	// Views go out sorted by peer name (then ID). Sorting the peer
	// indexes now (int32s) and laying the views out in that order avoids
	// sorting the View structs afterwards, whose moves cost write barriers
	// while the GC runs (M6 A2, SP10).
	if len(peers) > 1 {
		slices.SortFunc(peers, ix.comparePeers)
		in2, out2 := make([]int32, len(peers)), make([]int32, len(peers))
		for i, p := range peers {
			in2[i], out2[i] = nIn[slot[p]-1], nOut[slot[p]-1]
		}
		for i, p := range peers {
			slot[p] = int32(i + 1)
		}
		nIn, nOut = in2, out2
	}
	sorted := len(peers)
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
	// M5 route pass, then the M6 LAN pass and the M7 site pass: what they
	// add per peer.
	var passes [3]struct {
		peers []int32
		views map[int32]*routeView
	}
	if ix.anyRoute { // M5: subnet routes and exit nodes
		passes[0].peers, passes[0].views = ix.computeRoutes(self, pos, subjOf, now, consider)
	}
	if ix.anyLAN { // M6: LAN → mesh through routers with lan_ingress
		passes[1].peers, passes[1].views = ix.computeLAN(self, pos, targOf, now, consider)
	}
	if ix.anySite { // M7: site-to-site, LAN → LAN through two routers
		passes[2].peers, passes[2].views = ix.computeSite(self, pos, now, consider)
	}
	for _, pass := range passes {
		rviews := pass.views
		for _, p := range pass.peers {
			if slot[p] == 0 {
				peers = append(peers, p)
				slot[p] = int32(len(peers))
				out = append(out, View{PeerID: ix.nodes[p].ID, In: []Rule{}, Out: []Rule{}})
			}
			rv, v := rviews[p], &out[slot[p]-1]
			if len(rv.in) > 0 {
				v.In = append(v.In, rv.in...)
				slices.SortStableFunc(v.In, compareRules)
			}
			if len(rv.out) > 0 {
				v.Out = append(v.Out, rv.out...)
				slices.SortStableFunc(v.Out, compareRules)
			}
			if len(rv.routes) > 0 {
				v.Routes = rv.routes
			}
			if rv.exitNode {
				v.ExitNode, v.ExitNodeV6, v.DNSForwarder = true, rv.exitNodeV6, rv.dnsForwarder
			}
			for _, p := range outermost(rv.viaRoutes) { // M8
				v.ViaRoutes = append(v.ViaRoutes, SitePrefix{rv.site, p})
			}
			if len(rv.returnRoutes) > 0 { // M7
				v.ReturnRoutes = outermost(append(v.ReturnRoutes, rv.returnRoutes...))
			}
			if len(rv.siteRoutes) > 0 {
				v.SiteRoutes = outermost(append(v.SiteRoutes, rv.siteRoutes...))
			}
		}
	}
	for _, p := range peers {
		consider(ix.nodes[p].ExpiresAt)
	}
	for i := range made {
		consider(made[i].ExpiresAt)
	}
	if len(peers) > sorted { // the route or LAN pass added peers
		sort.Sort(viewsByName{out, peers, ix.nodes})
	}
	return out, next
}

// comparePeers orders node indexes by name, then ID (the views' order).
func (ix *index) comparePeers(a, b int32) int {
	na, nb := &ix.nodes[a], &ix.nodes[b]
	if c := strings.Compare(na.Name, nb.Name); c != 0 {
		return c
	}
	return strings.Compare(na.ID, nb.ID)
}

type viewsByName struct {
	v     []View
	peer  []int32
	nodes []Node
}

func (s viewsByName) Len() int { return len(s.v) }
func (s viewsByName) Less(i, j int) bool {
	a, b := &s.nodes[s.peer[i]], &s.nodes[s.peer[j]]
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.ID < b.ID
}
func (s viewsByName) Swap(i, j int) {
	s.v[i], s.v[j] = s.v[j], s.v[i]
	s.peer[i], s.peer[j] = s.peer[j], s.peer[i]
}

// ---- index cache ----

// Indexes of small inputs are rebuilt on every call (cheaper than a
// lookup); bigger ones are cached, at most cacheSize, most recent first.
const (
	cacheMinItems = 64
	cacheSize     = 16
)

var ixCache struct {
	mu   sync.Mutex
	list []*index
}

// indexFor returns the index of (nodes, grants), from the cache when an
// index was built from equal content. Concurrent callers with the same new
// content wait for a single build (a bump wakes every long-poll at once).
func indexFor(nodes []Node, grants []Grant) *index {
	if len(nodes)+len(grants) < cacheMinItems {
		ix := newIndex(nodes, grants)
		ix.build()
		return ix
	}
	if ix := lookup(nodes, grants); ix != nil {
		<-ix.ready
		return ix
	}
	fresh := newIndex(nodes, grants)
	ixCache.mu.Lock()
	for _, c := range ixCache.list { // someone may have started the same build meanwhile
		if c.same(nodes, grants) {
			ixCache.mu.Unlock()
			<-c.ready
			return c
		}
	}
	ixCache.list = append([]*index{fresh}, ixCache.list...)
	if len(ixCache.list) > cacheSize {
		ixCache.list[cacheSize] = nil
		ixCache.list = ixCache.list[:cacheSize]
	}
	ixCache.mu.Unlock()
	fresh.build()
	return fresh
}

// lookup finds a cached index for this content and moves it to the front.
func lookup(nodes []Node, grants []Grant) *index {
	var cands [cacheSize]*index
	ixCache.mu.Lock()
	n := copy(cands[:], ixCache.list)
	ixCache.mu.Unlock()
	for _, c := range cands[:n] {
		if !c.same(nodes, grants) {
			continue
		}
		ixCache.mu.Lock()
		if i := slices.Index(ixCache.list, c); i > 0 {
			copy(ixCache.list[1:i+1], ixCache.list[:i])
			ixCache.list[0] = c
		}
		ixCache.mu.Unlock()
		return c
	}
	return nil
}

// ---- M5: subnet routes and exit nodes ----

func isRouteGrant(g *Grant) bool { return len(g.Dst) > 0 || g.Internet || len(g.DstSite) > 0 }

// compareSitePrefix orders by site (0, the plain prefixes, first), then
// prefix.
func compareSitePrefix(a, b SitePrefix) int {
	if a.Site != b.Site {
		return cmp.Compare(a.Site, b.Site)
	}
	return comparePrefix(a.Prefix, b.Prefix)
}

// buildRoutes fills the M5 part of the index: which routers each route
// grant's prefixes may go to. Routes are indexed by length (the routes
// that contain d: at most 33 lookups) and by address (the routes inside d:
// a binary search), so a dense ACL with many routers stays cheap (SP11).
// M8: a site's routes are routes of their own, (site, prefix); the plain
// ones have site 0.
func (ix *index) buildRoutes() {
	ix.isRoute = make([]bool, len(ix.grants))
	for gi := range ix.grants {
		ix.isRoute[gi] = isRouteGrant(&ix.grants[gi])
		ix.anyRoute = ix.anyRoute || ix.isRoute[gi]
	}
	if !ix.anyRoute {
		return
	}
	type route struct {
		p    SitePrefix
		node int32
	}
	var (
		byLen  [129]map[SitePrefix][]int32 // by prefix length, both families
		sorted []route
		sites  bool // some router has a site
	)
	addRoute := func(p SitePrefix, n int32) {
		m := byLen[p.Prefix.Bits()]
		if m == nil {
			m = map[SitePrefix][]int32{}
			byLen[p.Prefix.Bits()] = m
		}
		if l := m[p]; len(l) == 0 || l[len(l)-1] != n {
			m[p] = append(l, n)
			sorted = append(sorted, route{p, n})
		}
	}
	for _, n := range ix.regular {
		node := &ix.nodes[n]
		if node.ExitNode {
			ix.exits = append(ix.exits, n)
		}
		for _, p := range node.Routes {
			// M6: an IPv6 route counts only on a router with an IPv6
			// mesh address (the network has IPv6 and the router the
			// capability): without it nobody could reach it over IPv6.
			if !validRoute(p) || (p.Addr().Is6() && !node.IP6.IsValid()) {
				continue
			}
			addRoute(SitePrefix{0, p.Masked()}, n)
		}
		if node.Site == 0 {
			continue
		}
		sites = true
		for _, p := range node.SiteRoutes {
			if node.Via6 && validRoute(p) && p.Addr().Is4() && !IsExitPrefix(p) {
				addRoute(SitePrefix{node.Site, p.Masked()}, n)
			}
		}
	}
	if sites {
		// One plain prefix in different sites (or in one and in none) is
		// several offices, never high availability: nobody serves it. The
		// control already leaves it out of Routes; this fails closed.
		sorted = slices.DeleteFunc(sorted, func(r route) bool {
			if r.p.Site != 0 {
				return false
			}
			m := byLen[r.p.Prefix.Bits()]
			ns, ok := m[r.p]
			if ok && slices.ContainsFunc(ns, func(n int32) bool { return ix.nodes[n].Site != ix.nodes[ns[0]].Site }) {
				delete(m, r.p)
				ok = false
			}
			return !ok
		})
	}
	slices.SortFunc(sorted, func(a, b route) int { return compareSitePrefix(a.p, b.p) })
	ix.rcands = make([][]routeCand, len(ix.grants))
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
		var cands map[SitePrefix][]owner
		reach := func(site uint32, d netip.Prefix) {
			add := func(p netip.Prefix, n int32, bits int) {
				if cands == nil {
					cands = map[SitePrefix][]owner{}
				}
				k := SitePrefix{site, p}
				cands[k] = append(cands[k], owner{n, bits})
			}
			d = d.Masked()
			for bits := d.Bits(); bits >= 0; bits-- { // routes containing d (a route of the other family never matches)
				if m := byLen[bits]; m != nil {
					for _, n := range m[SitePrefix{site, netip.PrefixFrom(d.Addr(), bits).Masked()}] {
						add(d, n, bits)
					}
				}
			}
			lo, hi := d.Addr(), lastAddr(d) // routes strictly inside d
			i, _ := slices.BinarySearchFunc(sorted, lo, func(r route, a netip.Addr) int {
				if r.p.Site != site {
					return cmp.Compare(r.p.Site, site)
				}
				return r.p.Prefix.Addr().Compare(a)
			})
			for ; i < len(sorted) && sorted[i].p.Site == site && sorted[i].p.Prefix.Addr().Compare(hi) <= 0; i++ {
				if r := sorted[i]; r.p.Prefix.Bits() > d.Bits() {
					add(r.p.Prefix, r.node, r.p.Prefix.Bits())
				}
			}
		}
		for _, d := range g.Dst {
			if validRoute(d) {
				reach(0, d)
			}
		}
		for _, d := range g.DstSite {
			if d.Site != 0 && validRoute(d.Prefix) && d.Prefix.Addr().Is4() { // site 0 would read as plain
				reach(d.Site, d.Prefix)
			}
		}
		if len(cands) == 0 {
			continue
		}
		list := make([]routeCand, 0, len(cands))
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
			c := routeCand{site: p.Site, p: p.Prefix}
			for _, o := range os {
				if !slices.Contains(c.owners, o.node) {
					c.owners = append(c.owners, o.node)
					served = append(served, o.node)
				}
			}
			list = append(list, c)
		}
		slices.SortFunc(list, func(a, b routeCand) int {
			return compareSitePrefix(SitePrefix{a.site, a.p}, SitePrefix{b.site, b.p})
		})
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
func (ix *index) owner(c *routeCand, now time.Time) int32 {
	for _, o := range c.owners {
		if aliveAt(ix.nodes[o], now) {
			return o
		}
	}
	return -1
}

// routeRule is the rule route grant g gives towards dst (or the Internet).
func routeRule(g *Grant, dst []netip.Prefix, internet bool) Rule {
	r := rule(g)
	r.Dst, r.Internet = dst, internet
	return r
}

// routeView is what the route pass adds to one peer's view.
type routeView struct {
	in, out  []Rule
	routes   []netip.Prefix
	exitNode bool
	// M6: the exit also serves IPv6 (::/0) and resolves self's DNS.
	exitNodeV6, dnsForwarder bool
	// M7: View.ReturnRoutes and View.SiteRoutes.
	returnRoutes, siteRoutes []netip.Prefix
	// M8: View.ViaRoutes, all of them of the peer's site.
	viaRoutes []netip.Prefix
	site      uint32
}

// computeRoutes is the route pass of compute: the rules route grants give
// self as a subject (towards routers and exit nodes) and as a router or
// exit node (from subjects). It returns them by peer, peers in order of
// first appearance, and reports to next what makes them change.
func (ix *index) computeRoutes(self Node, pos int32, subjOf []int32, now time.Time, next func(*time.Time)) ([]int32, map[int32]*routeView) {
	peerOK := func(p int32) bool { return p != pos && aliveAt(ix.nodes[p], now) }
	var (
		order []int32
		views map[int32]*routeView
		seen  map[[3]int32]bool // (canonical grant, peer, in): identical rules of one ACL rule once
	)
	get := func(p int32) *routeView {
		if views == nil {
			views = map[int32]*routeView{}
		}
		v := views[p]
		if v == nil {
			v = &routeView{}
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
	me := &self
	if pos >= 0 {
		me = &ix.nodes[pos]
	}
	// Self as a subject: towards the routers and exit nodes.
	for _, gi := range subjOf {
		g := &ix.grants[gi]
		if !ix.isRoute[gi] || ix.isSite[gi] || !usable(g, now) {
			continue
		}
		if g.Internet {
			for _, e := range ix.exits {
				if peerOK(e) && first(gi, e, false) {
					v := get(e)
					v.out = append(v.out, routeRule(g, nil, true))
					v.exitNode = true
					// M6: an IPv6 exit needs its IPv6 mesh address too
					// (like an IPv6 route); ExitNodeV6 alone is no exit.
					n := &ix.nodes[e]
					v.exitNodeV6, v.dnsForwarder = n.ExitNodeV6 && n.IP6.IsValid(), n.DNSForwarder
				}
			}
		}
		var (
			routers []int32
			per     map[int32][]netip.Prefix
			perSite map[int32][]SitePrefix // M8
		)
		for i := range ix.rcands[gi] {
			c := &ix.rcands[gi][i]
			if c.site != 0 && !me.Via6 {
				continue
			}
			o := ix.owner(c, now)
			if o < 0 || !peerOK(o) {
				continue // nobody serves it, or self does (its own LAN)
			}
			if len(per[o])+len(perSite[o]) == 0 {
				routers = append(routers, o)
			}
			if c.site != 0 {
				if perSite == nil {
					perSite = map[int32][]SitePrefix{}
				}
				perSite[o] = append(perSite[o], SitePrefix{c.site, c.p})
				continue
			}
			if per == nil {
				per = map[int32][]netip.Prefix{}
			}
			per[o] = append(per[o], c.p)
		}
		for _, o := range routers {
			if first(gi, o, false) {
				v := get(o)
				r := routeRule(g, per[o], false)
				r.DstSite = perSite[o]
				v.out = append(v.out, r)
				v.routes = append(v.routes, per[o]...)
				for _, sp := range perSite[o] {
					v.viaRoutes, v.site = append(v.viaRoutes, sp.Prefix), sp.Site
				}
			}
		}
	}
	// Self as a router or exit node: from the subjects.
	if pos >= 0 && !isIdentity(self) {
		for _, gi := range ix.routedBy[pos] {
			g := &ix.grants[gi]
			if ix.isSite[gi] || !usable(g, now) {
				continue // M7: site grants are the site pass's
			}
			if g.Internet && ix.nodes[pos].ExitNode {
				for _, s := range ix.gSubj[gi] {
					if peerOK(s) && first(gi, s, true) {
						v := get(s)
						v.in = append(v.in, routeRule(g, nil, true))
					}
				}
			}
			var (
				mine     []netip.Prefix
				mineSite []SitePrefix // M8
			)
			for i := range ix.rcands[gi] {
				c := &ix.rcands[gi][i]
				o := ix.owner(c, now)
				if o == pos && c.site != 0 {
					mineSite = append(mineSite, SitePrefix{c.site, c.p})
				} else if o == pos {
					mine = append(mine, c.p)
				} else if o >= 0 && slices.Contains(c.owners, pos) {
					next(ix.nodes[o].ExpiresAt) // self may take it over then
				}
			}
			if len(mine)+len(mineSite) == 0 {
				continue
			}
			for _, s := range ix.gSubj[gi] {
				sites := mineSite
				if !ix.nodes[s].Via6 {
					sites = nil // it cannot send to a via address
				}
				if len(mine)+len(sites) > 0 && peerOK(s) && first(gi, s, true) {
					v := get(s)
					r := routeRule(g, slices.Clone(mine), false)
					r.DstSite = sites
					v.in = append(v.in, r)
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
		v.routes = outermost(v.routes)
	}
	return order, views
}

// outermost sorts ps and drops duplicates and prefixes inside another.
func outermost(ps []netip.Prefix) []netip.Prefix {
	if len(ps) == 0 {
		return nil
	}
	slices.SortFunc(ps, comparePrefix)
	out := ps[:0]
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1].Bits() <= p.Bits() && out[n-1].Contains(p.Addr()) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// ruleKey orders rules in a view like grantRank: the mesh rule, access
// grants by ID, ACL rules by ID.
func ruleKey(r *Rule) (int, string) {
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

func compareRules(a, b Rule) int {
	ra, ia := ruleKey(&a)
	rb, ib := ruleKey(&b)
	if ra != rb {
		return ra - rb
	}
	return strings.Compare(ia, ib)
}

// validRoute: a valid prefix (M6: IPv4 or IPv6, without zone; Compute
// ignores anything else).
func validRoute(p netip.Prefix) bool { return p.IsValid() && p.Addr().Zone() == "" }

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// lastAddr is the last address of prefix p (IPv4 or IPv6).
func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	if p.Addr().Is4() {
		a := p.Addr().As4()
		for i := p.Bits(); i < 32; i++ {
			a[i/8] |= 1 << (7 - i%8)
		}
		return netip.AddrFrom4(a)
	}
	a := p.Addr().As16()
	for i := p.Bits(); i < 128; i++ {
		a[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom16(a)
}

// Covers reports whether the union of ps covers every address of prefix p
// (M6: IPv4 or IPv6; prefixes of the other family never count).
func Covers(ps []netip.Prefix, p netip.Prefix) bool {
	if !validRoute(p) {
		return false
	}
	p = p.Masked()
	var inside []netip.Prefix
	for _, q := range ps {
		if !validRoute(q) {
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
	// Prefixes are nested or disjoint: the outermost ones, in address
	// order, must tile p with no gap.
	next, last := p.Addr(), lastAddr(p)
	for _, q := range outermost(inside) {
		if q.Addr() != next {
			return false
		}
		l := lastAddr(q)
		if l == last {
			return true
		}
		next = l.Next()
	}
	return false
}

// ---- M6: LAN → mesh ----

// LANSubjectPrefix marks the subject of an ACL grant whose source is a LAN
// behind a router with lan_ingress ("lan:10.20.0.7/32", acl.Compile from
// src host:/CIDR; PROTOCOL-M6 "LAN → malla"). The control's access grants
// never carry it (their subjects take no "/"), and Compute before M6 read
// it as a selector matching nothing.
const LANSubjectPrefix = "lan:"

// LANSubject is the grant subject for LAN prefix p.
func LANSubject(p netip.Prefix) string { return LANSubjectPrefix + p.String() }

// LANSource is the LAN prefix of a LAN grant's subject (ok false for any
// other subject, or a prefix that is not canonical). M8: IPv4 or IPv6.
func LANSource(subject string) (netip.Prefix, bool) {
	s, ok := strings.CutPrefix(subject, LANSubjectPrefix)
	if !ok {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Masked() != p {
		return netip.Prefix{}, false
	}
	return p, true
}

// buildLAN fills the M6 LAN part of the index: for each ACL grant from a
// LAN prefix, the routers whose LANIngress contains all of it, most
// specific first (ties: by name, then ID), like route candidates.
func (ix *index) buildLAN() {
	ix.isLAN = make([]bool, len(ix.grants))
	var routers []int32 // regular nodes with LAN ingress
	for _, n := range ix.regular {
		if len(ix.nodes[n].LANIngress) > 0 {
			routers = append(routers, n)
		}
	}
	ix.ambiguousLANs(routers)
	ix.isSite = make([]bool, len(ix.grants))
	for _, gi := range ix.order { // so lanBy comes out in rule order
		g := &ix.grants[gi]
		site := isSiteGrant(g)
		if g.Source != SourceACL || (isRouteGrant(g) && !site) {
			continue
		}
		p, ok := LANSource(g.Subject)
		if !ok {
			continue
		}
		if ix.lcands == nil {
			ix.lcands = make([]routeCand, len(ix.grants))
			ix.lanBy = make([][]int32, len(ix.nodes))
		}
		if site {
			ix.buildSite(gi, p, routers)
			continue
		}
		ix.isLAN[gi] = true
		c := routeCand{p: p, owners: ix.lanOwners(p, routers)}
		ix.anyLAN = ix.anyLAN || len(c.owners) > 0 // no router offers it: no LAN pass
		for _, o := range c.owners {
			if l := ix.lanBy[o]; len(l) == 0 || l[len(l)-1] != gi {
				ix.lanBy[o] = append(l, gi)
			}
		}
		ix.lcands[gi] = c
	}
}

// ambiguousLANs finds the LAN ingress prefixes that routers of different
// sites let in (M8): the same addresses in several offices, so a rule from
// them would mean any of the offices. Nobody serves them (badLAN), like a
// plain route.
func (ix *index) ambiguousLANs(routers []int32) {
	if !slices.ContainsFunc(routers, func(n int32) bool { return ix.nodes[n].Site != 0 }) {
		return
	}
	site := map[netip.Prefix]uint32{}
	for _, n := range routers {
		node := &ix.nodes[n]
		for _, p := range node.LANIngress {
			if at, ok := site[p]; ok && at != node.Site {
				if ix.badLAN == nil {
					ix.badLAN = map[netip.Prefix]bool{}
				}
				ix.badLAN[p] = true
			} else {
				site[p] = node.Site
			}
		}
	}
}

// lan6 reports whether n understands IPv6 LAN sources (M8): the "lan_src6"
// capability and an IPv6 mesh address. Both ends of every IPv6 LAN flow
// need it; without it they stay as in M7, IPv4 only.
func lan6(n *Node) bool { return n.LANSrc6 && n.IP6.IsValid() }

// lanReaches reports whether LAN sources of p's family may go between
// routers or nodes a and b.
func lanReaches(p netip.Prefix, a, b *Node) bool { return p.Addr().Is4() || (lan6(a) && lan6(b)) }

// isSiteGrant: an ACL grant from a LAN prefix towards prefixes (M7
// site-to-site, acl.Compile; never the Internet).
func isSiteGrant(g *Grant) bool {
	if g.Source != SourceACL || g.Internet || len(g.Dst) == 0 {
		return false
	}
	_, ok := LANSource(g.Subject)
	return ok
}

// lanOwners are the routers (of routers, the regular nodes with LAN
// ingress; M8: with lan6 for an IPv6 p) whose LANIngress contains all of p,
// most specific first (ties: by name, then ID).
func (ix *index) lanOwners(p netip.Prefix, routers []int32) []int32 {
	type owner struct {
		node int32
		bits int
	}
	var os []owner
	for _, n := range routers {
		if p.Addr().Is6() && !lan6(&ix.nodes[n]) {
			continue
		}
		best := -1
		for _, q := range ix.nodes[n].LANIngress {
			if q.IsValid() && q.Bits() <= p.Bits() && q.Masked().Contains(p.Addr()) && q.Bits() > best && !ix.badLAN[q] {
				best = q.Bits()
			}
		}
		if best >= 0 {
			os = append(os, owner{n, best})
		}
	}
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
	out := make([]int32, 0, len(os))
	for _, o := range os {
		out = append(out, o.node)
	}
	return out
}

// buildSite indexes site grant gi from LAN prefix p (M7): its origin
// routers (lcands, siteFrom) and, from its route candidates (rcands, M5),
// its destination routers (siteTo).
func (ix *index) buildSite(gi int32, p netip.Prefix, routers []int32) {
	if ix.siteFrom == nil {
		ix.siteFrom, ix.siteTo = make([][]int32, len(ix.nodes)), make([][]int32, len(ix.nodes))
	}
	ix.isSite[gi] = true
	c := routeCand{p: p, owners: ix.lanOwners(p, routers)}
	ix.lcands[gi] = c
	if len(c.owners) == 0 || len(ix.rcands[gi]) == 0 {
		return // nobody lets it in, or nobody routes its destinations
	}
	ix.anySite = true
	for _, o := range c.owners {
		ix.siteFrom[o] = append(ix.siteFrom[o], gi)
	}
	for i := range ix.rcands[gi] {
		for _, o := range ix.rcands[gi][i].owners {
			if l := ix.siteTo[o]; len(l) == 0 || l[len(l)-1] != gi {
				ix.siteTo[o] = append(l, gi)
			}
		}
	}
}

// computeLAN is the LAN pass of compute (PROTOCOL-M6 "LAN → malla"): as
// the router R that serves a LAN grant's prefix P (the first live
// candidate), self gets on its view of each target D an Out rule with
// SrcLAN (one rule per ACL rule and peer, its prefixes merged); as a
// target D, self gets on its view of R an In rule (it sees R's mesh IP:
// SNAT, Q6). R never targets itself. Applies in open networks too: the
// router's SrcLAN rule is what lets the LAN in.
func (ix *index) computeLAN(self Node, pos int32, targOf []int32, now time.Time, next func(*time.Time)) ([]int32, map[int32]*routeView) {
	peerOK := func(p int32) bool { return p != pos && aliveAt(ix.nodes[p], now) }
	var (
		order []int32
		views map[int32]*routeView
	)
	get := func(p int32) *routeView {
		if views == nil {
			views = map[int32]*routeView{}
		}
		v := views[p]
		if v == nil {
			v = &routeView{}
			views[p] = v
			order = append(order, p)
		}
		return v
	}
	type key struct{ canon, peer int32 }
	if pos >= 0 && !isIdentity(self) {
		at := map[key]int{} // position of the rule in views[peer].out
		for _, gi := range ix.lanBy[pos] {
			g := &ix.grants[gi]
			if !usable(g, now) {
				continue
			}
			c := &ix.lcands[gi]
			if o := ix.owner(c, now); o != pos {
				if o >= 0 {
					next(ix.nodes[o].ExpiresAt) // self may take it over then
				}
				continue
			}
			for _, d := range ix.gTarg[gi] {
				if !peerOK(d) || !lanReaches(c.p, &ix.nodes[pos], &ix.nodes[d]) {
					continue
				}
				v, k := get(d), key{ix.canon[gi], d}
				if i, ok := at[k]; ok {
					if r := &v.out[i]; !slices.Contains(r.SrcLAN, c.p) {
						r.SrcLAN = append(r.SrcLAN, c.p)
					}
					continue
				}
				r := rule(g)
				r.SrcLAN = []netip.Prefix{c.p}
				r.KeepSrc = keepSrc(&ix.nodes[pos], &ix.nodes[d]) // M7
				at[k] = len(v.out)
				v.out = append(v.out, r)
			}
		}
		for _, v := range views {
			for i := range v.out {
				slices.SortFunc(v.out[i].SrcLAN, comparePrefix)
			}
		}
	}
	// M7: self as D keeps the real source of a router that keeps it
	// (keepSrc): its In rule names the LAN (SrcLAN, merged per ACL rule)
	// and self answers it through the router (returnRoutes).
	me := &self
	if pos >= 0 {
		me = &ix.nodes[pos]
	}
	var seen map[key]int // position of the rule in views[router].in
	for _, gi := range targOf {
		g := &ix.grants[gi]
		if !ix.isLAN[gi] || !usable(g, now) {
			continue
		}
		c := &ix.lcands[gi]
		o := ix.owner(c, now)
		if o < 0 || !peerOK(o) || !lanReaches(c.p, &ix.nodes[o], me) {
			continue
		}
		if seen == nil {
			seen = map[key]int{}
		}
		keep := keepSrc(&ix.nodes[o], me)
		k := key{ix.canon[gi], o}
		i, dup := seen[k]
		v := get(o)
		switch {
		case !dup:
			seen[k] = len(v.in)
			r := rule(g)
			if keep {
				r.SrcLAN, r.KeepSrc = []netip.Prefix{c.p}, true
			}
			v.in = append(v.in, r)
		case keep && !slices.Contains(v.in[i].SrcLAN, c.p):
			v.in[i].SrcLAN = append(v.in[i].SrcLAN, c.p)
		}
		if keep {
			v.returnRoutes = append(v.returnRoutes, c.p)
		}
	}
	for _, v := range views {
		for i := range v.in {
			slices.SortFunc(v.in[i].SrcLAN, comparePrefix)
		}
	}
	for _, v := range views {
		for i := range v.in {
			next(v.in[i].ExpiresAt)
		}
		for i := range v.out {
			next(v.out[i].ExpiresAt)
		}
	}
	return order, views
}

// ---- M7: source IP and site-to-site ----

// masquerades reports whether router n masquerades its subnet routes
// (SNATRoutes; nil = not reported, an agent before M7: true).
func masquerades(n *Node) bool { return n.SNATRoutes == nil || *n.SNATRoutes }

// keepSrc reports whether router r forwards LAN traffic to d with its real
// source (PROTOCOL-M7 "LAN → malla"): r does not masquerade and both
// understand lan_src. Without any of the three, SNAT as in M6.
func keepSrc(r, d *Node) bool { return !masquerades(r) && r.LANSrc && d.LANSrc }

// computeSite is the site pass of compute (PROTOCOL-M7 "Site-to-site"):
// for a site grant from LAN prefix P1 (origin router R1, the first live
// candidate of lcands, which must understand lan_src) towards prefixes
// behind other routers (each to the first live candidate R2 ≠ R1 of its
// rcands), R1 gets on its view of R2 Out{SrcLAN: [P1], Dst, KeepSrc} and
// SiteRoutes += Dst; R2 gets on its view of R1 In{Dst} (masquerade: from
// R1's mesh IP, a rule an M6 R2 understands) or, when both keep the
// source (keepSrc both ways), In{SrcLAN: [P1], Dst, KeepSrc} and
// ReturnRoutes += P1. One rule per ACL rule and peer, LAN prefixes
// merged. Applies in open networks too. M8: the same for IPv6 LANs, each
// family on its own, only between routers that both understand them
// (lan6); never towards a DstSite (4via6 is mesh → site only).
func (ix *index) computeSite(self Node, pos int32, now time.Time, next func(*time.Time)) ([]int32, map[int32]*routeView) {
	if pos < 0 || isIdentity(self) {
		return nil, nil
	}
	peerOK := func(p int32) bool { return p != pos && aliveAt(ix.nodes[p], now) }
	var (
		order []int32
		views map[int32]*routeView
	)
	get := func(p int32) *routeView {
		if views == nil {
			views = map[int32]*routeView{}
		}
		v := views[p]
		if v == nil {
			v = &routeView{}
			views[p] = v
			order = append(order, p)
		}
		return v
	}
	me := &ix.nodes[pos]
	keep := func(o int32) bool { return keepSrc(me, &ix.nodes[o]) && keepSrc(&ix.nodes[o], me) }
	type key struct{ canon, peer int32 }
	// Self as R1: towards the destination routers.
	at := map[key]int{} // position of the rule in views[peer].out
	for _, gi := range ix.siteFrom[pos] {
		g := &ix.grants[gi]
		if !usable(g, now) {
			continue
		}
		c := &ix.lcands[gi]
		if o := ix.owner(c, now); o != pos {
			if o >= 0 {
				next(ix.nodes[o].ExpiresAt) // self may take it over then
			}
			continue
		}
		if !me.LANSrc {
			continue // an origin router that cannot read the rule opens nothing
		}
		var (
			routers []int32
			per     map[int32][]netip.Prefix
		)
		for i := range ix.rcands[gi] {
			rc := &ix.rcands[gi][i]
			o := ix.owner(rc, now)
			if o < 0 || !peerOK(o) {
				continue // nobody serves it, or self does (R1 = R2)
			}
			if rc.p.Addr().Is4() != c.p.Addr().Is4() || !lanReaches(c.p, me, &ix.nodes[o]) {
				continue // M8: one family, and both ends read it
			}
			if per == nil {
				per = map[int32][]netip.Prefix{}
			}
			if _, ok := per[o]; !ok {
				routers = append(routers, o)
			}
			per[o] = append(per[o], rc.p)
		}
		for _, o := range routers {
			v, k := get(o), key{ix.canon[gi], o}
			if i, ok := at[k]; ok {
				if r := &v.out[i]; !slices.Contains(r.SrcLAN, c.p) {
					r.SrcLAN = append(r.SrcLAN, c.p)
				}
				continue
			}
			r := rule(g)
			r.SrcLAN, r.Dst, r.KeepSrc = []netip.Prefix{c.p}, per[o], keep(o)
			at[k] = len(v.out)
			v.out = append(v.out, r)
			v.siteRoutes = append(v.siteRoutes, per[o]...)
		}
	}
	// Self as R2: from the origin routers.
	seen := map[key]int{} // position of the rule in views[peer].in
	for _, gi := range ix.siteTo[pos] {
		g := &ix.grants[gi]
		if !usable(g, now) {
			continue
		}
		var mine []netip.Prefix
		for i := range ix.rcands[gi] {
			rc := &ix.rcands[gi][i]
			o := ix.owner(rc, now)
			if o == pos {
				if rc.p.Addr().Is4() == ix.lcands[gi].p.Addr().Is4() {
					mine = append(mine, rc.p)
				}
			} else if o >= 0 && slices.Contains(rc.owners, pos) {
				next(ix.nodes[o].ExpiresAt) // self may take it over then
			}
		}
		c := &ix.lcands[gi]
		o := ix.owner(c, now)
		if len(mine) == 0 || o < 0 || !peerOK(o) || !ix.nodes[o].LANSrc || !lanReaches(c.p, &ix.nodes[o], me) {
			continue
		}
		v, k, kp := get(o), key{ix.canon[gi], o}, keep(o)
		i, dup := seen[k]
		switch {
		case !dup:
			seen[k] = len(v.in)
			r := rule(g)
			r.Dst = mine
			if kp {
				r.SrcLAN, r.KeepSrc = []netip.Prefix{c.p}, true
			}
			v.in = append(v.in, r)
		case kp && !slices.Contains(v.in[i].SrcLAN, c.p):
			v.in[i].SrcLAN = append(v.in[i].SrcLAN, c.p)
		}
		if kp {
			v.returnRoutes = append(v.returnRoutes, c.p)
		}
	}
	for _, v := range views {
		for _, rs := range [][]Rule{v.in, v.out} {
			for i := range rs {
				slices.SortFunc(rs[i].SrcLAN, comparePrefix)
				next(rs[i].ExpiresAt)
			}
		}
	}
	return order, views
}

// SiteCovers reports whether rules (a router's Out towards another
// router, M7) let every address of LAN prefix src open connections to
// every address of prefix dst on port: for each part of dst, the SrcLAN
// of the rules whose Dst cover that part cover src. RunTests and
// access/check read Compute through it.
func SiteCovers(rs []Rule, port int, src, dst netip.Prefix) bool {
	if !validRoute(src) || !validRoute(dst) {
		return false
	}
	var cand []*Rule
	for i := range rs {
		if r := &rs[i]; len(r.SrcLAN) > 0 && len(r.Dst) > 0 && (r.All || slices.Contains(r.Ports, port)) {
			cand = append(cand, r)
		}
	}
	var covers func(piece netip.Prefix) bool
	covers = func(piece netip.Prefix) bool {
		var srcs []netip.Prefix
		split := false
		for _, r := range cand {
			for _, d := range r.Dst {
				d = d.Masked()
				if d.Addr().Is4() != piece.Addr().Is4() {
					continue
				}
				if d.Bits() <= piece.Bits() && d.Contains(piece.Addr()) {
					srcs = append(srcs, r.SrcLAN...)
					break
				}
				if piece.Contains(d.Addr()) {
					split = true // a rule reaches part of piece
				}
			}
		}
		if Covers(srcs, src) {
			return true
		}
		if !split || piece.Bits() == piece.Addr().BitLen() {
			return false
		}
		lo := netip.PrefixFrom(piece.Addr(), piece.Bits()+1)
		hi := netip.PrefixFrom(lastAddr(lo).Next(), piece.Bits()+1)
		return covers(lo) && covers(hi)
	}
	return covers(dst.Masked())
}

// ViaCovers reports whether rules let every address of sp (an IPv4 prefix
// of one site, M8) be reached on port. RunTests and access/check read
// Compute through it.
func ViaCovers(rs []Rule, port int, sp SitePrefix) bool {
	var ps []netip.Prefix
	for i := range rs {
		if r := &rs[i]; r.All || slices.Contains(r.Ports, port) {
			for _, d := range r.DstSite {
				if d.Site == sp.Site {
					ps = append(ps, d.Prefix)
				}
			}
		}
	}
	return sp.Site != 0 && Covers(ps, sp.Prefix)
}

// ---- M6: split DNS ----

// dnsRouter is the router of server s among routers: the one whose route
// containing s is the most specific (ties: by name, then ID), like
// Compute's route owners; IPv6 routes only count on a router with an IPv6
// mesh address. nil = none.
func dnsRouter(routers []Node, s netip.Addr) *Node {
	var (
		best *Node
		bits = -1
	)
	for i := range routers {
		r := &routers[i]
		if isIdentity(*r) {
			continue
		}
		for _, p := range r.Routes {
			if !validRoute(p) || IsExitPrefix(p) || (p.Addr().Is6() && !r.IP6.IsValid()) || !p.Masked().Contains(s) {
				continue
			}
			switch {
			case p.Bits() > bits:
				best, bits = r, p.Bits()
			case p.Bits() == bits && (r.Name < best.Name || (r.Name == best.Name && r.ID < best.ID)):
				best = r
			}
		}
	}
	return best
}

// IsExitPrefix reports whether p is a default route (0.0.0.0/0 or ::/0),
// which is never a subnet route.
func IsExitPrefix(p netip.Prefix) bool { return p.IsValid() && p.Bits() == 0 }

// reaches53 reports whether rules (towards prefixes behind a router)
// allow server:53. M7: a site-to-site rule (SrcLAN with Dst) is about a
// LAN behind self, not self: it never counts.
func reaches53(rs []Rule, server netip.Addr) bool {
	for _, r := range rs {
		if (!r.All && !slices.Contains(r.Ports, 53)) || len(r.SrcLAN) > 0 {
			continue
		}
		for _, d := range r.Dst {
			if d.Masked().Contains(server) {
				return true
			}
		}
	}
	return false
}

// ComputeDNS implements ComputeDNSFunc (PROTOCOL-M6 "Split DNS", Q7): for
// each upstream domain, in order, every server goes through its router
// (dnsRouter). Self forwards the domain to that router (forward, via =
// its mesh IPv4) when its view of the router has an Out rule reaching
// server:53, i.e. the ACL or a grant lets self reach the server's port
// 53; a domain with no such server is absent. When self is the router of
// some servers it serves the domain to them (serve). The rights follow
// Compute exactly: views must be Compute's for self.
func ComputeDNS(self Node, views []View, up []DNSUpstream, routers []Node) (forward []DNSForward, serve []DNSUpstream) {
	viewOf := func(id string) *View { // a few lookups per map: no index
		for i := range views {
			if views[i].PeerID == id {
				return &views[i]
			}
		}
		return nil
	}
	for _, u := range up {
		var (
			via    []netip.Addr
			served []netip.Addr
		)
		for _, s := range u.Servers {
			r := dnsRouter(routers, s)
			switch {
			case r == nil:
			case r.ID == self.ID:
				if !slices.Contains(served, s) {
					served = append(served, s)
				}
			default:
				if v := viewOf(r.ID); v != nil && r.IP.IsValid() && reaches53(v.Out, s) && !slices.Contains(via, r.IP) {
					via = append(via, r.IP)
				}
			}
		}
		if len(via) > 0 {
			forward = append(forward, DNSForward{Domain: u.Domain, Via: via})
		}
		if len(served) > 0 {
			serve = append(serve, DNSUpstream{Domain: u.Domain, Servers: served})
		}
	}
	return forward, serve
}

// DNSClients are the peers (IDs, in views order) that may use self as a
// split DNS forwarder: self is the router of some upstream server and its
// view of the peer has an In rule reaching server:53 (what ComputeDNS
// gives that peer as forward via self). The control adds their port 53 In
// rule (PROTOCOL-M6 "Reenviador").
func DNSClients(self Node, views []View, up []DNSUpstream, routers []Node) []string {
	var mine []netip.Addr
	for _, u := range up {
		for _, s := range u.Servers {
			if r := dnsRouter(routers, s); r != nil && r.ID == self.ID && !slices.Contains(mine, s) {
				mine = append(mine, s)
			}
		}
	}
	var out []string
	for _, v := range views {
		if slices.ContainsFunc(mine, func(s netip.Addr) bool { return reaches53(v.In, s) }) {
			out = append(out, v.PeerID)
		}
	}
	return out
}
