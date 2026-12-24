package filter

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"relnet/internal/execx"
	"relnet/internal/via"
)

const nftTimeout = 10 * time.Second

// NewNFT is the filter of the kernel backend: an nftables table
// "relnet_<ifname>" (inet family), replaced atomically on every Set by one
// `nft -f -` transaction fed through stdin. It is loaded right away in
// default-deny form (only replies to this host's own flows get in), which
// also replaces a table left behind by a crashed agent.
//
// Semantics match the userspace filter: replies to flows this host started
// are accepted (ct direction reply); every packet of a flow a peer started is
// checked against the rule sets, so removing a rule, or the nft element
// timeout derived from Rule.Expires, cuts connections that are already open
// without deleting conntrack entries (no conntrack-tools needed) and without
// the agent being alive. IPv6 and packets not addressed to self are dropped.
//
// M5: the table always has a forward chain too. On any node it drops what a
// peer sends through this host to somewhere else: with ip_forward=1, which
// Docker and network namespaces inherit, the input chain never sees it
// (H19). After SetForward(On) (subnet router or exit node) the chain is the
// router's: default deny for what comes from the mesh, (src, dst, port)
// interval sets with element timeouts for the Dst rules, the Internet sets
// for exit nodes, replies accepted and nothing new into the mesh from the
// LAN. Masquerade is not here: it belongs to fwd.
func NewNFT(ctx context.Context, x execx.Runner, ifname string, now func() time.Time) (Filter, func() error, error) {
	if err := execx.CheckIfname(ifname); err != nil {
		return nil, nil, fmt.Errorf("filter: %w", err)
	}
	if now == nil {
		now = time.Now
	}
	n := &nftFilter{x: x, ifname: ifname, table: nftTableName(ifname), now: now}
	if err := n.load(ctx, nftScript(n.table, n.ifname, netip.Addr{}, nil, nil, now())); err != nil {
		return nil, nil, err
	}
	registerNFT(n) // M6: NewLANIngress puts its rules in this table
	cleanup := func() error {
		unregisterNFT(n)
		ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
		defer cancel()
		if _, err := x.Run(ctx, "nft", "delete", "table", "inet", n.table); err != nil {
			return fmt.Errorf("filter: %w", err)
		}
		return nil
	}
	return n, cleanup, nil
}

type nftFilter struct {
	mu     sync.Mutex
	x      execx.Runner
	ifname string
	table  string
	now    func() time.Time
	// last loaded state, which SetForward renders again
	self  Self
	rules []Rule
	fwd   *ForwardConfig // nil = not a router
	// M6 LAN ingress (lan.go): lanOn while a LANIngress lives on this
	// table; lan its rules.
	lanOn bool
	lan   []Rule
	// M7 site rules (site.go): siteOn while a Site lives on this table.
	siteOn bool
	site   []Rule
	clamp  bool
}

// state is the table's current state, for a reload with one part changed.
func (n *nftFilter) state() nftState {
	return nftState{self: n.self, rules: n.rules, fwd: n.fwd, lanOn: n.lanOn, lan: n.lan, siteOn: n.siteOn, site: n.site, clamp: n.clamp}
}

// setSite reloads the table with the site part (site.go). On error the
// previous table and state stay.
func (n *nftFilter) setSite(ctx context.Context, on bool, rules []Rule, clamp bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.state()
	st.siteOn, st.site, st.clamp = on, rules, clamp
	if err := n.load(ctx, nftRender(n.table, n.ifname, st, n.now())); err != nil {
		return err
	}
	n.siteOn, n.site, n.clamp = on, rules, clamp
	return nil
}

// setLAN reloads the table with the LAN ingress part (lan.go). On error
// the previous table and state stay.
func (n *nftFilter) setLAN(ctx context.Context, on bool, rules []Rule) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.state()
	st.lanOn, st.lan = on, rules
	if err := n.load(ctx, nftRender(n.table, n.ifname, st, n.now())); err != nil {
		return err
	}
	n.lanOn, n.lan = on, rules
	return nil
}

var (
	_ Router    = (*nftFilter)(nil)
	_ DualStack = (*nftFilter)(nil)
	_ DualStack = (*engine)(nil)
)

func (n *nftFilter) Set(self netip.Addr, rules []Rule) error {
	return n.SetSelf(Self{V4: self}, rules)
}

// SetSelf is Set with this node's IPv6 address too (M6): the table then
// filters IPv6 like IPv4 (one inet table, SP7) instead of dropping it.
func (n *nftFilter) SetSelf(self Self, rules []Rule) error {
	if err := checkRules(self, rules); err != nil {
		return err
	}
	rules = cloneRules(rules)
	n.mu.Lock()
	defer n.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	st := n.state()
	st.self, st.rules = self, rules
	if err := n.load(ctx, nftRender(n.table, n.ifname, st, n.now())); err != nil {
		return err
	}
	n.self, n.rules = self, rules
	return nil
}

// SetForward reloads the table with the router's forward chain (On) or the
// plain one. On error the previous table stays in force.
func (n *nftFilter) SetForward(c ForwardConfig) error {
	if err := checkForward(c); err != nil {
		return err
	}
	var fwd *ForwardConfig
	if c.On {
		c.Exclude, c.Routes = slices.Clone(c.Exclude), slices.Clone(c.Routes)
		fwd = &c
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	st := n.state()
	st.fwd = fwd
	if err := n.load(ctx, nftRender(n.table, n.ifname, st, n.now())); err != nil {
		return err
	}
	n.fwd = fwd
	return nil
}

func cloneRules(rules []Rule) []Rule {
	out := slices.Clone(rules)
	for i := range out {
		out[i].Ports = slices.Clone(out[i].Ports)
		out[i].Dst = out[i].Dst.Masked()
	}
	return out
}

func (n *nftFilter) load(ctx context.Context, script string) error {
	if _, err := n.x.RunInput(ctx, []byte(script), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("filter: nft: %w", err)
	}
	return nil
}

// nftTableName maps an interface name (already validated) to an nft
// identifier.
func nftTableName(ifname string) string {
	return "relnet_" + strings.Map(func(r rune) rune {
		if r == '.' || r == '-' {
			return '_'
		}
		return r
	}, ifname)
}

// nftElem is one set element; timeout 0 = no expiry.
type nftElem struct {
	key     string
	timeout int64 // seconds
}

// addElem merges e into m keeping the longest lifetime (0 = forever wins).
func addElem(m map[string]int64, key string, timeout int64) {
	if old, ok := m[key]; ok {
		timeout = longest(old, timeout)
	}
	m[key] = timeout
}

// longest is the longer of two element lifetimes (0 = forever).
func longest(a, b int64) int64 {
	if a == 0 || b == 0 {
		return 0
	}
	return max(a, b)
}

func sortedElems(m map[string]int64) []nftElem {
	out := make([]nftElem, 0, len(m))
	for k, t := range m {
		out = append(out, nftElem{k, t})
	}
	slices.SortFunc(out, func(a, b nftElem) int { return strings.Compare(a.key, b.key) })
	return out
}

// nftRange is the destination prefix of a forwarding set element and its
// timeout in seconds (0 = none).
type nftRange struct {
	dst     netip.Prefix
	timeout int64
}

// fwdKey groups the elements of a forwarding set: source and, in fwd_port,
// the port (0 = none).
type fwdKey struct {
	src  netip.Addr
	port uint16
}

// rangeElems renders interval set elements "<src> . <prefix>[ . <port>]",
// in the order of the set's type. nft rejects
// overlapping intervals in one set, and two CIDRs either nest or are
// disjoint: per key, a prefix inside another one is dropped and the outer
// one keeps its own lifetime. If the inner one would have lived longer, the
// grant shrinks (fails closed) until the agent's next Set after the outer
// one expires, which renders the inner one alone again.
func rangeElems(m map[fwdKey][]nftRange) []nftElem {
	var out []nftElem
	for key, rs := range m {
		for _, r := range mergeNested(rs) {
			e := nftElem{fmt.Sprintf("%s . %s", key.src, r.dst), r.timeout}
			if key.port != 0 {
				e.key += fmt.Sprintf(" . %d", key.port)
			}
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b nftElem) int { return strings.Compare(a.key, b.key) })
	return out
}

// nftScript renders the whole table. self invalid = default deny (no
// rules); fwd nil = not a router (forwarding rules are not loaded).
func nftScript(table, ifname string, self netip.Addr, rules []Rule, fwd *ForwardConfig, now time.Time) string {
	return nftRender(table, ifname, nftState{self: Self{V4: self}, rules: rules, fwd: fwd}, now)
}

// nftState is what the table renders.
type nftState struct {
	self  Self
	rules []Rule
	fwd   *ForwardConfig
	// M6 LAN ingress: only rendered on a router (fwd != nil).
	lanOn bool
	lan   []Rule
	// M7 site rules and MSS clamp: only rendered on a router.
	siteOn bool
	site   []Rule
	clamp  bool
}

// famSets are the rendered elements of the rule sets of one family.
type famSets struct {
	all, ports, icmp          map[string]int64
	fwdAll, fwdPort, fwdICMP  map[fwdKey][]nftRange
	inetAll, inetPort, inetIC map[string]int64
}

func newFamSets() *famSets {
	return &famSets{
		all: map[string]int64{}, ports: map[string]int64{}, icmp: map[string]int64{},
		fwdAll: map[fwdKey][]nftRange{}, fwdPort: map[fwdKey][]nftRange{}, fwdICMP: map[fwdKey][]nftRange{},
		inetAll: map[string]int64{}, inetPort: map[string]int64{}, inetIC: map[string]int64{},
	}
}

func (s *famSets) add(r Rule, ttl int64, router bool) {
	src := r.Src.String()
	switch {
	case toSelf(&r):
		addElem(s.icmp, src, ttl)
		if r.All {
			addElem(s.all, src, ttl)
			return
		}
		for _, p := range r.Ports {
			addElem(s.ports, fmt.Sprintf("%s . %d", src, p), ttl)
		}
	case !router:
		// not a router: never loaded
	case r.Dst.IsValid():
		if r.Dst.Addr().Is4() != r.Src.Is4() {
			return // a family's packet never matches the other's prefix
		}
		dst, k := nftRange{r.Dst.Masked(), ttl}, fwdKey{src: r.Src}
		s.fwdICMP[k] = append(s.fwdICMP[k], dst)
		if r.All {
			s.fwdAll[k] = append(s.fwdAll[k], dst)
			return
		}
		for _, p := range r.Ports {
			kp := fwdKey{r.Src, p}
			s.fwdPort[kp] = append(s.fwdPort[kp], dst)
		}
	case r.Internet:
		addElem(s.inetIC, src, ttl)
		if r.All {
			addElem(s.inetAll, src, ttl)
			return
		}
		for _, p := range r.Ports {
			addElem(s.inetPort, fmt.Sprintf("%s . %d", src, p), ttl)
		}
	}
}

// lanIn are the rules to self from LAN prefixes of one family (M7,
// Rule.SrcPrefix); on = there is one, so its sets exist.
type lanIn struct {
	on   bool
	all  []nftRange
	port map[uint16][]nftRange
}

func newLANIn() *lanIn { return &lanIn{port: map[uint16][]nftRange{}} }

func (l *lanIn) add(r Rule, ttl int64) {
	rg := nftRange{r.SrcPrefix.Masked(), ttl}
	if r.All {
		l.all = append(l.all, rg)
	}
	for _, p := range r.Ports {
		l.port[p] = append(l.port[p], rg)
	}
}

func (l *lanIn) write(set func(name, typ, flags string, el []nftElem), f nftFam) {
	if !l.on {
		return
	}
	var all, port []nftElem
	for _, r := range mergeNested(l.all) {
		all = append(all, nftElem{r.dst.String(), r.timeout})
	}
	for p, rs := range l.port {
		for _, r := range mergeNested(rs) {
			port = append(port, nftElem{r.dst.String() + " . " + itoa(p), r.timeout})
		}
	}
	sortElems(all)
	sortElems(port)
	set("allow_lan"+f.sfx+"_all", f.addrT, "interval,timeout", all)
	set("allow_lan"+f.sfx+"_port", f.addrT+" . inet_service", "interval,timeout", port)
}

// nftFam is what differs between the families in the table: set names
// (prefix "" or "6"), types and the match expressions.
type nftFam struct {
	sfx, addrT, ip, icmp string
}

var (
	fam4 = nftFam{"", "ipv4_addr", "ip", "icmp"}
	fam6 = nftFam{"6", "ipv6_addr", "ip6", "icmpv6"}
)

// nftRender renders the whole table. self.V4 invalid = default deny (no
// rules); fwd nil = not a router (forwarding rules are not loaded).
// self.V6 invalid = IPv6 dropped (M2-M5); valid = IPv6 rules and sets
// next to the IPv4 ones (M6, SP7: one inet table for both).
func nftRender(table, ifname string, st nftState, now time.Time) string {
	self, fwd := st.self.V4, st.fwd
	dual := st.self.V6.IsValid()
	lan := st.lanOn && fwd != nil
	site := st.siteOn && fwd != nil
	site6 := site && dual && siteV6(st.site)
	s4, s6 := newFamSets(), newFamSets()
	// M7: rules to self from a LAN prefix behind a router (M8: IPv6 too).
	lanIn4, lanIn6 := newLANIn(), newLANIn()
	rules := st.rules
	if fwd != nil {
		rules = clipForward(rules, fwd, st.self.Via) // audit 1.5
	}
	for _, r := range rules {
		// Also for expired ones: the sets stay while the map has the rule.
		if r.SrcPrefix.IsValid() {
			if r.SrcPrefix.Addr().Is4() {
				lanIn4.on = true
			} else {
				lanIn6.on = dual
			}
		}
		var ttl int64
		if !r.Expires.IsZero() {
			left := r.Expires.Sub(now)
			if left <= 0 {
				continue // already expired
			}
			ttl = max(1, int64(math.Ceil(left.Seconds())))
		}
		if r.SrcPrefix.IsValid() {
			if r.SrcPrefix.Addr().Is4() {
				lanIn4.add(r, ttl)
			} else if dual {
				lanIn6.add(r, ttl)
			}
			continue
		}
		switch {
		case r.Src.Is4():
			s4.add(r, ttl, fwd != nil)
		case dual:
			s6.add(r, ttl, fwd != nil)
		}
	}

	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	set := setWriter(w)
	sets := func(f nftFam, s *famSets, mesh6 netip.Prefix) {
		set("allow"+f.sfx+"_all", f.addrT, "timeout", sortedElems(s.all))
		set("allow"+f.sfx+"_port", f.addrT+" . inet_service", "timeout", sortedElems(s.ports))
		set("allow"+f.sfx+"_icmp", f.addrT, "timeout", sortedElems(s.icmp))
		if fwd == nil {
			return
		}
		set("fwd"+f.sfx+"_port", f.addrT+" . "+f.addrT+" . inet_service", "interval,timeout", rangeElems(s.fwdPort))
		set("fwd"+f.sfx+"_all", f.addrT+" . "+f.addrT, "interval,timeout", rangeElems(s.fwdAll))
		set("fwd"+f.sfx+"_icmp", f.addrT+" . "+f.addrT, "interval,timeout", rangeElems(s.fwdICMP))
		set("internet"+f.sfx+"_all", f.addrT, "timeout", sortedElems(s.inetAll))
		set("internet"+f.sfx+"_port", f.addrT+" . inet_service", "timeout", sortedElems(s.inetPort))
		set("internet"+f.sfx+"_icmp", f.addrT, "timeout", sortedElems(s.inetIC))
		not := notInternet(*fwd)
		if f.sfx != "" {
			not = notInternet6(*fwd, mesh6)
		}
		var el []nftElem
		for _, p := range not {
			el = append(el, nftElem{key: p.String()})
		}
		set("not_internet"+f.sfx, f.addrT, "interval", el)
	}
	inputRules := func(f nftFam, self netip.Addr) {
		w("\t\t%s daddr != %s drop", f.ip, self)
		w("\t\tmeta l4proto { tcp, udp } %s saddr @allow%s_all accept", f.ip, f.sfx)
		w("\t\tmeta l4proto { tcp, udp } %s saddr . th dport @allow%s_port accept", f.ip, f.sfx)
		w("\t\t%s type echo-request %s saddr @allow%s_icmp accept", f.icmp, f.ip, f.sfx)
	}
	lanInput := func(f nftFam, l *lanIn) {
		if l.on { // M7: TCP/UDP only, like LAN ingress
			w("\t\tmeta l4proto { tcp, udp } %s saddr @allow_lan%s_all accept", f.ip, f.sfx)
			w("\t\tmeta l4proto { tcp, udp } %s saddr . th dport @allow_lan%s_port accept", f.ip, f.sfx)
		}
	}
	mesh6 := mesh48(st.self.V6)

	// Create-then-delete makes the delete valid whether or not the table
	// exists; the whole file is one atomic transaction.
	w("table inet %s", table)
	w("delete table inet %s", table)
	w("table inet %s {", table)
	sets(fam4, s4, mesh6)
	lanIn4.write(set, fam4)
	if lan {
		writeLANSets(set, st.lan, false, now)
	}
	if site {
		writeSiteSets(set, fam4, st.site, now)
	}
	if dual {
		sets(fam6, s6, mesh6)
		lanIn6.write(set, fam6)
		if site6 {
			writeSiteSets(set, fam6, st.site, now)
		}
		if lan {
			writeLANSets(set, st.lan, true, now)
		}
	}
	w("\tchain input {")
	w("\t\ttype filter hook input priority filter; policy accept;")
	w("\t\tiifname != %q accept", ifname)
	if !dual {
		w("\t\tmeta nfproto ipv6 drop")
	}
	w("\t\tct direction reply accept")
	if dual {
		w("\t\tmeta l4proto ipv6-icmp ct state related accept")
	}
	if self.IsValid() {
		inputRules(fam4, self)
		lanInput(fam4, lanIn4)
		if dual {
			inputRules(fam6, st.self.V6)
			lanInput(fam6, lanIn6)
		}
	}
	w("\t\tdrop")
	w("\t}")
	w("\tchain forward {")
	w("\t\ttype filter hook forward priority filter; policy accept;")
	// fwdAccept are the Dst rules' accepts (match narrows them).
	fwdAccept := func(f nftFam, match string) {
		w("\t\t%smeta l4proto { tcp, udp } %s saddr . %s daddr . th dport @fwd%s_port accept", match, f.ip, f.ip, f.sfx)
		w("\t\t%smeta l4proto { tcp, udp } %s saddr . %s daddr @fwd%s_all accept", match, f.ip, f.ip, f.sfx)
		w("\t\t%s%s type echo-request %s saddr . %s daddr @fwd%s_icmp accept", match, f.icmp, f.ip, f.ip, f.sfx)
	}
	if fwd != nil {
		// M7 (SP1): a router is never a transit between peers, not even
		// for "replies".
		w("\t\tiifname %q oifname %q drop", ifname, ifname)
	}
	w("\t\tiifname != %q oifname != %q accept", ifname, ifname)
	if fwd == nil {
		// Not a router: nothing a peer sends is forwarded. What this host
		// itself forwards into the mesh (its containers, say) is left as
		// in M4.
		w("\t\tct direction reply accept")
		w("\t\tiifname %q drop", ifname)
	} else {
		if !dual {
			w("\t\tmeta nfproto ipv6 drop")
		}
		w("\t\tct direction reply accept")
		w("\t\toifname %q ct state related accept", ifname)
		if lan {
			lanAccept(w, fmt.Sprintf("iifname != %q oifname %q ", ifname, ifname), false)
			if dual {
				lanAccept(w, fmt.Sprintf("iifname != %q oifname %q ", ifname, ifname), true)
			}
		}
		w("\t\toifname %q drop", ifname)
		w("\t\tip daddr %s drop", meshPrefix)
		if dual {
			if v := st.self.Via; v.IsValid() {
				// M8 (H25): of the whole /48 only our own site, and only
				// into the translator: without it the packet would follow
				// the default route.
				fwdAccept(fam6, fmt.Sprintf("oifname %q ip6 daddr %s ", via.Ifname, v))
			}
			w("\t\tip6 daddr %s drop", mesh6)
		}
		// Audit 1.5: the control server through no router (Dst rules and
		// site rules too, not only the exit's Internet).
		for _, f := range []nftFam{fam4, fam6} {
			if f.sfx != "" && !dual {
				continue
			}
			var ex []string
			for _, p := range mergePrefixes(slices.Clone(fwd.Exclude)) {
				if p.Addr().Is4() == (f.sfx == "") {
					ex = append(ex, p.Masked().String())
				}
			}
			if len(ex) > 0 {
				w("\t\t%s daddr { %s } drop", f.ip, strings.Join(ex, ", "))
			}
		}
		if site {
			siteAccept(w, fam4)
		}
		if site6 {
			siteAccept(w, fam6)
		}
		if self.IsValid() {
			fams := []nftFam{fam4}
			if dual {
				fams = append(fams, fam6)
			}
			for _, f := range fams {
				fwdAccept(f, "")
			}
			for _, f := range fams {
				w("\t\t%s daddr @not_internet%s drop", f.ip, f.sfx)
			}
			for _, f := range fams {
				w("\t\tmeta l4proto { tcp, udp } %s saddr @internet%s_all accept", f.ip, f.sfx)
				w("\t\tmeta l4proto { tcp, udp } %s saddr . th dport @internet%s_port accept", f.ip, f.sfx)
				w("\t\t%s type echo-request %s saddr @internet%s_icmp accept", f.icmp, f.ip, f.sfx)
			}
		}
		w("\t\tdrop")
	}
	w("\t}")
	if lan {
		lanPostrouting(w, ifname, st.lan, dual)
	}
	if site && st.clamp {
		clampChain(w, ifname)
	}
	w("}")
	return b.String()
}
