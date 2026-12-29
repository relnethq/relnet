package acl

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"relnet/internal/policy"
)

var (
	labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// emailRe is the user:<email> of PROTOCOL-M4 (the characters subjectRe
	// of the control accepts, lowercase, one @ with both sides non-empty).
	emailRe = regexp.MustCompile(`^[a-z0-9._+-]+@[a-z0-9.-]+$`)
)

const (
	maxPorts       = 64
	maxDescription = 200
	maxEmail       = 128
)

// Parse decodes a document strictly (unknown fields are errors), checks
// limits, selectors, group and tag references and ports, and returns every
// problem with its path. A nil Doc comes with at least one Problem.
//
// Tag references are checked against tag_owners only partly: a tag is also
// defined when some live node carries it (PROTOCOL-M4), which Parse cannot
// know; the caller finishes the check with UndefinedTags.
func Parse(b []byte) (*Doc, []Problem) {
	if len(b) > MaxBytes {
		return nil, []Problem{{Path: "", Message: fmt.Sprintf("document larger than %d KiB", MaxBytes>>10)}}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var d Doc
	if err := dec.Decode(&d); err != nil {
		return nil, []Problem{{Path: jsonPath(err), Message: "invalid JSON: " + err.Error()}}
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, []Problem{{Path: "", Message: "invalid JSON: trailing data after the document"}}
	}
	if ps := d.check(); len(ps) > 0 {
		return nil, ps
	}
	return &d, nil
}

// jsonPath is the field an encoding/json error is about, when it says.
func jsonPath(err error) string {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return te.Field
	}
	return ""
}

type checker struct{ ps []Problem }

func (c *checker) add(path, format string, a ...any) {
	c.ps = append(c.ps, Problem{Path: path, Message: fmt.Sprintf(format, a...)})
}

// selector kinds allowed in each place.
const (
	selStar = 1 << iota
	selTag
	selNode
	selUser
	selGroup
	selIdP // tests only: someone in that provider group
)

// checkSel validates one selector at path, allowed in the kinds of mask.
func (c *checker) checkSel(d *Doc, path, s string, mask int) {
	kind, name, ok := strings.Cut(s, ":")
	switch {
	case s == "*":
		if mask&selStar == 0 {
			c.add(path, `"*" is not allowed here`)
		}
	case !ok:
		c.add(path, "%q is not a selector (*, tag:<tag>, node:<name>, user:<email>, group:<name>)", s)
	case kind == "tag":
		if mask&selTag == 0 {
			c.add(path, "tag: is not allowed here")
		} else if !labelRe.MatchString(name) {
			c.add(path, "tag must be a lowercase DNS label")
		}
	case kind == "node":
		if mask&selNode == 0 {
			c.add(path, "node: is not allowed here")
		} else if !labelRe.MatchString(name) {
			c.add(path, "node name must be a lowercase DNS label")
		}
	case kind == "user":
		if mask&selUser == 0 {
			c.add(path, "user: is not allowed here")
		} else if !validEmail(name) {
			c.add(path, "user: must be a lowercase email, e.g. user:alice@example.com")
		}
	case kind == "idp" && mask&selIdP != 0:
		if !validIdPGroup(name) {
			c.add(path, "an identity provider group is idp:<1-256 printable characters, no spaces>")
		}
	case kind == "group":
		switch {
		case mask&selGroup == 0:
			c.add(path, "group: is only allowed in src, members and tag_owners")
		case !labelRe.MatchString(name):
			c.add(path, "group name must be a lowercase DNS label")
		case d.Groups[s] == nil:
			c.add(path, "undefined group %q", s)
		}
	default:
		c.add(path, "unknown selector kind %q (*, tag:, node:, user:, group:)", kind)
	}
}

func validEmail(e string) bool {
	local, domain, ok := strings.Cut(e, "@")
	return ok && local != "" && domain != "" && len(e) <= maxEmail && emailRe.MatchString(e)
}

func (d *Doc) check() []Problem {
	var c checker
	if len(d.Rules) > MaxRules {
		c.add("rules", "at most %d rules", MaxRules)
	}
	if len(d.Groups) > MaxGroups {
		c.add("groups", "at most %d groups", MaxGroups)
	}
	if len(d.Tests) > MaxTests {
		c.add("tests", "at most %d tests", MaxTests)
	}
	if len(c.ps) > 0 {
		return c.ps
	}
	c.checkRoutes(d)
	c.checkAccessApprovers(d)
	for _, g := range sortedKeys(d.Groups) {
		path := "groups." + g
		if name, ok := strings.CutPrefix(g, "group:"); !ok || !labelRe.MatchString(name) {
			c.add(path, "a group is group:<lowercase DNS label>")
		}
		if d.Groups[g] == nil {
			d.Groups[g] = []string{} // null: an empty group, still defined
		}
		for i, m := range d.Groups[g] {
			if strings.HasPrefix(m, "group:") {
				c.add(fmt.Sprintf("%s[%d]", path, i), "groups do not nest")
				continue
			}
			// M5 (F0, Q8): idp:<group of the identity provider>, resolved
			// to people by Resolve (stream G) before anything evaluates it.
			if g, ok := strings.CutPrefix(m, IdPPrefix); ok {
				if !validIdPGroup(g) {
					c.add(fmt.Sprintf("%s[%d]", path, i), "an identity provider group is idp:<1-256 printable characters, no spaces>")
				}
				continue
			}
			c.checkSel(d, fmt.Sprintf("%s[%d]", path, i), m, selUser)
		}
	}
	for _, t := range sortedKeys(d.TagOwners) {
		path := "tag_owners." + t
		if name, ok := strings.CutPrefix(t, "tag:"); !ok || !labelRe.MatchString(name) {
			c.add(path, "a tag is tag:<lowercase DNS label>")
		}
		for i, o := range d.TagOwners[t] {
			c.checkSel(d, fmt.Sprintf("%s[%d]", path, i), o, selUser|selGroup)
		}
	}
	for i, m := range d.Members {
		c.checkSel(d, fmt.Sprintf("members[%d]", i), m, selUser|selGroup)
	}
	ids := map[string]int{}
	for i, r := range d.Rules {
		ids[ruleID(r, i)]++
	}
	for i, r := range d.Rules {
		path := fmt.Sprintf("rules[%d]", i)
		if r.ID != "" && !labelRe.MatchString(r.ID) {
			c.add(path+".id", "id must be a lowercase DNS label")
		}
		if ids[ruleID(r, i)] > 1 {
			c.add(path+".id", "duplicate rule id %q (a rule without id is named by its index)", ruleID(r, i))
		}
		if len(r.Description) > maxDescription {
			c.add(path+".description", "at most %d characters", maxDescription)
		}
		if len(r.Src) == 0 {
			c.add(path+".src", "at least one selector")
		}
		lan := false
		var lanSrcs []netip.Prefix
		for j, s := range r.Src {
			p := fmt.Sprintf("%s.src[%d]", path, j)
			if _, _, ok, _ := CutSite(s); ok { // M8
				c.add(p, "%q: %sN is only allowed in dst", s, SiteSuffix)
				continue
			}
			// M6 (PROTOCOL-M6 "LAN → malla"): host:<name> or a CIDR is a
			// LAN behind a router with lan_ingress (routability is the
			// control's check, lan_src_unroutable).
			if q, ok, err := d.lanSource(s, false); ok {
				lan = true
				if err != nil {
					c.add(p, "%v", err)
				} else {
					lanSrcs = append(lanSrcs, q)
				}
				continue
			}
			if isRouteSelector(s) {
				c.add(p, "%q is only allowed in dst (src takes *, tag:, node:, user:, group:, and LAN sources host:<name> or a CIDR)", s)
				continue
			}
			c.checkSel(d, p, s, selStar|selTag|selNode|selUser|selGroup)
		}
		if len(r.Dst) == 0 {
			c.add(path+".dst", "at least one selector")
		}
		for j, s := range r.Dst {
			p := fmt.Sprintf("%s.dst[%d]", path, j)
			if _, _, site, _ := CutSite(s); site || isRouteSelector(s) {
				if lan { // M7: site-to-site
					c.checkSiteDestination(d, p, s, lanSrcs, false)
					continue
				}
				c.checkDestination(d, p, s, false)
				continue
			}
			c.checkSel(d, p, s, selStar|selTag|selNode|selUser)
		}
		switch {
		case r.AllPorts && len(r.Ports) > 0:
			c.add(path, "ports and all_ports are exclusive")
		case !r.AllPorts && len(r.Ports) == 0:
			c.add(path+".ports", "between 1 and %d ports, or all_ports", maxPorts)
		case len(r.Ports) > maxPorts:
			c.add(path+".ports", "at most %d ports", maxPorts)
		}
		seen := map[int]bool{}
		for j, p := range r.Ports {
			switch {
			case p < 1 || p > 65535:
				c.add(fmt.Sprintf("%s.ports[%d]", path, j), "%d is not a port (1-65535)", p)
			case seen[p]:
				c.add(fmt.Sprintf("%s.ports[%d]", path, j), "port %d is repeated", p)
			}
			seen[p] = true
		}
	}
	for i, t := range d.Tests {
		path := fmt.Sprintf("tests[%d]", i)
		from, fromLAN, err := d.lanSource(t.From, true) // M6: a LAN machine (host:, CIDR, address)
		_, _, fromSite, _ := CutSite(t.From)
		switch {
		case fromSite:
			c.add(path+".from", "%q: %sN is only allowed in to", t.From, SiteSuffix)
		case fromLAN && err != nil:
			c.add(path+".from", "%v", err)
		case fromLAN:
		case isRouteSelector(t.From):
			c.add(path+".from", "%q is only allowed in to", t.From)
		default:
			c.checkSel(d, path+".from", t.From, selStar|selTag|selNode|selUser|selIdP)
		}
		_, _, toSite, _ := CutSite(t.To)
		if _, _, ok, _ := d.destination(t.To, true); ok || toSite {
			if fromLAN { // M7: site-to-site
				var srcs []netip.Prefix
				if err == nil {
					srcs = append(srcs, from)
				}
				c.checkSiteDestination(d, path+".to", t.To, srcs, true)
			} else {
				c.checkDestination(d, path+".to", t.To, true)
			}
		} else {
			c.checkSel(d, path+".to", t.To, selStar|selTag|selNode|selUser|selIdP)
		}
		if t.Port < 1 || t.Port > 65535 {
			c.add(path+".port", "must be between 1 and 65535")
		}
		if t.Expect != Allow && t.Expect != Deny {
			c.add(path+".expect", "must be allow or deny")
		}
	}
	return c.ps
}

func sortedKeys(m map[string][]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// ruleID is the name of rule i in acl_rule: its id, or its index.
func ruleID(r Rule, i int) string {
	if r.ID != "" {
		return r.ID
	}
	return strconv.Itoa(i)
}

// UndefinedTags finishes Parse's reference check: every tag: a rule or a
// test names must have tag_owners or be carried by some live node (known).
// The problems have paths like Parse's.
func UndefinedTags(d *Doc, known func(tag string) bool) []Problem {
	var c checker
	check := func(path, s string) {
		if tag, ok := strings.CutPrefix(s, "tag:"); ok {
			if _, owned := d.TagOwners[s]; !owned && !known(tag) {
				c.add(path, "undefined tag %q: no tag_owners entry and no node carries it", s)
			}
		}
	}
	for i, r := range d.Rules {
		for j, s := range r.Src {
			check(fmt.Sprintf("rules[%d].src[%d]", i, j), s)
		}
		for j, s := range r.Dst {
			check(fmt.Sprintf("rules[%d].dst[%d]", i, j), s)
		}
	}
	for i, t := range d.Tests {
		check(fmt.Sprintf("tests[%d].from", i), t.From)
		check(fmt.Sprintf("tests[%d].to", i), t.To)
	}
	if a := d.AutoApprovers; a != nil {
		for _, k := range sortedKeys(a.Routes) {
			for j, s := range a.Routes[k] {
				check(fmt.Sprintf("auto_approvers.routes.%s[%d]", k, j), s)
			}
		}
		for j, s := range a.ExitNode {
			check(fmt.Sprintf("auto_approvers.exit_node[%d]", j), s)
		}
		for i, r := range a.Access {
			for j, s := range r.Dst {
				check(fmt.Sprintf("auto_approvers.access[%d].dst[%d]", i, j), s)
			}
		}
	}
	return c.ps
}

// Canonical is d as stored and served: compact JSON with every collection
// present (no nulls) and map keys sorted, so two documents that mean the
// same are byte-equal.
func Canonical(d *Doc) []byte {
	c := Doc{Groups: map[string][]string{}, TagOwners: map[string][]string{}, Members: []string{}, Rules: []Rule{}, Tests: []Test{}}
	if d != nil {
		for k, v := range d.Groups {
			c.Groups[k] = nonNil(v)
		}
		for k, v := range d.TagOwners {
			c.TagOwners[k] = nonNil(v)
		}
		c.Members = nonNil(d.Members)
		for _, r := range d.Rules {
			r.Src, r.Dst = nonNil(r.Src), nonNil(r.Dst)
			c.Rules = append(c.Rules, r)
		}
		c.Tests = append(c.Tests, d.Tests...)
		// M5: absent when empty, so an M4 document keeps its bytes.
		if len(d.Hosts) > 0 {
			c.Hosts = d.Hosts
		}
		if a := d.AutoApprovers; a != nil && (len(a.Routes) > 0 || len(a.ExitNode) > 0 || len(a.Access) > 0) {
			ca := &AutoApprovers{ExitNode: a.ExitNode, Access: a.Access}
			if len(a.Routes) > 0 {
				ca.Routes = map[string][]string{}
				for k, v := range a.Routes {
					ca.Routes[k] = nonNil(v)
				}
			}
			c.AutoApprovers = ca
		}
	}
	b, _ := json.Marshal(c) // maps marshal with sorted keys
	return b
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Compile turns d (version N) into permanent grants: Source "acl",
// Permanent, ID "v<N>:<rule id or index>", one per src×dst, group:
// expanded, All for all_ports.
func Compile(d *Doc, version int64) []policy.Grant {
	if d == nil {
		return nil
	}
	var out []policy.Grant
	for i, r := range d.Rules {
		id := fmt.Sprintf("v%d:%s", version, ruleID(r, i))
		var srcs []string
		lans := map[string]netip.Prefix{} // LAN subject → its prefix
		for _, s := range r.Src {
			switch p, lan, err := d.lanSource(s, false); {
			case lan && err != nil: // Parse refuses it; never widen access
			case lan: // M6: one grant per LAN prefix ("lan:<prefix>")
				srcs = append(srcs, policy.LANSubject(p))
				lans[policy.LANSubject(p)] = p
			case strings.HasPrefix(s, "group:"):
				srcs = append(srcs, d.Groups[s]...)
			default:
				srcs = append(srcs, s)
			}
		}
		srcs = dedupe(srcs)
		// M5: host:, CIDR and autogroup:internet become one grant per src
		// with every prefix of the rule (Grant.Dst) and one with Internet;
		// node selectors stay one grant per src×dst.
		var (
			dsts     []string
			prefixes []netip.Prefix
			sites    []policy.SitePrefix // M8: "…@site:N", their own grant
			internet bool
		)
		for _, t := range dedupe(slices.Clone(r.Dst)) {
			if sp, ok, err := d.SiteTarget(t, false); ok {
				if err == nil { // Parse refuses it; never widen access
					sites = append(sites, sp)
				}
				continue
			}
			p, inet, ok, err := d.destination(t, false)
			switch {
			case !ok:
				dsts = append(dsts, t)
			case err != nil: // Parse refuses it; never widen access
			case inet:
				internet = true
			default:
				prefixes = append(prefixes, p)
			}
		}
		prefixes, sites = sortPrefixes(prefixes), sortSites(sites)
		var ports []int
		if !r.AllPorts {
			ports = slices.Clone(r.Ports)
			slices.Sort(ports)
			ports = slices.Compact(ports)
		}
		for _, s := range srcs {
			for _, t := range dsts {
				out = append(out, policy.Grant{ID: id, Subject: s, Target: t, Ports: ports, All: r.AllPorts,
					Active: true, Permanent: true, Source: policy.SourceACL})
			}
			if p, ok := lans[s]; ok {
				// M7 site-to-site: the prefixes of the rule of the LAN's
				// family (M8) that do not overlap it (lan_overlap; never
				// the Internet nor a @site:N, Parse refuses them).
				var site []netip.Prefix
				for _, q := range prefixes {
					if sameFamily(q, p) && !q.Overlaps(p) {
						site = append(site, q)
					}
				}
				if len(site) > 0 {
					out = append(out, policy.Grant{ID: id, Subject: s, Ports: ports, All: r.AllPorts, Dst: site,
						Active: true, Permanent: true, Source: policy.SourceACL})
				}
				continue
			}
			if len(prefixes) > 0 {
				out = append(out, policy.Grant{ID: id, Subject: s, Ports: ports, All: r.AllPorts, Dst: prefixes,
					Active: true, Permanent: true, Source: policy.SourceACL})
			}
			if len(sites) > 0 {
				out = append(out, policy.Grant{ID: id, Subject: s, Ports: ports, All: r.AllPorts, DstSite: sites,
					Active: true, Permanent: true, Source: policy.SourceACL})
			}
			if internet {
				out = append(out, policy.Grant{ID: id, Subject: s, Ports: ports, All: r.AllPorts, Internet: true,
					Active: true, Permanent: true, Source: policy.SourceACL})
			}
		}
	}
	return out
}

// dedupe drops repeated strings, keeping the first of each.
func dedupe(s []string) []string {
	seen := make(map[string]bool, len(s))
	out := s[:0]
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// testTime is the instant tests are evaluated at: ACL grants are
// permanent, so any instant gives the same answer.
var testTime = time.Unix(0, 0).UTC()

// synthetic is the node a test selector stands for: a regular node that
// matches that selector and as little else as possible (it still matches
// "*", like every regular node). role keeps from and to apart when both
// use the same selector.
func synthetic(sel, role string) policy.Node {
	n := policy.Node{ID: "~test-" + role, Name: "~test-" + role}
	switch kind, name, _ := strings.Cut(sel, ":"); kind {
	case "tag":
		n.Tags = []string{name}
	case "node":
		n.Name = name
	case "user":
		n.Owner = &sel
	case "idp": // M5: someone in that provider group (withIdPTestPeople)
		o := idpTestOwner(name)
		n.Owner = &o
	}
	return n
}

// RunTests evaluates d.Tests on synthetic nodes (one per selector) through
// policy.Compute: a test passes when what the "to" node accepts from the
// "from" node on Port (its In rules) matches Expect. Tests see only the
// document's rules (no access grants) and always as enforced (policy
// grants), so they mean the same in every network.
func RunTests(d *Doc, version int64) []TestResult {
	if d == nil {
		return []TestResult{}
	}
	grants := Compile(withIdPTestPeople(d), version)
	out := make([]TestResult, 0, len(d.Tests))
	for i, t := range d.Tests {
		from, to := synthetic(t.From, "from"), synthetic(t.To, "to")
		// M5: "to" may be a prefix (host:, CIDR, IPv4 address) or the
		// Internet: a synthetic router serving exactly that, and the test
		// passes when what it forwards from "from" covers all of it.
		dst, internet, route, err := d.destination(t.To, true)
		if route {
			to = policy.Node{ID: "~test-to", Name: "~test-to"}
			if internet {
				to.ExitNode = true
			} else if err == nil {
				to.Routes = []netip.Prefix{dst}
				if dst.Addr().Is6() { // M6: an IPv6 route needs the router's IPv6
					to.IP6 = testIP6
				}
			}
		}
		got := Deny
		// M8: "to" may be a network of one site (…@site:N): the synthetic
		// router serves it in that site, and both ends can do 4via6.
		site, toSite, serr := d.SiteTarget(t.To, true)
		if toSite {
			to = policy.Node{ID: "~test-to", Name: "~test-to"}
			if serr == nil {
				to.Site, to.SiteRoutes, to.Via6, from.Via6 = site.Site, []netip.Prefix{site.Prefix}, true, true
			}
		}
		// M6: from a LAN machine: a synthetic router letting every LAN in
		// (lan_ingress 0.0.0.0/0 and, M8, ::/0, so it serves every LAN
		// rule), and the test passes when its rules towards "to" let all
		// of the "from" prefix in on Port (Out with SrcLAN covering it).
		//
		// M7: from a LAN machine to a prefix (site-to-site): the same
		// synthetic router (understanding lan_src and, M8, lan_src6) and
		// the synthetic router of "to"; the test passes when its rules
		// towards that router let all of "from" reach all of "to" on Port.
		if src, lan, lerr := d.lanSource(t.From, true); lan {
			r := policy.Node{ID: "~test-from", Name: "~test-from", LANIngress: []netip.Prefix{ExitRoute, ExitRoute6}}
			for _, n := range []*policy.Node{&r, &to} {
				n.LANSrc, n.LANSrc6, n.IP6 = true, true, testIP6
			}
			switch {
			case lerr != nil || internet || toSite || err != nil:
			default:
				views, _ := policy.Compute(policy.Grants, r, []policy.Node{r, to}, grants, testTime)
				for _, v := range views {
					if v.PeerID == to.ID && ((!route && policy.Covers(allowedSrcLAN(v.Out, t.Port), src)) ||
						(route && policy.SiteCovers(v.Out, t.Port, src, dst))) {
						got = Allow
					}
				}
			}
			out = append(out, TestResult{Index: i, Passed: got == t.Expect, Got: got})
			continue
		}
		views, _ := policy.Compute(policy.Grants, to, []policy.Node{from, to}, grants, testTime)
		for _, v := range views {
			if v.PeerID != from.ID {
				continue
			}
			switch {
			case toSite:
				if serr == nil && policy.ViaCovers(v.In, t.Port, site) {
					got = Allow
				}
			case !route && allows(v.In, t.Port):
				got = Allow
			case route && internet && allowsInternet(v.In, t.Port):
				got = Allow
			case route && !internet && err == nil && policy.Covers(allowedDst(v.In, t.Port), dst):
				got = Allow
			}
		}
		out = append(out, TestResult{Index: i, Passed: got == t.Expect, Got: got})
	}
	return out
}

// allows reports whether rules towards the node itself (no Dst, not
// Internet) allow port.
func allows(rs []policy.Rule, port int) bool {
	for _, r := range rs {
		if len(r.Dst) == 0 && len(r.DstSite) == 0 && !r.Internet && (r.All || slices.Contains(r.Ports, port)) {
			return true
		}
	}
	return false
}

func allowsInternet(rs []policy.Rule, port int) bool {
	for _, r := range rs {
		if r.Internet && (r.All || slices.Contains(r.Ports, port)) {
			return true
		}
	}
	return false
}

// testIP6 is the IPv6 mesh address of RunTests' synthetic IPv6 routers.
var testIP6 = netip.MustParseAddr("fd00:7e57::1")

// allowedSrcLAN is every LAN prefix rules let in on port (M6).
func allowedSrcLAN(rs []policy.Rule, port int) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range rs {
		if r.All || slices.Contains(r.Ports, port) {
			out = append(out, r.SrcLAN...)
		}
	}
	return out
}

// allowedDst is every prefix rules let through on port.
func allowedDst(rs []policy.Rule, port int) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range rs {
		if r.All || slices.Contains(r.Ports, port) {
			out = append(out, r.Dst...)
		}
	}
	return out
}

// sortPrefixes sorts and dedupes prefixes (by address, then length).
func sortPrefixes(ps []netip.Prefix) []netip.Prefix {
	slices.SortFunc(ps, comparePrefix)
	return slices.Compact(ps)
}

// sortSites sorts and dedupes site prefixes (by site, then prefix).
func sortSites(ps []policy.SitePrefix) []policy.SitePrefix {
	slices.SortFunc(ps, func(a, b policy.SitePrefix) int {
		if a.Site != b.Site {
			return cmp.Compare(a.Site, b.Site)
		}
		return comparePrefix(a.Prefix, b.Prefix)
	})
	return slices.Compact(ps)
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// perm is what one node accepts from another: every port, or some.
type perm struct {
	all   bool
	ports map[int]bool
}

// accepted returns, for every live node (alive at now), what it accepts
// from each peer: key [from ID, to ID].
func accepted(pol string, grants []policy.Grant, live []policy.Node, now time.Time) (map[[2]string]*perm, map[string]bool) {
	out := map[[2]string]*perm{}
	hasPeer := map[string]bool{}
	for _, n := range live {
		views, _ := policy.Compute(pol, n, live, grants, now)
		if len(views) > 0 {
			hasPeer[n.ID] = true
		}
		for _, v := range views {
			if len(v.In) == 0 {
				continue
			}
			p := &perm{ports: map[int]bool{}}
			for _, r := range v.In {
				p.all = p.all || r.All
				for _, port := range r.Ports {
					p.ports[port] = true
				}
			}
			out[[2]string{v.PeerID, n.ID}] = p
		}
	}
	return out, hasPeer
}

// minus is what a allows and b does not. A permission is "every port"
// (all) or a set of ports, and "every port" counts as one permission of
// its own next to the port numbers: from all to {22} reads as removed
// {all} and added {22}.
func minus(a, b *perm) (all bool, ports []int) {
	if a == nil {
		return false, nil
	}
	if a.all {
		return b == nil || !b.all, nil
	}
	for p := range a.ports {
		if b == nil || b.all || !b.ports[p] {
			ports = append(ports, p)
		}
	}
	slices.Sort(ports)
	return false, ports
}

// Diff compares what the live nodes may do under the grants before and
// after (same policy pol): pairs that gain or lose traffic, and the nodes
// left with no peer at all.
//
// Traffic is what the receiving node accepts (its In rules); see minus for
// how All and Ports read. Pairs are by node name, sorted by (from, to);
// isolated is the sorted names of live nodes that would see no peer.
func Diff(pol string, before, after []policy.Grant, live []policy.Node, now time.Time) (added, removed []Pair, isolated []string) {
	b, _ := accepted(pol, before, live, now)
	a, hasPeer := accepted(pol, after, live, now)
	names := map[string]string{}
	for _, n := range live {
		names[n.ID] = n.Name
	}
	diff := func(x, y map[[2]string]*perm) []Pair {
		out := []Pair{}
		for k, p := range x {
			all, ports := minus(p, y[k])
			if !all && len(ports) == 0 {
				continue
			}
			if ports == nil {
				ports = []int{}
			}
			out = append(out, Pair{From: names[k[0]], To: names[k[1]], All: all, Ports: ports})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].From != out[j].From {
				return out[i].From < out[j].From
			}
			return out[i].To < out[j].To
		})
		return out
	}
	isolated = []string{}
	for _, n := range live {
		if (n.ExpiresAt == nil || n.ExpiresAt.After(now)) && !hasPeer[n.ID] {
			isolated = append(isolated, n.Name)
		}
	}
	sort.Strings(isolated)
	return diff(a, b), diff(b, a), isolated
}

// inList reports whether user is in list, directly or through one
// of d's groups listed there.
func inList(d *Doc, list []string, user string) bool {
	for _, m := range list {
		if m == user {
			return true
		}
		if strings.HasPrefix(m, "group:") && slices.Contains(d.Groups[m], user) {
			return true
		}
	}
	return false
}

// MayJoin reports whether user ("user:<email>") is in d.Members, directly
// or through a group.
func MayJoin(d *Doc, user string) bool {
	return d != nil && strings.HasPrefix(user, "user:") && inList(d, d.Members, user)
}

// OwnsTag reports whether user may put tag ("tag:<t>") on a machine it
// enrolls (d.TagOwners, directly or through a group).
func OwnsTag(d *Doc, user, tag string) bool {
	return d != nil && strings.HasPrefix(user, "user:") && inList(d, d.TagOwners[tag], user)
}

// StripComments removes //, /* */ comments and trailing commas (CLI only;
// the API takes strict JSON). Comments become spaces (newlines are kept,
// so line numbers in later errors still match); text inside strings is
// never touched. An unterminated comment or string is an error.
func StripComments(b []byte) ([]byte, error) {
	out := make([]byte, 0, len(b))
	line := 1
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case c == '"':
			j := i + 1
			for ; j < len(b) && b[j] != '"'; j++ {
				if b[j] == '\\' {
					j++
				}
				if j < len(b) && b[j] == '\n' {
					return nil, fmt.Errorf("line %d: newline inside a string", line)
				}
			}
			if j >= len(b) {
				return nil, fmt.Errorf("line %d: unterminated string", line)
			}
			out = append(out, b[i:j+1]...)
			i = j
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
			if i < len(b) {
				out = append(out, '\n')
				line++
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			end := bytes.Index(b[i+2:], []byte("*/"))
			if end < 0 {
				return nil, fmt.Errorf("line %d: unterminated /* comment", line)
			}
			for _, x := range b[i : i+2+end+2] {
				if x == '\n' {
					out = append(out, '\n')
					line++
				}
			}
			out = append(out, ' ')
			i += 2 + end + 1
		default:
			if c == '\n' {
				line++
			}
			out = append(out, c)
		}
	}
	return dropTrailingCommas(out), nil
}

// dropTrailingCommas removes a comma whose next non-space character is }
// or ] (outside strings). b has no comments.
func dropTrailingCommas(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == '"' {
			j := i + 1
			for ; j < len(b) && b[j] != '"'; j++ {
				if b[j] == '\\' {
					j++
				}
			}
			end := min(j+1, len(b))
			out = append(out, b[i:end]...)
			i = end - 1
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(b) && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\r') {
				j++
			}
			if j < len(b) && (b[j] == '}' || b[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

// validIdPGroup: 1-256 bytes of printable UTF-8 without spaces (matched
// exactly, case-sensitive; PROTOCOL-M5 "ACL M5").
func validIdPGroup(g string) bool {
	if len(g) == 0 || len(g) > 256 || !utf8.ValidString(g) {
		return false
	}
	for _, r := range g {
		if !unicode.IsPrint(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}
