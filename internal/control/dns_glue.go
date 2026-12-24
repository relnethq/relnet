package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"relnet/internal/policy"
)

// sourceDNS is Rule.source of the right to a node's resolver on :53 (M6,
// PROTOCOL-M6 5.1): split DNS through a router, or DNS through an exit.
const sourceDNS = "dns"

// Internal DNS (stream D): DNS aliases of a network and the
// NetMap.dns zone. Signatures frozen in server.go; bodies are D's.

// maxDNSAliases is the most aliases a network may have (PROTOCOL-M4 1.1).
const maxDNSAliases = 256

// dnsState is stream D's runtime state (initDNS). Nothing is cached: the
// aliases are one column read with the network.
type dnsState struct{}

func (s *Server) initDNS() { s.dns = &dnsState{} }

// dnsAliasJSON is a DnsAlias; dnsConfigJSON is a DnsConfig.
type dnsAliasJSON struct {
	Name   string `json:"name"`
	Target string `json:"target"`
}

type dnsConfigJSON struct {
	Aliases []dnsAliasJSON `json:"aliases"`
	// M5 (networks.dns_search, dns_tag_names): short names through a
	// search domain (Q10, default off) and <tag>.tag.<suffix> records
	// (default on).
	Search   bool `json:"search"`
	TagNames bool `json:"tag_names"`
	// M6 (networks.dns_upstreams, dns_exit): split DNS through routers
	// and whether exit nodes offer DNS (default on).
	Upstreams []dnsUpstreamJSON `json:"upstreams"`
	ExitDNS   bool              `json:"exit_dns"`
	dnsDomainJSON
}

// dnsFlags reads the M5 DNS switches of network netPK.
func dnsFlags(ctx context.Context, q querier, netPK int64) (search, tagNames bool, err error) {
	var a, b int64
	err = q.QueryRowContext(ctx, `SELECT dns_search, dns_tag_names FROM networks WHERE pk = ?`, netPK).Scan(&a, &b)
	return a != 0, b != 0, err
}

// dnsAliases reads the aliases of network netPK (stored as a DnsAlias
// JSON array in networks.dns_aliases).
func dnsAliases(ctx context.Context, q querier, netPK int64) ([]dnsAliasJSON, error) {
	var raw string
	if err := q.QueryRowContext(ctx, `SELECT dns_aliases FROM networks WHERE pk = ?`, netPK).Scan(&raw); err != nil {
		return nil, err
	}
	out := []dnsAliasJSON{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// getDNS is GET /v1/networks/{network}/dns (DnsConfig).
func (s *Server) getDNS(r *http.Request, c *caller) (int, any, error) {
	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	aliases, err := dnsAliases(r.Context(), s.db, n.pk)
	if err != nil {
		return 0, nil, err
	}
	search, tagNames, err := dnsFlags(r.Context(), s.db, n.pk)
	if err != nil {
		return 0, nil, err
	}
	ups, exit, err := dnsUpstreamsOf(r.Context(), s.db, n.pk)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, dnsConfigJSON{Aliases: aliases, Search: search, TagNames: tagNames, Upstreams: ups, ExitDNS: exit, dnsDomainJSON: s.dnsDomainJSON(n)}, nil
}

// putDNS is PUT /v1/networks/{network}/dns: aliases under the suffix to
// node:<name>; a name taken by a node is 409 name_taken; bump +
// network.updated.
func (s *Server) putDNS(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Aliases *[]dnsAliasJSON `json:"aliases"`
		// M5: absent = unchanged.
		Search   *bool `json:"search"`
		TagNames *bool `json:"tag_names"`
		// M6 (stream D).
		Upstreams *[]dnsUpstreamJSON `json:"upstreams"`
		ExitDNS   *bool              `json:"exit_dns"`
		// 0.12.0: absent = unchanged.
		Domain  *string `json:"domain"`
		Enabled *bool   `json:"enabled"`
		// Read-only: accepted so a GET can be sent back, and ignored.
		OldDomain      json.RawMessage `json:"old_domain"`
		OldDomainUntil json.RawMessage `json:"old_domain_until"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	if req.Aliases == nil {
		v.add("aliases", "required (an empty list removes every alias)")
		return 0, nil, v.err()
	}
	aliases := *req.Aliases
	if len(aliases) > maxDNSAliases {
		v.add("aliases", "at most %d aliases", maxDNSAliases)
		return 0, nil, v.err()
	}
	seen := map[string]bool{}
	for i, a := range aliases {
		field := "aliases[" + strconv.Itoa(i) + "]"
		if !dnsLabel.MatchString(a.Name) {
			v.add(field+".name", "must be a lowercase DNS label")
		} else if seen[a.Name] {
			v.add(field+".name", "duplicate alias %q", a.Name)
		}
		seen[a.Name] = true
		if t, ok := strings.CutPrefix(a.Target, "node:"); !ok || !dnsLabel.MatchString(t) {
			v.add(field+".target", "must be node:<name>")
		} else if t == a.Name {
			v.add(field+".target", "an alias cannot point at itself")
		}
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	var out dnsConfigJSON
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		n, err := s.pathNetwork(r, tx, c)
		if err != nil {
			return err
		}
		old, err := dnsAliases(ctx, tx, n.pk)
		if err != nil {
			return err
		}
		search, tagNames, err := dnsFlags(ctx, tx, n.pk)
		if err != nil {
			return err
		}
		flagsChanged := false
		// Before the upstreams: they are checked against the final domain.
		if req.Domain != nil {
			changed, err := s.setDNSDomain(n, *req.Domain, r.Host)
			if err != nil {
				return err
			}
			flagsChanged = flagsChanged || changed
		}
		if req.Enabled != nil && *req.Enabled != n.dnsEnabled {
			n.dnsEnabled, flagsChanged = *req.Enabled, true
		}
		if req.Search != nil && *req.Search != search {
			search, flagsChanged = *req.Search, true
		}
		if req.TagNames != nil && *req.TagNames != tagNames {
			tagNames, flagsChanged = *req.TagNames, true
		}
		// M6: upstreams and exit_dns (absent = unchanged).
		ups, exitDNS, err := dnsUpstreamsOf(ctx, tx, n.pk)
		if err != nil {
			return err
		}
		var newUps []dnsUpstreamJSON
		if req.Upstreams != nil {
			if newUps, err = s.checkDNSUpstreams(*req.Upstreams, s.dnsDomains(n)...); err != nil {
				return err
			}
		} else if err := s.checkDomainUpstreams(n, ups); err != nil {
			return err
		}
		if newUps != nil && !slices.EqualFunc(newUps, ups, func(a, b dnsUpstreamJSON) bool {
			return a.Domain == b.Domain && slices.Equal(a.Servers, b.Servers)
		}) {
			ups, flagsChanged = newUps, true
		}
		if req.ExitDNS != nil && *req.ExitDNS != exitDNS {
			exitDNS, flagsChanged = *req.ExitDNS, true
		}
		var v validation
		live := s.liveArgs()
		doc, _, err := s.currentACL(ctx, tx, n.pk)
		if err != nil {
			return err
		}
		for i, a := range aliases {
			if doc != nil {
				if _, ok := doc.Hosts["host:"+a.Name]; ok { // Q18: an ACL host's name
					return errf(http.StatusConflict, "name_taken", "%q is an ACL host in this network", a.Name)
				}
			}
			// Names are unique per network across nodes and aliases. Any row
			// counts, live or not yet swept (like a rename).
			var taken int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE network_pk = ? AND name = ?`,
				n.pk, a.Name).Scan(&taken); err != nil {
				return err
			}
			if taken > 0 {
				return errf(http.StatusConflict, "name_taken", "a node named %q already exists in this network", a.Name)
			}
			var exists int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM nodes n WHERE n.network_pk = ? AND n.name = ? AND `+liveNodes,
				append([]any{n.pk, strings.TrimPrefix(a.Target, "node:")}, live...)...).Scan(&exists); err != nil {
				return err
			}
			if exists == 0 {
				v.add("aliases["+strconv.Itoa(i)+"].target", "no live node named %q", strings.TrimPrefix(a.Target, "node:"))
			}
		}
		if err := v.err(); err != nil {
			return err
		}
		out = dnsConfigJSON{Aliases: aliases, Search: search, TagNames: tagNames, Upstreams: ups, ExitDNS: exitDNS, dnsDomainJSON: s.dnsDomainJSON(n)}
		if slices.Equal(old, aliases) && !flagsChanged {
			return nil // same document: no new map version
		}
		if _, err := tx.ExecContext(ctx, `UPDATE networks SET dns_search = ?, dns_tag_names = ? WHERE pk = ?`,
			search, tagNames, n.pk); err != nil {
			return err
		}
		upsJSON, err := json.Marshal(ups)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE networks SET dns_upstreams = ?, dns_exit = ? WHERE pk = ?`,
			string(upsJSON), exitDNS, n.pk); err != nil {
			return err
		}
		b, err := json.Marshal(aliases)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE networks SET dns_domain = ?, dns_old_domain = ?, dns_old_until = ?, dns_enabled = ? WHERE pk = ?`,
			n.dnsDomain, n.dnsOldDomain, n.dnsOldUntil, n.dnsEnabled, n.pk); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE networks SET dns_aliases = ? WHERE pk = ?`, string(b), n.pk); err != nil {
			return err
		}
		ch.bump(n.pk)
		ch.emit(&n.ID, EventNetworkUpdated, s.networkJSON(n))
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out, nil
}

// netmapDNS is the NetMap.dns of self: self, its visible peers and the
// aliases of visible nodes, plus PTRs. nil = no DNS for this node (the
// network has it off, DnsConfig.enabled). For some time after a change of
// domain, the names of the previous one follow (dnsDomains); PTR and the
// search domain are only ever the current one.
//
// Every node gets a zone (identities too: they see only their target, so
// that is all they resolve). Records, in order: A of self then of each
// peer (<n>.<suffix> and <n>.<network>.<suffix>), CNAME of each visible
// alias in both forms, PTR of each mesh IP to <n>.<suffix> (the name
// Peer.fqdn and Access.address use).
//
// M6 (D4, Q29): AAAA after the A records and an ip6.arpa PTR for the nodes
// whose IPv6 address the map carries: self when it has capIPv6 (and the
// network IPv6), a peer when netmapIPv6 gave it ip6 (both ends capable).
// stripForCaps removes them for a self without capIPv6 anyway.
func (s *Server) netmapDNS(ctx context.Context, q querier, net *networkRow, self *nodeRow, peers []netmapPeerJSON) (*netmapDNSJSON, error) {
	if !net.dnsEnabled {
		return nil, nil
	}
	domains := s.dnsDomains(net)
	suffix := domains[0]
	if suffix == "" {
		return nil, nil
	}
	out := &netmapDNSJSON{Suffix: suffix, Domains: []string{}, Records: []dnsRecordJSON{}}
	aliases, err := dnsAliases(ctx, q, net.pk)
	if err != nil {
		return nil, err
	}
	var (
		tagNames bool
		hosts    map[string]string
	)
	// M5 (PROTOCOL-M5 §5): only for agents that announced the "routes"
	// capability (every M5 agent); a node without it gets the M4 zone byte
	// for byte (Q16).
	if self.hasCap(capRoutes) {
		var search bool
		if search, tagNames, err = dnsFlags(ctx, q, net.pk); err != nil {
			return nil, err
		}
		if search {
			out.Search = []string{suffix}
		}
		// A network called "tag" predates M5 (the name is reserved since):
		// <node>.tag.<suffix> is one of its nodes, so no tag names there.
		tagNames = tagNames && net.Name != reservedNetworkName
		// Q18: the single-address hosts of the ACL that self reaches.
		doc, _, err := s.currentACL(ctx, q, net.pk)
		if err != nil {
			return nil, err
		}
		if doc != nil {
			hosts = doc.Hosts
		}
	}
	var ptrs []dnsRecordJSON
	names := map[string]bool{} // of the current domain: they win over the previous one's
	for i, d := range domains {
		netDomain := net.Name + "." + d
		recs, p := zoneRecords(d, netDomain, self, peers, aliases, tagNames, hosts)
		for _, dom := range []string{d, netDomain} {
			if !slices.Contains(out.Domains, dom) {
				out.Domains = append(out.Domains, dom)
			}
		}
		if i == 0 {
			ptrs = p
			for _, r := range recs {
				names[r.Name] = true
			}
		} else {
			recs = slices.DeleteFunc(recs, func(r dnsRecordJSON) bool { return names[r.Name] })
		}
		out.Records = append(out.Records, recs...)
	}
	out.Records = append(out.Records, ptrs...)
	return out, nil
}

// zoneRecords are the names of netmapDNS under one domain (suffix), and the
// PTRs to them.
func zoneRecords(suffix, netDomain string, self *nodeRow, peers []netmapPeerJSON, aliases []dnsAliasJSON, tagNames bool, hosts map[string]string) (recs, ptrs []dnsRecordJSON) {
	visible := map[string]bool{}
	add := func(name, ip string, ip6 *string) {
		if visible[name] {
			return
		}
		visible[name] = true
		recs = append(recs,
			dnsRecordJSON{Name: name + "." + suffix, Type: "A", Value: ip},
			dnsRecordJSON{Name: name + "." + netDomain, Type: "A", Value: ip})
		if a, err := netip.ParseAddr(ip); err == nil && a.Is4() && meshPrefix.Contains(a) {
			b := a.As4()
			ptrs = append(ptrs, dnsRecordJSON{Name: strconv.Itoa(int(b[3])) + "." + strconv.Itoa(int(b[2])) + "." + strconv.Itoa(int(b[1])) + "." + strconv.Itoa(int(b[0])) + ".in-addr.arpa",
				Type: "PTR", Value: name + "." + suffix})
		}
		if a6, ok := meshIP6(ip6); ok {
			recs = append(recs,
				dnsRecordJSON{Name: name + "." + suffix, Type: "AAAA", Value: a6.String()},
				dnsRecordJSON{Name: name + "." + netDomain, Type: "AAAA", Value: a6.String()})
			ptrs = append(ptrs, dnsRecordJSON{Name: reverseName6(a6), Type: "PTR", Value: name + "." + suffix})
		}
	}
	var self6 *string
	if self.hasCap(capIPv6) {
		self6 = self.nodeJSON.IP6
	}
	add(self.Name, self.IP, self6)
	for _, p := range peers {
		add(p.Name, p.IP, p.IP6)
	}
	taken := maps.Clone(visible) // names of the zone so far: nodes, then aliases
	for _, a := range aliases {
		t := strings.TrimPrefix(a.Target, "node:")
		taken[a.Name] = true
		if !visible[t] || visible[a.Name] {
			continue // never reveal a node the policy hides; nodes win a name clash
		}
		recs = append(recs,
			dnsRecordJSON{Name: a.Name + "." + suffix, Type: "CNAME", Value: t + "." + suffix},
			dnsRecordJSON{Name: a.Name + "." + netDomain, Type: "CNAME", Value: t + "." + netDomain})
	}
	if tagNames {
		recs = append(recs, tagRecords(suffix, netDomain, self, self6, peers)...)
	}
	return append(recs, hostRecords(hosts, suffix, netDomain, taken, peers)...), ptrs
}

// meshIP6 parses a node's IPv6 mesh address (nil or invalid: none).
func meshIP6(s *string) (netip.Addr, bool) {
	if s == nil {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(*s)
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a, true
}

// reverseName6 is the ip6.arpa name of a (no trailing dot).
func reverseName6(a netip.Addr) string {
	const hex = "0123456789abcdef"
	b := a.As16()
	var sb strings.Builder
	for i := 15; i >= 0; i-- {
		sb.WriteByte(hex[b[i]&0xf])
		sb.WriteByte('.')
		sb.WriteByte(hex[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa")
	return sb.String()
}

// hostAddr is the address of an ACL host ("host:billing-db" →
// "10.20.0.5/32") when it is a single IPv4 address (Q18: only those get a
// DNS name; M6: or a single IPv6 address, an AAAA); ok false otherwise.
func hostAddr(prefix string) (netip.Addr, bool) {
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		a, aerr := netip.ParseAddr(prefix)
		if aerr != nil {
			return netip.Addr{}, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Bits() != p.Addr().BitLen() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return netip.Addr{}, false
	}
	return p.Addr(), true
}

// hostRecords are the A records <host>.<suffix> and <host>.<network>.<suffix>
// of the ACL's single-address hosts (Q18) that self reaches: some peer
// routes the address to self (Peer.routes, which Compute fills only from
// rules or grants self has towards it). A host never shadows a node or an
// alias (taken; the ACL and node names keep them apart anyway, this is the
// last line).
func hostRecords(hosts map[string]string, suffix, netDomain string, taken map[string]bool, peers []netmapPeerJSON) []dnsRecordJSON {
	var out []dnsRecordJSON
	for _, k := range slices.Sorted(maps.Keys(hosts)) {
		name, ok := strings.CutPrefix(k, "host:")
		if !ok || !dnsLabel.MatchString(name) || taken[name] {
			continue
		}
		a, ok := hostAddr(hosts[k])
		if !ok || !reaches(peers, a) {
			continue
		}
		typ := "A"
		if a.Is6() {
			typ = "AAAA" // M6: only reachable through an IPv6 route, which only ipv6 nodes get
		}
		out = append(out,
			dnsRecordJSON{Name: name + "." + suffix, Type: typ, Value: a.String()},
			dnsRecordJSON{Name: name + "." + netDomain, Type: typ, Value: a.String()})
	}
	return out
}

// reaches reports whether some peer routes a to self.
func reaches(peers []netmapPeerJSON, a netip.Addr) bool {
	for _, p := range peers {
		for _, r := range p.Routes {
			// Never through a default route: an exit node gives Internet,
			// not the ACL's hosts (Q7).
			if pr, err := netip.ParsePrefix(r); err == nil && pr.Bits() > 0 && pr.Contains(a) {
				return true
			}
		}
	}
	return false
}

// reservedNetworkName is the network name M5 forbids (Q11): its domain
// <name>.<suffix> would shadow the tag names <tag>.tag.<suffix>.
const reservedNetworkName = "tag"

// maxTagAddrs is the most A records a tag name has (Q11).
const maxTagAddrs = 32

// tagRecords are the A records of <tag>.tag.<suffix> and
// <tag>.tag.<network>.<suffix>: one per node in the zone (self and the
// visible peers, never anyone else, so a tag name reveals no node the
// policy hides) carrying that tag, at most maxTagAddrs, lowest IPs first.
// The agent's resolver shuffles them in each answer.
func tagRecords(suffix, netDomain string, self *nodeRow, self6 *string, peers []netmapPeerJSON) []dnsRecordJSON {
	byTag := map[string][]netip.Addr{}
	byTag6 := map[string][]netip.Addr{} // M6: AAAA of the nodes with ip6 in the map
	seen := map[string]bool{}
	add := func(p *peerJSON, ip6 *string) {
		ip, err := netip.ParseAddr(p.IP)
		if err != nil || !ip.Is4() || seen[p.Name] {
			return
		}
		seen[p.Name] = true
		a6, has6 := meshIP6(ip6)
		for _, t := range p.Tags {
			t = strings.TrimPrefix(t, "tag:")
			if dnsLabel.MatchString(t) && !slices.Contains(byTag[t], ip) {
				byTag[t] = append(byTag[t], ip)
				if has6 {
					byTag6[t] = append(byTag6[t], a6)
				}
			}
		}
	}
	add(&self.peerJSON, self6)
	for i := range peers {
		add(&peers[i].peerJSON, peers[i].IP6)
	}
	tags := make([]string, 0, len(byTag))
	for t := range byTag {
		tags = append(tags, t)
	}
	slices.Sort(tags)
	var out []dnsRecordJSON
	for _, t := range tags {
		ips := byTag[t]
		slices.SortFunc(ips, netip.Addr.Compare)
		if len(ips) > maxTagAddrs {
			ips = ips[:maxTagAddrs]
		}
		ips6 := byTag6[t]
		slices.SortFunc(ips6, netip.Addr.Compare)
		if len(ips6) > maxTagAddrs {
			ips6 = ips6[:maxTagAddrs]
		}
		for _, name := range []string{t + ".tag." + suffix, t + ".tag." + netDomain} {
			for _, ip := range ips {
				out = append(out, dnsRecordJSON{Name: name, Type: "A", Value: ip.String()})
			}
			for _, ip := range ips6 {
				out = append(out, dnsRecordJSON{Name: name, Type: "AAAA", Value: ip.String()})
			}
		}
	}
	return out
}

// nameTaken reports whether name is a DNS alias of network netPK (node
// names may not shadow aliases, nor aliases node names) or, since M5, a
// host of its ACL (host:<name>, Q18: it is a DNS name too). Callers
// decide: an explicit name gets 409 name_taken (register, rename); a name
// the server picks skips to the next free one (uniqueName).
func (s *Server) nameTaken(ctx context.Context, q querier, netPK int64, name string) (bool, error) {
	aliases, err := dnsAliases(ctx, q, netPK)
	if err != nil {
		return false, err
	}
	for _, a := range aliases {
		if a.Name == name {
			return true, nil
		}
	}
	doc, _, err := s.currentACL(ctx, q, netPK)
	if err != nil {
		return false, err
	}
	if doc != nil {
		if _, ok := doc.Hosts["host:"+name]; ok {
			return true, nil
		}
	}
	return false, nil
}

// cachedHost is the value of ACL host target ("host:billing-db") in the
// cached ACL of network netPK ("" when not cached or not there).
// accessAddress has no transaction to read the ACL with; the cache holds
// the document of every network whose map or policy was computed, and a
// stale entry only affects this display field.
func (s *Server) cachedHost(netPK int64, target string) string {
	st := s.acl
	st.mu.Lock()
	defer st.mu.Unlock()
	if c := st.cache[netPK]; c != nil && c.doc != nil {
		return c.doc.Hosts[target]
	}
	return ""
}

// accessAddress is Access.address of a grant whose target is not node:
// (M5, stream N1, Q11/Q18): "<tag>.tag.<suffix>[:port]" for tag: targets
// when the network serves tag names (tagNames), the host name for a /32
// host:; nil otherwise. Like a node target: ":port" only with exactly one
// port.
func (s *Server) accessAddress(a *accessRow, tagNames bool) *string {
	kind, name, _ := strings.Cut(a.Target, ":")
	var host string
	switch {
	case kind == "tag" && tagNames && dnsLabel.MatchString(name):
		host = name + ".tag." + a.domain
	case kind == "host" && dnsLabel.MatchString(name):
		// Q18: the host's DNS name, which the subject's zone has once the
		// grant lets it reach the host; only for a single address.
		// IPv4 only, as in M5: an IPv6 host's name exists only in the
		// zones of ipv6 nodes.
		if h, ok := hostAddr(s.cachedHost(a.networkPK, a.Target)); !ok || !h.Is4() {
			return nil
		}
		host = name + "." + a.domain
	default:
		return nil
	}
	if len(a.Ports) == 1 {
		host += ":" + strconv.Itoa(a.Ports[0])
	}
	return &host
}

// ---- M6 (stream D; docs/PROTOCOL-M6.md §5). Signatures frozen in
// server.go.

// DnsConfig.upstreams limits (PROTOCOL-M6 5.2).
const (
	maxDNSUpstreams       = 32
	maxDNSUpstreamServers = 4
)

// dnsUpstreamsOf reads networks.dns_upstreams and dns_exit.
func dnsUpstreamsOf(ctx context.Context, q querier, netPK int64) ([]dnsUpstreamJSON, bool, error) {
	var (
		raw  string
		exit int64
	)
	if err := q.QueryRowContext(ctx, `SELECT dns_upstreams, dns_exit FROM networks WHERE pk = ?`, netPK).Scan(&raw, &exit); err != nil {
		return nil, false, err
	}
	out := []dnsUpstreamJSON{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, false, err
	}
	return out, exit != 0, nil
}

// checkDNSUpstreams validates DnsConfig.upstreams (422
// dns_upstream_invalid) and returns them canonical: lowercase domains
// without the trailing dot, canonical addresses, no duplicates. Never the
// mesh suffix (or a name under it; suffixes: the network's domain and the
// previous one while it answers), ".", a mesh or pathbind address, or
// anything not a unicast address.
func (s *Server) checkDNSUpstreams(ups []dnsUpstreamJSON, suffixes ...string) ([]dnsUpstreamJSON, error) {
	bad := func(format string, a ...any) error {
		return errf(http.StatusUnprocessableEntity, "dns_upstream_invalid", format, a...)
	}
	if len(ups) > maxDNSUpstreams {
		return nil, bad("at most %d upstream domains", maxDNSUpstreams)
	}
	out := make([]dnsUpstreamJSON, 0, len(ups))
	seen := map[string]bool{}
	for i, u := range ups {
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Domain)), ".")
		clash := slices.IndexFunc(suffixes, func(x string) bool { return domainsOverlap(d, x) })
		switch {
		case d == "" || !dnsDomain(d):
			return nil, bad("upstreams[%d].domain %q is not a domain name", i, u.Domain)
		case clash > 0:
			return nil, bad("upstreams[%d].domain %q overlaps %q, the network's previous domain, which still answers", i, d, suffixes[clash])
		case clash == 0:
			return nil, bad("upstreams[%d].domain %q is (or contains) the mesh suffix %q", i, d, suffixes[0])
		case seen[d]:
			return nil, bad("upstreams[%d].domain %q is repeated", i, d)
		case len(u.Servers) == 0 || len(u.Servers) > maxDNSUpstreamServers:
			return nil, bad("upstreams[%d].servers: 1 to %d addresses", i, maxDNSUpstreamServers)
		}
		seen[d] = true
		c := dnsUpstreamJSON{Domain: d, Servers: []string{}}
		for j, sv := range u.Servers {
			a, err := netip.ParseAddr(strings.TrimSpace(sv))
			if err != nil || a.Zone() != "" {
				return nil, bad("upstreams[%d].servers[%d] %q is not an IP address", i, j, sv)
			}
			a = a.Unmap()
			if !a.IsGlobalUnicast() ||
				meshPrefix.Contains(a) || pathbindULA.Contains(a) {
				return nil, bad("upstreams[%d].servers[%d] %s cannot be a DNS server behind a router (mesh, loopback, link-local or not unicast)", i, j, a)
			}
			if !slices.Contains(c.Servers, a.String()) {
				c.Servers = append(c.Servers, a.String())
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// dnsDomain accepts lowercase LDH names of at least two labels' worth of
// text (one label is fine: "corp"), 253 at most, labels 1-63 chars.
func dnsDomain(d string) bool {
	if len(d) > 253 {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range []byte(l) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// policyDNS sets in.dnsUpstreams and in.dnsExit from the network's
// dns_upstreams and dns_exit, and nodeRow.dnsForwarder of the exit nodes
// that resolve for their clients (usable exit, capDNSForward and
// dns_exit).
func (s *Server) policyDNS(ctx context.Context, q querier, netPK int64, in *policyInput) error {
	ups, exit, err := dnsUpstreamsOf(ctx, q, netPK)
	if err != nil {
		return err
	}
	var enabled bool
	if err := q.QueryRowContext(ctx, `SELECT dns_enabled FROM networks WHERE pk = ?`, netPK).Scan(&enabled); err != nil {
		return err
	}
	if !enabled { // no DNS at all: no split DNS nor DNS through exit nodes
		ups, exit = nil, false
	}
	in.dnsExit = exit
	in.dnsUpstreams = nil
	for _, u := range ups {
		pu := policy.DNSUpstream{Domain: u.Domain}
		for _, sv := range u.Servers {
			if a, err := netip.ParseAddr(sv); err == nil {
				pu.Servers = append(pu.Servers, a)
			}
		}
		in.dnsUpstreams = append(in.dnsUpstreams, pu)
	}
	for _, n := range in.byID {
		n.dnsForwarder = exit && n.exitNode && n.hasCap(capDNSForward)
	}
	return nil
}

// netmapDNSForward fills m.DNS.Forward/Serve (policy.ComputeDNS) and
// NetMapPeer.dns_forwarder, and gives self's resolver the peers that may
// use it: Rule{Ports: [53], Source: "dns"} in self's allowed_in from each
// peer whose rules reach a server self serves on :53 (split DNS) or that
// uses self as exit node while self resolves for its clients (exit_dns).
// That right expires with the rules it comes from. Only for a self with
// capDNSForward (stripForCaps takes the rest away otherwise).
func (s *Server) netmapDNSForward(ctx context.Context, q querier, net *networkRow, self *nodeRow, in *policyInput, views []policy.View, m *netMapJSON) error {
	if !self.hasCap(capDNSForward) {
		return nil
	}
	sr := in.byID[self.ID]
	if sr == nil {
		return nil
	}
	for i := range m.Peers {
		p := &m.Peers[i]
		if pr := in.byID[p.ID]; pr != nil && p.ExitNode && pr.dnsForwarder {
			p.DNSForwarder = true
		}
	}
	for _, v := range views {
		if v.DNSForwarder {
			for i := range m.Peers {
				if m.Peers[i].ID == v.PeerID && m.Peers[i].ExitNode {
					m.Peers[i].DNSForwarder = true
				}
			}
		}
	}
	var routers []policy.Node
	for _, n := range in.nodes {
		if len(n.Routes) > 0 {
			routers = append(routers, n)
		}
	}
	fwd, serve := policy.ComputeDNS(policyNode(sr), views, in.dnsUpstreams, routers)
	if m.DNS != nil {
		for _, f := range fwd {
			j := dnsForwardJSON{Domain: f.Domain, Via: []string{}}
			for _, a := range f.Via {
				j.Via = append(j.Via, a.String())
			}
			m.DNS.Forward = append(m.DNS.Forward, j)
		}
		for _, u := range serve {
			j := dnsUpstreamJSON{Domain: u.Domain, Servers: []string{}}
			for _, a := range u.Servers {
				j.Servers = append(j.Servers, a.String())
			}
			m.DNS.Serve = append(m.DNS.Serve, j)
		}
	}
	var servers []netip.Addr
	for _, u := range serve {
		servers = append(servers, u.Servers...)
	}
	for i := range m.Peers {
		p := &m.Peers[i]
		if r, ok := dnsRight(p.AllowedIn, servers, sr.dnsForwarder); ok {
			p.AllowedIn = append(p.AllowedIn, r)
		}
	}
	return nil
}

// dnsRight is the "dns" rule a peer gets in self's allowed_in when one of
// its rules (in) reaches a server self serves on port 53, or is an
// Internet rule while self resolves as exit node (exitDNS); ok false when
// none does or the rule is already there. It lasts as long as the
// longest-lived of those rules (nil = permanent).
func dnsRight(in []ruleJSON, servers []netip.Addr, exitDNS bool) (ruleJSON, bool) {
	var (
		found     bool
		permanent bool
		until     *time.Time
	)
	for _, r := range in {
		if r.Source == sourceDNS {
			return ruleJSON{}, false
		}
		ok := exitDNS && r.Internet
		if !ok && (r.All || slices.Contains(r.Ports, 53)) {
			for _, d := range r.Dst {
				if pr, err := netip.ParsePrefix(d); err == nil && slices.ContainsFunc(servers, pr.Contains) {
					ok = true
					break
				}
			}
		}
		if !ok {
			continue
		}
		found = true
		if r.ExpiresAt == nil {
			permanent = true
		} else if until == nil || r.ExpiresAt.After(*until) {
			until = r.ExpiresAt
		}
	}
	if !found {
		return ruleJSON{}, false
	}
	if permanent {
		until = nil
	}
	return ruleJSON{Ports: []int{53}, ExpiresAt: until, Source: sourceDNS}, true
}
