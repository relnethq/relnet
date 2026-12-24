package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"relnet/internal/acl"
	"relnet/internal/policy"
	"relnet/internal/via"
)

// Subnet routes and exit nodes on the control (stream R;
// docs/PROTOCOL-M5.md "Routes"). Signatures frozen in server.go; bodies are
// R's. node_routes holds what each node advertises, what is approved and
// which node is the primary of each prefix.
//
// Every change to node_routes ends in s.syncRoutes, in the same
// transaction: auto_approvers of the ACL in force (approve what it
// approves, take back the auto approvals it no longer gives) and the
// primary of every prefix of the network. Requests (advertise, approve,
// leave) run it at once; the sweeper runs it every interval for what
// changes with time or elsewhere (a router going silent, an ACL or tag
// change).

// routesState is stream R's runtime state (initRoutes). Everything lives
// in the database; nothing to keep.
type routesState struct{}

func (s *Server) initRoutes() { s.routes = &routesState{} }

const (
	// maxAdvertised bounds advertised_routes (PROTOCOL-M5 3.2).
	maxAdvertised = 64
	// routeAlive: a router counts as alive when its last_seen_at is this
	// recent. Only last_seen_at counts (s.touch: GET /v1/self, PATCH
	// /v1/self, every turn of the netmap long-poll), not a relay
	// connection; a router's agent sends GET /v1/self every 10 s
	// (routerHeartbeat), so two missed beats and a margin.
	routeAlive = 25 * time.Second
	// approvedByAuto prefixes approved_by of auto_approvers approvals.
	approvedByAuto = "auto:"
)

var exitRoute = acl.ExitRoute

// errLeaseLost aborts a fenced sweep whose leader lease changed meanwhile.
var errLeaseLost = errors.New("the leader lease changed")

func routeInvalid(format string, a ...any) *apiError {
	return errf(http.StatusUnprocessableEntity, "route_invalid", format, a...)
}

// meshULA is meta.ula48, the /48 of the mesh's IPv6 (M6; invalid when
// absent). No route, host or CIDR may overlap it.
func meshULA(ctx context.Context, q querier) (netip.Prefix, error) {
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'ula48'`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return netip.Prefix{}, nil
	}
	if err != nil {
		return netip.Prefix{}, err
	}
	p, _ := netip.ParsePrefix(v)
	return p, nil
}

// networkHasIPv6 reports networks.ipv6 of network netPK (M6).
func networkHasIPv6(ctx context.Context, q querier, netPK int64) (bool, error) {
	var on bool
	err := q.QueryRowContext(ctx, `SELECT ipv6 FROM networks WHERE pk = ?`, netPK).Scan(&on)
	return on, err
}

// parseAdvertised validates advertised_routes: at most 64 canonical
// prefixes (M6: IPv4 or IPv6), never inside the reserved ranges of
// acl.ParseRoutePrefix; 0.0.0.0/0 = exit node, ::/0 = IPv6 exit node.
// Duplicates count once. Sorted.
func parseAdvertised(raw []string) ([]netip.Prefix, error) {
	if len(raw) > maxAdvertised {
		return nil, routeInvalid("at most %d advertised routes", maxAdvertised)
	}
	var out []netip.Prefix
	for _, s := range raw {
		p, err := acl.ParseRoutePrefix(s, true)
		if err != nil {
			return nil, routeInvalid("advertised_routes: %v", err)
		}
		out = append(out, p)
	}
	return sortPrefixes(out), nil
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

func sortPrefixes(ps []netip.Prefix) []netip.Prefix {
	slices.SortFunc(ps, comparePrefix)
	return slices.Compact(ps)
}

// ---- node_routes rows ----

// routeRow is a node_routes row with what the election needs of its node.
type routeRow struct {
	pk, nodePK, netPK int64
	nodeID, nodeName  string
	prefix            netip.Prefix
	advertisedAt      int64
	approvedAt        sql.NullInt64
	approvedBy        sql.NullString
	primarySince      sql.NullInt64
	lastSeen          int64
	keyExpires        sql.NullInt64
	expires           sql.NullInt64
	identity          bool
	caps, tags        []string
	disabled          bool // M5.1: never eligible
	lanIngress        bool // M6: node_routes.lan_ingress
	siteID            sql.NullInt64
}

const routeCols = `r.pk, r.node_pk, n.network_pk, n.id, n.name, r.prefix, r.advertised_at, r.approved_at, r.approved_by,
	r.primary_since, n.last_seen_at, n.key_expires_at, n.expires_at, n.subject, n.capabilities, n.tags,
	n.disabled_at, r.lan_ingress, n.site_id
	FROM node_routes r JOIN nodes n ON n.pk = r.node_pk`

func scanRoutes(rows *sql.Rows) ([]*routeRow, error) {
	defer rows.Close()
	var out []*routeRow
	for rows.Next() {
		var (
			r          routeRow
			prefix     string
			subject    sql.NullString
			caps, tags string
			disabledAt sql.NullInt64
		)
		if err := rows.Scan(&r.pk, &r.nodePK, &r.netPK, &r.nodeID, &r.nodeName, &prefix, &r.advertisedAt, &r.approvedAt,
			&r.approvedBy, &r.primarySince, &r.lastSeen, &r.keyExpires, &r.expires, &subject, &caps, &tags, &disabledAt, &r.lanIngress, &r.siteID); err != nil {
			return nil, err
		}
		p, err := netip.ParsePrefix(prefix)
		if err != nil {
			return nil, err
		}
		r.prefix, r.identity, r.disabled = p, subject.Valid, disabledAt.Valid
		if err := json.Unmarshal([]byte(caps), &r.caps); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(tags), &r.tags); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// capable: the node may route (an M5 agent, not an identity).
func (r *routeRow) capable() bool { return !r.identity && slices.Contains(r.caps, capRoutes) }

// eligible: approved, capable, enabled (M5.1), key valid, not expired and
// alive at now.
func (r *routeRow) eligible(approved bool, now time.Time) bool {
	n := ms(now)
	return approved && r.capable() && !r.disabled && r.lastSeen > ms(now.Add(-routeAlive)) &&
		(!r.keyExpires.Valid || r.keyExpires.Int64 > n) && (!r.expires.Valid || r.expires.Int64 > n)
}

// plainPrimaries are the rows (by pk) that serve their prefix by its normal
// addresses (M8, PROTOCOL-M8 "Sitio y HA"). primary_since marks the live
// primary of each (prefix, site); a prefix configured in several offices
// (routeOverlap.several) is served by nobody but through @site:N, even while
// only one of them is up: nobody may end up in the wrong office. Exit nodes
// all serve.
func plainPrimaries(rows []*routeRow) map[int64]bool {
	overlaps := routeOverlaps(rows)
	out := map[int64]bool{}
	for _, r := range rows {
		if r.approvedAt.Valid && r.primarySince.Valid && !overlaps[r.prefix].several {
			out[r.pk] = true
		}
	}
	return out
}

// routeOverlap says how the routers that offer (approved, enabled) one
// prefix are placed: shared, two or more that are not all in one site (the
// routes_overlap_no_site of Route.warning); several, of two or more offices
// (different sites, or one with a site and one without), so nobody serves
// the plain prefix.
type routeOverlap struct{ shared, several bool }

// routeOverlaps is the routeOverlap of every prefix of rows (every route of
// one network). It looks at the configuration, never at who is alive: what
// the plain prefix means must not change with a router going down. A row
// still marked primary counts until syncRoutes takes the mark away.
func routeOverlaps(rows []*routeRow) map[netip.Prefix]routeOverlap {
	first := map[netip.Prefix]*routeRow{}
	out := map[netip.Prefix]routeOverlap{}
	for _, r := range rows {
		configured := r.capable() && !r.disabled || r.primarySince.Valid
		if !r.approvedAt.Valid || !configured || acl.IsExitRoute(r.prefix) {
			continue
		}
		f := first[r.prefix]
		if f == nil {
			first[r.prefix] = r
			continue
		}
		o := out[r.prefix]
		o.several = o.several || f.siteID != r.siteID
		o.shared = o.several || !r.siteID.Valid
		out[r.prefix] = o
	}
	return out
}

// widerRoute is the route that gets the normal addresses of p, a prefix
// nobody serves because several offices offer it: the most specific one
// around it that somebody serves (plain = plainPrimaries of rows), as with
// any prefix since M5. An exit node is not one. nil = none.
func widerRoute(rows []*routeRow, plain map[int64]bool, p netip.Prefix) (best *routeRow) {
	for _, r := range rows {
		if plain[r.pk] && !acl.IsExitRoute(r.prefix) && r.prefix.Bits() < p.Bits() && r.prefix.Contains(p.Addr()) &&
			(best == nil || r.prefix.Bits() > best.prefix.Bits()) {
			best = r
		}
	}
	return best
}

// ---- reconciliation ----

// routeChange is one row to update: its approval (approve: approved_by;
// unapprove) and/or whether it is primary.
type routeChange struct {
	row        *routeRow
	approve    string
	unapprove  bool
	setPrimary *bool
}

// planRoutes computes what syncRoutes must change in rows (every route of
// one network) under ACL doc at now: auto_approvers first, then the
// primary of every prefix (PROTOCOL-M5 3.2): among the eligible ones, the
// current primary stays while it is eligible (no going back); otherwise
// the one with the lowest node pk. Exit nodes (0.0.0.0/0) have no single
// primary: every eligible one serves. M8: one primary per (prefix, site),
// "no site" being one more group; routers of different sites never take
// over from each other (plainPrimaries says who serves the plain prefix).
func planRoutes(rows []*routeRow, doc *acl.Doc, now time.Time) []*routeChange {
	var out []*routeChange
	approved := map[*routeRow]bool{}
	change := map[*routeRow]*routeChange{}
	get := func(r *routeRow) *routeChange {
		c := change[r]
		if c == nil {
			c = &routeChange{row: r}
			change[r] = c
			out = append(out, c)
		}
		return c
	}
	for _, r := range rows {
		ok := r.approvedAt.Valid
		if r.capable() {
			tag, want := acl.ApprovingTag(doc, r.tags, r.prefix)
			switch {
			case !ok && want:
				get(r).approve, ok = approvedByAuto+tag, true
			case ok && !want && strings.HasPrefix(r.approvedBy.String, approvedByAuto):
				get(r).unapprove, ok = true, false
			}
		}
		approved[r] = ok
	}
	type group struct {
		prefix netip.Prefix
		site   int64 // 0 = none
	}
	byGroup := map[group][]*routeRow{}
	var groups []group
	for _, r := range rows {
		g := group{r.prefix, r.siteID.Int64}
		if byGroup[g] == nil {
			groups = append(groups, g)
		}
		byGroup[g] = append(byGroup[g], r)
	}
	for _, g := range groups {
		rs := byGroup[g]
		want := map[*routeRow]bool{}
		if acl.IsExitRoute(g.prefix) { // M6: ::/0 too

			for _, r := range rs {
				want[r] = r.eligible(approved[r], now)
			}
		} else {
			var keep, best *routeRow
			for _, r := range rs {
				if !r.eligible(approved[r], now) {
					continue
				}
				if r.primarySince.Valid && (keep == nil || r.nodePK < keep.nodePK) {
					keep = r
				}
				if best == nil || r.nodePK < best.nodePK {
					best = r
				}
			}
			if keep != nil {
				best = keep
			}
			if best != nil {
				want[best] = true
			}
		}
		for _, r := range rs {
			if w := want[r]; w != r.primarySince.Valid {
				get(r).setPrimary = &w
			}
		}
	}
	return out
}

// networkRoutes reads every route of network netPK.
func networkRoutes(ctx context.Context, q querier, netPK int64) ([]*routeRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+routeCols+` WHERE n.network_pk = ? ORDER BY r.pk`, netPK)
	if err != nil {
		return nil, err
	}
	return scanRoutes(rows)
}

// syncRoutes applies planRoutes to network netPK in tx: bumps the map and
// emits node.routes_changed for every node whose routes changed, with
// reason reasons[node pk] (default: approved for an approval change,
// failover for a primary change); the nodes in reasons get the event even
// when only their advertisement changed. epoch > 0 fences every update
// with the leader lease (sweeper; errLeaseLost when it moved).
func (s *Server) syncRoutes(ctx context.Context, tx *sql.Tx, ch *txState, netPK int64, reasons map[int64]string, epoch int64) error {
	doc, _, err := s.currentACL(ctx, tx, netPK)
	if err != nil {
		return err
	}
	return s.syncRoutesFrom(ctx, tx, ch, netPK, doc, nil, reasons, epoch)
}

// plainNow is plainPrimaries of network netPK: what a handler reads before
// it changes a route or a site, for syncRoutesSince.
func plainNow(ctx context.Context, q querier, netPK int64) (map[int64]bool, error) {
	rows, err := networkRoutes(ctx, q, netPK)
	if err != nil {
		return nil, err
	}
	return plainPrimaries(rows), nil
}

// plainBefore is plainNow of every network of ns, by network pk: read it
// before they are removed, disabled or enabled.
func plainBefore(ctx context.Context, q querier, ns ...*nodeRow) (map[int64]map[int64]bool, error) {
	out := map[int64]map[int64]bool{}
	for _, n := range ns {
		if out[n.networkPK] != nil {
			continue
		}
		plain, err := plainNow(ctx, q, n.networkPK)
		if err != nil {
			return nil, err
		}
		out[n.networkPK] = plain
	}
	return out, nil
}

// syncRoutesSince is syncRoutes after a change of the configuration of node
// pk (reason why) that may give a plain prefix to another office's router,
// or take it away, with no change of that router's own rows: before
// (plainNow) tells which ones also need their event.
func (s *Server) syncRoutesSince(ctx context.Context, tx *sql.Tx, ch *txState, netPK int64, before map[int64]bool, pk int64, why string) error {
	doc, _, err := s.currentACL(ctx, tx, netPK)
	if err != nil {
		return err
	}
	return s.syncRoutesFrom(ctx, tx, ch, netPK, doc, before, map[int64]string{pk: why}, 0)
}

// syncRoutesFrom does the work of syncRoutes under ACL doc (resolved; M5.1:
// the disable paths pass s.resolvedACL, so a transaction that just changed
// the ACL or someone's groups never puts its uncommitted view in the ACL
// cache); before = nil: what the rows say now.
func (s *Server) syncRoutesFrom(ctx context.Context, tx *sql.Tx, ch *txState, netPK int64, doc *acl.Doc, before map[int64]bool,
	reasons map[int64]string, epoch int64) error {
	rows, err := networkRoutes(ctx, tx, netPK)
	if err != nil {
		return err
	}
	now := s.now()
	fence, fenceArgs := "", []any{}
	if epoch > 0 {
		// The leader's fence (cluster_glue.go), pinned to the epoch the
		// sweep started with: a lease lost mid-sweep changes nothing.
		if fence, _ = s.leaderFence(); fence != "" {
			fenceArgs = []any{epoch}
		}
	}
	changed := map[int64]string{}
	for pk, why := range reasons {
		changed[pk] = why
	}
	if before == nil {
		before = plainPrimaries(rows)
	}
	for _, c := range planRoutes(rows, doc, now) {
		r := c.row
		var (
			sets []string
			args []any
		)
		why := RoutesReasonFailover
		switch {
		case c.approve != "":
			sets, args, why = append(sets, "approved_at = ?", "approved_by = ?"), append(args, ms(now), c.approve), RoutesReasonApproved
			r.approvedAt.Valid = true
		case c.unapprove:
			sets, why = append(sets, "approved_at = NULL", "approved_by = NULL"), RoutesReasonApproved
			r.approvedAt.Valid = false
		}
		if c.setPrimary != nil {
			r.primarySince.Valid = *c.setPrimary
			if *c.setPrimary {
				sets, args = append(sets, "primary_since = ?"), append(args, ms(now))
			} else {
				sets = append(sets, "primary_since = NULL")
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE node_routes SET `+strings.Join(sets, ", ")+` WHERE pk = ?`+fence,
			append(append(args, r.pk), fenceArgs...)...)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errLeaseLost
		}
		if _, ok := changed[r.nodePK]; !ok || why == RoutesReasonApproved && changed[r.nodePK] == RoutesReasonFailover {
			changed[r.nodePK] = why
		}
	}
	// M8: a router may start or stop serving a plain prefix because of
	// another site's, with no change of its own row.
	after := plainPrimaries(rows)
	for _, r := range rows {
		if _, ok := changed[r.nodePK]; !ok && before[r.pk] != after[r.pk] {
			changed[r.nodePK] = RoutesReasonFailover
		}
	}
	if len(changed) == 0 {
		return nil
	}
	ch.bump(netPK)
	pks := make([]int64, 0, len(changed))
	for pk := range changed {
		pks = append(pks, pk)
	}
	slices.Sort(pks)
	for _, pk := range pks {
		n, err := s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, pk))
		if errors.Is(err, sql.ErrNoRows) {
			continue // removed in this transaction
		}
		if err != nil {
			return err
		}
		if err := s.fillNodeRoutes(ctx, tx, n); err != nil {
			return err
		}
		ch.emit(&n.NetworkID, EventNodeRoutesChanged, routesChangedJSON{Node: n.nodeJSON, Advertised: n.Routes.Advertised,
			Approved: n.Routes.Approved, Primary: n.Routes.Primary, Reason: changed[pk]})
	}
	return nil
}

// routesChangedJSON is the data of node.routes_changed.
type routesChangedJSON struct {
	Node       nodeJSON `json:"node"`
	Advertised []string `json:"advertised"`
	Approved   []string `json:"approved"`
	Primary    []string `json:"primary"`
	Reason     string   `json:"reason"`
}

// ---- hooks ----

// routesAdvertised records that node n now advertises exactly advertised
// (raw strings from register or PATCH /v1/self; [] = none): validates them
// (422 route_invalid; only nodes with the "routes" capability that are not
// identities may advertise), updates node_routes, then syncRoutes
// (auto_approvers, primaries, bump, node.routes_changed with reason
// advertised). n.Routes is refreshed.
func (s *Server) routesAdvertised(ctx context.Context, tx *sql.Tx, ch *txState, n *nodeRow, advertised []string) error {
	want, err := parseAdvertised(advertised)
	if err != nil {
		return err
	}
	if len(want) > 0 && !n.hasCap(capRoutes) {
		return routeInvalid("advertising routes needs an agent with the %q capability", capRoutes)
	}
	if len(want) > 0 && n.Subject != nil {
		return routeInvalid("a node that joined as an identity cannot route")
	}
	// M6 (PROTOCOL-M6 "IPv6"): IPv6 prefixes need the "ipv6" capability
	// and never overlap the mesh's own ULA. They count only while the
	// network has IPv6 on (policyRoutes).
	var ula netip.Prefix
	for _, p := range want {
		if !p.Addr().Is6() {
			continue
		}
		if !n.hasCap(capIPv6) {
			return routeInvalid("advertising IPv6 routes needs an agent with the %q capability", capIPv6)
		}
		if !ula.IsValid() {
			if ula, err = meshULA(ctx, tx); err != nil {
				return err
			}
		}
		if ula.IsValid() && !acl.IsExitRoute(p) && ula.Overlaps(p) {
			return routeInvalid("advertised_routes: %s overlaps the mesh's own IPv6 prefix %s", p, ula)
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT pk, prefix FROM node_routes WHERE node_pk = ?`, n.pk)
	if err != nil {
		return err
	}
	have := map[netip.Prefix]int64{}
	for rows.Next() {
		var (
			pk int64
			p  string
		)
		if err := rows.Scan(&pk, &p); err != nil {
			rows.Close()
			return err
		}
		pr, err := netip.ParsePrefix(p)
		if err != nil {
			rows.Close()
			return err
		}
		have[pr] = pk
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	before, err := plainNow(ctx, tx, n.networkPK)
	if err != nil {
		return err
	}
	changed := false
	for p, pk := range have {
		if !slices.Contains(want, p) {
			if _, err := tx.ExecContext(ctx, `DELETE FROM node_routes WHERE pk = ?`, pk); err != nil {
				return err
			}
			changed = true
		}
	}
	now := ms(s.now())
	for _, p := range want {
		if _, ok := have[p]; !ok {
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_routes (node_pk, prefix, advertised_at) VALUES (?, ?, ?)`,
				n.pk, p.String(), now); err != nil {
				return err
			}
			changed = true
		}
	}
	if changed {
		if err := s.syncRoutesSince(ctx, tx, ch, n.networkPK, before, n.pk, RoutesReasonAdvertised); err != nil {
			return err
		}
	}
	return s.fillNodeRoutes(ctx, tx, n)
}

// routesNodesRemoved runs in the transaction that deleted nodes (DELETE
// /v1/self, admin or user delete, sweep; their routes went with them): the
// next live router of each of their primary prefixes takes over at once, and
// whoever starts to serve a plain prefix because their office is gone gets
// its event. before is plainBefore of the deleted nodes.
func (s *Server) routesNodesRemoved(ctx context.Context, tx *sql.Tx, ch *txState, before map[int64]map[int64]bool) error {
	for _, pk := range slices.Sorted(maps.Keys(before)) {
		var left int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM node_routes r JOIN nodes n ON n.pk = r.node_pk
			WHERE n.network_pk = ?`, pk).Scan(&left); err != nil {
			return err
		}
		if left == 0 {
			continue
		}
		if err := s.syncRoutesUncached(ctx, tx, ch, pk, before[pk]); err != nil {
			return err
		}
	}
	return nil
}

// fillNodeRoutes sets Node.routes of ns from node_routes (q must have no
// open rows).
func (s *Server) fillNodeRoutes(ctx context.Context, q querier, ns ...*nodeRow) error {
	if len(ns) == 0 {
		return nil
	}
	byPK := map[int64]*nodeRow{}
	args := make([]any, 0, len(ns))
	for _, n := range ns {
		byPK[n.pk] = n
		args = append(args, n.pk)
		n.Routes = nodeRoutesJSON{Advertised: []string{}, Approved: []string{}, Primary: []string{}, LANIngress: []string{}, SiteID: n.siteID}
	}
	rows, err := q.QueryContext(ctx, `SELECT node_pk, prefix, approved_at, primary_since, lan_ingress FROM node_routes
		WHERE node_pk IN (?`+strings.Repeat(", ?", len(args)-1)+`)`, args...)
	if err != nil {
		return err
	}
	type lists struct{ adv, appr, prim, lan []netip.Prefix }
	got := map[int64]*lists{}
	var nets []int64 // with a primary among ns
	for rows.Next() {
		var (
			pk              int64
			p               string
			approved, since sql.NullInt64
			lan             bool
		)
		if err := rows.Scan(&pk, &p, &approved, &since, &lan); err != nil {
			rows.Close()
			return err
		}
		pr, err := netip.ParsePrefix(p)
		if err != nil {
			rows.Close()
			return err
		}
		l := got[pk]
		if l == nil {
			l = &lists{}
			got[pk] = l
		}
		l.adv = append(l.adv, pr)
		if lan {
			l.lan = append(l.lan, pr)
		}
		if approved.Valid {
			l.appr = append(l.appr, pr)
			if since.Valid {
				if net := byPK[pk].networkPK; !acl.IsExitRoute(pr) && !slices.Contains(nets, net) {
					nets = append(nets, net)
				}
				l.prim = append(l.prim, pr)
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	overlaps, err := overlapsOf(ctx, q, nets)
	if err != nil {
		return err
	}
	for pk, l := range got { // plainPrimaries
		l.prim = slices.DeleteFunc(l.prim, func(p netip.Prefix) bool { return overlaps[byPK[pk].networkPK][p].several })
	}
	strs := func(ps []netip.Prefix) []string {
		out := []string{}
		for _, p := range sortPrefixes(ps) {
			out = append(out, p.String())
		}
		return out
	}
	for pk, l := range got {
		n := byPK[pk]
		n.Routes = nodeRoutesJSON{Advertised: strs(l.adv), Approved: strs(l.appr), Primary: strs(l.prim), LANIngress: strs(l.lan), SiteID: n.siteID}
		// M7: what a subnet router said about masquerading its routes
		// (null = not reported, or not a subnet router: only an exit).
		if n.snatRoutes != nil && slices.ContainsFunc(l.adv, func(p netip.Prefix) bool { return !acl.IsExitRoute(p) }) {
			b := *n.snatRoutes
			n.Routes.SNAT = &b
		}
	}
	return nil
}

// overlapsOf is routeOverlaps of each network in nets, by network pk.
func overlapsOf(ctx context.Context, q querier, nets []int64) (map[int64]map[netip.Prefix]routeOverlap, error) {
	out := map[int64]map[netip.Prefix]routeOverlap{}
	if len(nets) == 0 {
		return out, nil
	}
	args := make([]any, len(nets))
	for i, pk := range nets {
		args[i] = pk
	}
	rows, err := q.QueryContext(ctx, `SELECT `+routeCols+` WHERE r.approved_at IS NOT NULL
		AND n.network_pk IN (?`+strings.Repeat(", ?", len(args)-1)+`) ORDER BY r.pk`, args...)
	if err != nil {
		return nil, err
	}
	all, err := scanRoutes(rows)
	if err != nil {
		return nil, err
	}
	byNet := map[int64][]*routeRow{}
	for _, r := range all {
		byNet[r.netPK] = append(byNet[r.netPK], r)
	}
	for pk, rs := range byNet {
		out[pk] = routeOverlaps(rs)
	}
	return out, nil
}

// policyRoutes completes a policy input of network netPK:
//   - policyRoutes and exitNode of the routers in in.byID: approved and
//     primary prefixes of live nodes with the "routes" capability that are
//     not identities;
//   - the route grants: access grants whose target is host:/cidr:
//     resolved to Grant.Dst (host: through the ACL's hosts; one that no
//     longer exists reaches nothing), next to the ACL's (acl.Compile);
//   - gated by capability (PROTOCOL-M5 3.1): a route grant whose subject
//     matches nodes without the "routes" capability is narrowed to the
//     capable ones (node:<name>), so an M4 agent gets the M4 map and the
//     relay, which follows Compute, agrees with it.
func (s *Server) policyRoutes(ctx context.Context, q querier, netPK int64, in *policyInput) error {
	// M6: IPv6 prefixes (and ::/0, the IPv6 exit) count only while the
	// network has IPv6 and on routers with the "ipv6" capability (Compute
	// also wants the router's IP6, policyIPv6).
	v6, err := networkHasIPv6(ctx, q, netPK)
	if err != nil {
		return err
	}
	rows, err := networkRoutes(ctx, q, netPK)
	if err != nil {
		return err
	}
	plain := plainPrimaries(rows) // M8: of several offices, nobody
	for _, r := range rows {
		n, pr := in.byID[r.nodeID], r.prefix
		if !r.approvedAt.Valid || !r.primarySince.Valid || n == nil || !r.capable() {
			continue
		}
		if pr.Addr().Is6() && (!v6 || !n.hasCap(capIPv6)) {
			continue
		}
		switch pr {
		case exitRoute:
			n.exitNode = true
		case acl.ExitRoute6:
			n.exitNodeV6 = true
		default:
			if plain[r.pk] {
				n.policyRoutes = append(n.policyRoutes, pr)
			}
			if n.siteID != nil && pr.Addr().Is4() {
				n.policySiteRoutes = append(n.policySiteRoutes, pr)
			}
		}
	}
	for _, n := range in.byID {
		n.policyRoutes, n.policySiteRoutes = sortPrefixes(n.policyRoutes), sortPrefixes(n.policySiteRoutes)
	}
	raw, err := s.routeGrants(ctx, q, netPK)
	if err != nil {
		return err
	}
	grants := make([]policy.Grant, 0, len(in.grants))
	for _, g := range in.grants {
		if !isRouteGrant(&g) {
			grants = append(grants, g)
		}
	}
	in.grants = append(grants, gateRouteGrants(in, raw)...)
	return nil
}

// isRouteGrant: a grant towards prefixes or the Internet, or an access
// grant towards host:/cidr: before it is resolved.
func isRouteGrant(g *policy.Grant) bool {
	return len(g.Dst) > 0 || len(g.DstSite) > 0 || g.Internet || strings.HasPrefix(g.Target, "host:") || strings.HasPrefix(g.Target, "cidr:")
}

// routeGrants returns the route grants of network netPK, not gated: the
// ACL's (Dst/Internet) and the active access grants towards host:/cidr:
// resolved.
func (s *Server) routeGrants(ctx context.Context, q querier, netPK int64) ([]policy.Grant, error) {
	aclGrants, err := s.aclGrants(ctx, q, netPK)
	if err != nil {
		return nil, err
	}
	var out []policy.Grant
	for _, g := range aclGrants {
		if isRouteGrant(&g) {
			out = append(out, g)
		}
	}
	rows, err := q.QueryContext(ctx, `SELECT id, subject, target, ports, expires_at FROM access
		WHERE network_pk = ? AND revoked_at IS NULL AND expires_at > ? AND (target LIKE 'host:%' OR target LIKE 'cidr:%')
		ORDER BY pk`, netPK, ms(s.now()))
	if err != nil {
		return nil, err
	}
	var access []policy.Grant
	for rows.Next() {
		var (
			g       policy.Grant
			ports   string
			expires int64
		)
		if err := rows.Scan(&g.ID, &g.Subject, &g.Target, &ports, &expires); err != nil {
			rows.Close()
			return nil, err
		}
		if err := json.Unmarshal([]byte(ports), &g.Ports); err != nil {
			rows.Close()
			return nil, err
		}
		g.ExpiresAt, g.Active, g.Source = fromMS(expires), true, policy.SourceAccess
		access = append(access, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var doc *acl.Doc
	if len(access) > 0 {
		if doc, _, err = s.currentACL(ctx, q, netPK); err != nil {
			return nil, err
		}
	}
	for _, g := range access {
		if p, ok := resolveTarget(doc, g.Target); ok {
			g.Target, g.Dst = "", []netip.Prefix{p}
			out = append(out, g)
		}
	}
	return out, nil
}

// resolveTarget is the prefix of a host:<name> (doc's hosts) or
// cidr:<prefix> grant target.
func resolveTarget(doc *acl.Doc, target string) (netip.Prefix, bool) {
	var raw string
	switch {
	case strings.HasPrefix(target, "host:"):
		if doc == nil {
			return netip.Prefix{}, false
		}
		raw = doc.Hosts[target]
	case strings.HasPrefix(target, "cidr:"):
		raw = strings.TrimPrefix(target, "cidr:")
	default:
		return netip.Prefix{}, false
	}
	p, err := acl.ParseRoutePrefix(raw, false)
	return p, err == nil
}

// gateRouteGrants narrows route grants to subjects with the "routes"
// capability (see policyRoutes). A grant all of whose subjects are capable
// is kept as is. M8: so is one towards a site (DstSite): Compute gives it
// only to nodes with Via6, which needs "routes" (policyVia).
func gateRouteGrants(in *policyInput, raw []policy.Grant) []policy.Grant {
	var out []policy.Grant
	for _, g := range raw {
		if len(g.DstSite) > 0 {
			out = append(out, g)
			continue
		}
		var capable []string
		incapable := 0
		for _, pn := range in.nodes {
			if !policy.SubjectMatches(g, pn) {
				continue
			}
			n := in.byID[pn.ID]
			switch {
			case n == nil || !n.hasCap(capRoutes):
				incapable++
			default:
				capable = append(capable, n.Name)
			}
		}
		if incapable == 0 { // identities included: their next node is taken as M5
			out = append(out, g)
			continue
		}
		for _, name := range capable {
			ng := g
			ng.Subject = "node:" + name
			out = append(out, ng)
		}
	}
	return out
}

// netmapRoutes adjusts the map of self after the peers are built from
// views. Compute already decides Peer.routes, exit_node and the rules, and
// policyRoutes gates route grants by capability, so a node without the
// "routes" capability gets no route rule at all (buildNetMap strips the
// fields anyway): nothing left to do.
func (s *Server) netmapRoutes(ctx context.Context, q querier, self *nodeRow, views []policy.View, m *netMapJSON) error {
	return nil
}

// sweepRoutes runs syncRoutes on every network with routes, on the leader
// only and fenced by its epoch (PROTOCOL-M5 "Leader"): failover when a
// primary stops being seen (routeAlive) or its key expires, auto_approvers
// after an ACL or tag change. A network opens a write transaction only
// when something changes.
func (s *Server) sweepRoutes(ctx context.Context) error {
	if !s.isLeader() {
		return nil
	}
	epoch := s.leaderEpoch()
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT n.network_pk FROM node_routes r JOIN nodes n ON n.pk = r.node_pk`)
	if err != nil {
		return err
	}
	var nets []int64
	for rows.Next() {
		var pk int64
		if err := rows.Scan(&pk); err != nil {
			rows.Close()
			return err
		}
		nets = append(nets, pk)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, net := range nets {
		rs, err := networkRoutes(ctx, s.db, net)
		if err != nil {
			return err
		}
		doc, _, err := s.currentACL(ctx, s.db, net)
		if err != nil {
			return err
		}
		if len(planRoutes(rs, doc, s.now())) == 0 {
			continue
		}
		err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error { return s.syncRoutes(ctx, tx, ch, net, nil, epoch) })
		if errors.Is(err, errLeaseLost) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// routeTargetProblem validates a host:<name> or cidr:<prefix> grant target
// of network netPK (POST /v1/networks/{n}/access, Q14): "" if valid, else
// the message of a 422. host: must be in the ACL's hosts; cidr: a
// canonical IPv4 prefix outside the mesh (0.0.0.0/0 is not a target).
func (s *Server) routeTargetProblem(ctx context.Context, q querier, netPK int64, target string) (string, error) {
	if name, ok := strings.CutPrefix(target, "host:"); ok {
		if !dnsLabel.MatchString(name) {
			return "host: must name a host of the ACL (host:<lowercase DNS label>)", nil
		}
		doc, _, err := s.currentACL(ctx, q, netPK)
		if err != nil {
			return "", err
		}
		if doc == nil || doc.Hosts[target] == "" {
			return "no " + target + " in the network's ACL hosts", nil
		}
		return "", nil
	}
	if _, err := acl.ParseRoutePrefix(strings.TrimPrefix(target, "cidr:"), false); err != nil {
		return "cidr: " + err.Error(), nil
	}
	return "", nil
}

// aclRouteProblems are the M5 problems of an ACL document that need the
// network's state: a host: name equal to a live node's name or to a DNS
// alias (409-like 422 name_taken: the name would resolve to two things).
// The network comes from in's nodes; an empty network has no names to
// take, and its aliases point at no node.
//
// M6: IPv6 hosts and CIDR destinations never overlap the mesh's own ULA
// (acl_invalid), and every LAN source (src host:/CIDR) lies entirely
// inside an approved, primary lan_ingress prefix of a router (in's
// policyLAN; 422 lan_src_unroutable otherwise, PROTOCOL-M6 "LAN → malla").
func (s *Server) aclRouteProblems(ctx context.Context, q querier, in *policyInput, d *acl.Doc) ([]acl.Problem, error) {
	if err := s.aclNameProblems(ctx, q, in, d); err != nil {
		return nil, err
	}
	problems, err := s.aclULAProblems(ctx, q, d)
	if err != nil || len(problems) > 0 {
		return problems, err
	}
	_, err = s.aclLAN(ctx, q, in, d)
	return nil, err
}

// aclLANWarnings are the warnings of d about the network's routers (validate
// and PUT): lan_src_unroutable, LAN sources that no router offers right now
// (router down, not primary, no lan_ingress), whose rules produce nothing
// until one does; and (M8) routes_overlap_no_site (aclSiteWarnings).
//
// Its errors are the caller's: inside setACL's transaction a swallowed 40001
// would hide from s.tx that it must retry.
func (s *Server) aclLANWarnings(ctx context.Context, q querier, in *policyInput, d *acl.Doc) ([]warning, error) {
	w, err := s.aclLAN(ctx, q, in, d)
	if err != nil {
		return nil, err
	}
	sw, err := s.aclSiteWarnings(ctx, q, in, d)
	if err != nil {
		return nil, err
	}
	return append(w, sw...), nil
}

// aclSiteWarnings are the routes_overlap_no_site warnings of d (M8): a rule
// reaches by its normal addresses a network that routers of several sites
// offer, up or not, so nobody serves it.
func (s *Server) aclSiteWarnings(ctx context.Context, q querier, in *policyInput, d *acl.Doc) ([]warning, error) {
	dsts := acl.PlainDsts(d)
	netPK := in.networkPK()
	if len(dsts) == 0 || netPK == 0 {
		return nil, nil
	}
	rows, err := networkRoutes(ctx, q, netPK)
	if err != nil {
		return nil, err
	}
	overlaps, plain := routeOverlaps(rows), plainPrimaries(rows)
	var out []warning
	for _, t := range dsts {
		// The most specific route that contains it serves it; inside it
		// there may be others.
		var best netip.Prefix
		var shared []netip.Prefix
		for _, r := range rows {
			switch p := r.prefix; {
			case !r.approvedAt.Valid || acl.IsExitRoute(p) || !p.Overlaps(t.Prefix):
			case p.Bits() <= t.Prefix.Bits():
				if !best.IsValid() || p.Bits() > best.Bits() {
					best = p
				}
			case overlaps[p].several:
				shared = append(shared, p)
			}
		}
		if overlaps[best].several {
			shared = append(shared, best)
		}
		for _, p := range sortPrefixes(shared) {
			hint := "name one with " + acl.SiteSuffix + "N"
			if p.Addr().Is6() {
				hint = "an IPv6 network cannot be repeated (" + acl.SiteSuffix + "N is for IPv4)"
			}
			who := "nobody serves it by its normal addresses, even while only one of them is up"
			if w := widerRoute(rows, plain, p); w != nil {
				who = "its normal addresses go to none of them but to " + w.nodeName + ", which offers " + w.prefix.String()
			}
			out = append(out, warning{Code: routeWarnNoSite, Message: t.Path + ": " + p.String() + " is offered from several sites: " + who + "; " + hint})
		}
	}
	return out, nil
}

// networkPK is the network of in's nodes (0 = it has none).
func (in *policyInput) networkPK() int64 {
	for _, n := range in.byID {
		return n.networkPK
	}
	return 0
}

// liveRoutes reads the routes of the live nodes of network netPK.
func (s *Server) liveRoutes(ctx context.Context, q querier, netPK int64) ([]*routeRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+routeCols+` WHERE n.network_pk = ? AND `+liveNodes,
		append([]any{netPK}, s.liveArgs()...)...)
	if err != nil {
		return nil, err
	}
	return scanRoutes(rows)
}

// aclULAProblems: IPv6 hosts, dst CIDRs and (M8) LAN sources overlapping
// meta.ula48. Inside the via /64 the message says how to write it.
func (s *Server) aclULAProblems(ctx context.Context, q querier, d *acl.Doc) ([]acl.Problem, error) {
	var problems []acl.Problem
	var ula netip.Prefix
	check := func(path, raw string) error {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is6() {
			return nil
		}
		if !ula.IsValid() {
			if ula, err = meshULA(ctx, q); err != nil || !ula.IsValid() {
				return err
			}
		}
		if !acl.IsExitRoute(p) && ula.Overlaps(p) {
			msg := p.String() + " overlaps the mesh's own IPv6 prefix " + ula.String()
			via64, err := s.via64(ctx, q)
			if err != nil {
				return err
			}
			if site, ok := via.RouteSite(via64, p); ok {
				_, v4, _ := via.Split(via64, p.Addr())
				msg += ": write " + netip.PrefixFrom(v4, p.Bits()-96).String() + acl.SiteSuffix + strconv.FormatUint(uint64(site), 10)
			} else if via64.Overlaps(p) {
				msg += ": write <prefix>" + acl.SiteSuffix + "N"
			}
			problems = append(problems, acl.Problem{Path: path, Message: msg})
		}
		return nil
	}
	for _, h := range sortedHostKeys(d.Hosts) {
		if err := check("hosts."+h, d.Hosts[h]); err != nil {
			return nil, err
		}
	}
	for i, r := range d.Rules {
		for j, t := range r.Src {
			if err := check("rules["+strconv.Itoa(i)+"].src["+strconv.Itoa(j)+"]", t); err != nil {
				return nil, err
			}
		}
		for j, t := range r.Dst {
			if err := check("rules["+strconv.Itoa(i)+"].dst["+strconv.Itoa(j)+"]", t); err != nil {
				return nil, err
			}
		}
	}
	return problems, nil
}

// aclLAN checks the LAN sources of d (src host:/CIDR). Inside a prefix a
// live router offers as LAN ingress now (approved, primary, lan_ingress):
// fine. Otherwise, inside a route some node of the network has approved,
// or already a LAN source of the ACL in force: a lan_src_unroutable
// warning, not an error (integration decision: with its router down an
// admin must still be able to edit the ACL during an incident; the rule
// produces nothing meanwhile). Inside nothing ever approved: 422
// lan_src_unroutable (a typo or a LAN no router serves).
//
// M7 (PROTOCOL-M7 "Site-to-site"): a destination prefix of a rule with
// LAN sources that overlaps one of them is 422 lan_overlap (Q12); every
// other one goes through the same regime against the routes: inside a
// route a live router serves now (approved, primary), fine; inside a
// route ever approved, or already a site-to-site destination of the ACL
// in force, a lan_src_unroutable warning; otherwise 422
// lan_src_unroutable.
func (s *Server) aclLAN(ctx context.Context, q querier, in *policyInput, d *acl.Doc) ([]warning, error) {
	if ps := acl.LANOverlaps(d); len(ps) > 0 {
		e := errf(http.StatusUnprocessableEntity, "lan_overlap", "%s: %s", ps[0].Path, ps[0].Message)
		v := newACLValidation()
		v.Errors = ps
		e.Validation = v
		return nil, e
	}
	lan, paths := acl.LANSources(d)
	if len(lan) == 0 {
		return nil, nil
	}
	inside := func(ps []netip.Prefix, p netip.Prefix) bool {
		return slices.ContainsFunc(ps, func(o netip.Prefix) bool {
			return o.Addr().Is4() == p.Addr().Is4() && o.Bits() <= p.Bits() && o.Contains(p.Addr())
		})
	}
	var offered []netip.Prefix
	// M8: an IPv6 LAN counts only on a router that understands it.
	readable := func(pn *policy.Node, ps []netip.Prefix) []netip.Prefix {
		if pn.LANSrc6 {
			return ps
		}
		return slices.DeleteFunc(slices.Clone(ps), func(p netip.Prefix) bool { return p.Addr().Is6() })
	}
	for _, pn := range in.nodes {
		offered = append(offered, readable(&pn, pn.LANIngress)...)
	}
	// M7: the routes of the routers other than the ones that let the
	// rule's LAN sources in (R2 ≠ R1), now and ever approved.
	routerOfSrc := func(pk int64, srcs []netip.Prefix) bool {
		for _, pn := range in.nodes {
			if n := in.byID[pn.ID]; n != nil && n.pk == pk {
				return slices.ContainsFunc(srcs, func(p netip.Prefix) bool { return inside(pn.LANIngress, p) })
			}
		}
		return false
	}
	netPK := in.networkPK()
	var (
		approved, inForce, siteInForce []netip.Prefix
		approvedBy                     []int64 // node of approved[i]
	)
	if netPK != 0 {
		rows, err := q.QueryContext(ctx, `SELECT r.prefix, n.pk FROM node_routes r JOIN nodes n ON n.pk = r.node_pk
			WHERE n.network_pk = ? AND r.approved_at IS NOT NULL`, netPK)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var (
				p  string
				pk int64
			)
			if err := rows.Scan(&p, &pk); err != nil {
				rows.Close()
				return nil, err
			}
			if pr, err := netip.ParsePrefix(p); err == nil && !acl.IsExitRoute(pr) {
				approved = append(approved, pr)
				approvedBy = append(approvedBy, pk)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		cur, err := s.loadACL(ctx, q, netPK)
		if err != nil {
			return nil, err
		}
		if cur != nil {
			inForce, _ = acl.LANSources(cur.doc)
			siteInForce = acl.SiteDestinations(cur.doc)
		}
	}
	var (
		warns    []warning
		problems []acl.Problem
	)
	for i, p := range lan {
		switch {
		case inside(offered, p):
		case inside(approved, p) || slices.Contains(inForce, p):
			warns = append(warns, warning{Code: "lan_src_unroutable", Message: paths[i] + ": " + p.String() +
				" is not inside a prefix a router offers as LAN ingress now (approved, primary, relnet up -lan-ingress): the rule lets nothing in until one does"})
		default:
			problems = append(problems, acl.Problem{Path: paths[i], Message: "lan_src_unroutable: " + p.String() +
				" is not inside any approved route of this network (a router with relnet up -advertise-routes and -lan-ingress)"})
		}
	}
	for _, sp := range acl.SitePairs(d) {
		var served, once []netip.Prefix
		for _, pn := range in.nodes {
			if n := in.byID[pn.ID]; n != nil && !routerOfSrc(n.pk, sp.Srcs) {
				served = append(served, readable(&pn, pn.Routes)...)
			}
		}
		for i, p := range approved {
			if !routerOfSrc(approvedBy[i], sp.Srcs) {
				once = append(once, p)
			}
		}
		p := sp.Dst
		switch {
		case inside(served, p):
		case inside(once, p) || slices.Contains(siteInForce, p):
			warns = append(warns, warning{Code: "lan_src_unroutable", Message: sp.Path + ": " + p.String() +
				" is not inside a route another router serves now (approved, primary): the site-to-site rule reaches nothing there until one does"})
		default:
			problems = append(problems, acl.Problem{Path: sp.Path, Message: "lan_src_unroutable: " + p.String() +
				" is not inside an approved route of another router (from LAN sources a rule reaches nodes, or prefixes behind another router)"})
		}
	}
	if len(problems) == 0 {
		return warns, nil
	}
	e := errf(http.StatusUnprocessableEntity, "lan_src_unroutable", "%s", problems[0].Message)
	v := newACLValidation()
	v.Errors = problems
	e.Validation = v
	return nil, e
}

// aclNameProblems is M5's name_taken check of aclRouteProblems.
func (s *Server) aclNameProblems(ctx context.Context, q querier, in *policyInput, d *acl.Doc) error {
	if len(d.Hosts) == 0 {
		return nil
	}
	names := map[string]bool{}
	var netPK int64
	for _, n := range in.byID {
		names[n.Name], netPK = true, n.networkPK
	}
	if netPK != 0 {
		// Only nodes and aliases: the hosts of the ACL in force are this
		// document's own names (s.nameTaken counts them too).
		aliases, err := dnsAliases(ctx, q, netPK)
		if err != nil {
			return err
		}
		for _, a := range aliases {
			names[a.Name] = true
		}
	}
	var problems []acl.Problem
	for _, h := range sortedHostKeys(d.Hosts) {
		name := strings.TrimPrefix(h, "host:")
		if names[name] {
			problems = append(problems, acl.Problem{Path: "hosts." + h, Message: "name_taken: " + strconv.Quote(name) +
				" is a node or a DNS alias of this network"})
		}
	}
	if len(problems) > 0 {
		e := errf(http.StatusUnprocessableEntity, "name_taken", "%s", problems[0].Message)
		v := newACLValidation()
		v.Errors = problems
		e.Validation = v
		return e
	}
	return nil
}

func sortedHostKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

// ---- admin API ----

// routeJSON is the Route schema.
type routeJSON struct {
	NodeID       string     `json:"node_id"`
	Node         string     `json:"node"`
	Prefix       string     `json:"prefix"`
	AdvertisedAt time.Time  `json:"advertised_at"`
	Approved     bool       `json:"approved"`
	ApprovedAt   *time.Time `json:"approved_at"`
	ApprovedBy   *string    `json:"approved_by"`
	Primary      bool       `json:"primary"`
	ExitNode     bool       `json:"exit_node"`
	Online       bool       `json:"online"`
	// M6: the router also lets this prefix's machines into the mesh.
	LANIngress bool `json:"lan_ingress"`
	// M8: the router's site (null = none) and what is wrong with this
	// route, if anything: routes_overlap_no_site = other routers offer the
	// same prefix and they are not all in one site, so either it is taken
	// for high availability between different offices, or nobody serves it
	// without @site:N (PROTOCOL-M8 "Sitio y HA").
	SiteID  *int64  `json:"site_id"`
	Warning *string `json:"warning"`
}

// routeWarnNoSite is Route.warning (M8).
const routeWarnNoSite = "routes_overlap_no_site"

// listRoutes is GET /v1/networks/{network}/routes ([]Route): every
// (live node, prefix) advertised, sorted by prefix then node name. The
// cursor is a position in that order.
func (s *Server) listRoutes(r *http.Request, c *caller) (int, any, error) {
	net, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	p, err := parsePage(r)
	if err != nil {
		return 0, nil, err
	}
	rs, err := s.liveRoutes(r.Context(), s.db, net.pk)
	if err != nil {
		return 0, nil, err
	}
	slices.SortFunc(rs, func(a, b *routeRow) int {
		if c := comparePrefix(a.prefix, b.prefix); c != 0 {
			return c
		}
		return strings.Compare(a.nodeName, b.nodeName)
	})
	alive := ms(s.now().Add(-routeAlive))
	all, err := networkRoutes(r.Context(), s.db, net.pk) // as the maps see it
	if err != nil {
		return 0, nil, err
	}
	plain, overlaps := plainPrimaries(all), routeOverlaps(all)
	var (
		items []routeJSON
		pks   []int64
	)
	for i, rr := range rs {
		if int64(i) < p.after {
			continue
		}
		it := routeJSON{NodeID: rr.nodeID, Node: rr.nodeName, Prefix: rr.prefix.String(), AdvertisedAt: fromMS(rr.advertisedAt),
			Approved: rr.approvedAt.Valid, ApprovedAt: optTime(rr.approvedAt), ApprovedBy: optString(rr.approvedBy),
			Primary: plain[rr.pk], ExitNode: acl.IsExitRoute(rr.prefix), Online: rr.lastSeen > alive,
			LANIngress: rr.lanIngress}
		if rr.siteID.Valid {
			it.SiteID = &rr.siteID.Int64
		}
		if rr.approvedAt.Valid && overlaps[rr.prefix].shared {
			it.Warning = strPtr(routeWarnNoSite)
		}
		items, pks = append(items, it), append(pks, int64(i+1))
		if len(items) > p.limit {
			break
		}
	}
	return http.StatusOK, makeList(items, pks, p), nil
}

// putNodeRoutes is PUT /v1/networks/{network}/nodes/{id}/routes
// ({approved: [cidr]} ⊆ advertised, else 422 route_not_advertised;
// idempotent; bump + node.routes_changed reason approved). {id} is the
// node's ID or name. Taking back a route the ACL's auto_approvers approve
// is 409 conflict: it would be approved again (change the ACL instead).
func (s *Server) putNodeRoutes(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Approved []string `json:"approved"`
		// M8 (Q8): the router's site, 1..2^32-1; null = no site
		// (s.siteForRoutes, via_glue.go). Without approved, the approvals
		// stay as they are.
		SiteID optional[int64] `json:"site_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	if req.Approved == nil && !req.SiteID.Set {
		v.add("approved", "required ([] takes every approval back)")
	} else if len(req.Approved) > maxAdvertised {
		v.add("approved", "at most %d prefixes", maxAdvertised)
	}
	if req.SiteID.Set && !req.SiteID.Null && (req.SiteID.V < 1 || req.SiteID.V > math.MaxUint32) {
		v.add("site_id", "must be between 1 and 4294967295, or null for no site")
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	var out *nodeRow
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		net, err := s.pathNetwork(r, tx, c)
		if err != nil {
			return err
		}
		n, err := s.refNode(r, tx, net.pk) // {id}: id or name
		if err != nil {
			return err
		}
		out = n
		if req.SiteID.Set && !eqOpt(n.siteID, optValue(req.SiteID)) {
			if err := s.siteForRoutes(ctx, tx, ch, n, optValue(req.SiteID)); err != nil {
				return err
			}
		}
		if req.Approved == nil {
			return s.fillNodeRoutes(ctx, tx, n)
		}
		rows, err := tx.QueryContext(ctx, `SELECT `+routeCols+` WHERE r.node_pk = ? ORDER BY r.pk`, n.pk)
		if err != nil {
			return err
		}
		rs, err := scanRoutes(rows)
		if err != nil {
			return err
		}
		want := map[string]bool{}
		for _, p := range req.Approved {
			if !slices.ContainsFunc(rs, func(rr *routeRow) bool { return rr.prefix.String() == p }) {
				return errf(http.StatusUnprocessableEntity, "route_not_advertised", "%s does not advertise %q", n.Name, p)
			}
			want[p] = true
		}
		doc, _, err := s.currentACL(ctx, tx, net.pk)
		if err != nil {
			return err
		}
		before, err := plainNow(ctx, tx, net.pk)
		if err != nil {
			return err
		}
		now, by := ms(s.now()), c.aclAuthor()
		changed := false
		for _, rr := range rs {
			switch w := want[rr.prefix.String()]; {
			case w && !rr.approvedAt.Valid:
				if _, err := tx.ExecContext(ctx, `UPDATE node_routes SET approved_at = ?, approved_by = ? WHERE pk = ?`, now, by, rr.pk); err != nil {
					return err
				}
				changed = true
			case !w && rr.approvedAt.Valid:
				if tag, auto := acl.ApprovingTag(doc, rr.tags, rr.prefix); auto && rr.capable() {
					return errf(http.StatusConflict, "conflict", "%s is approved by the ACL's auto_approvers (%s): change the ACL to take it back",
						rr.prefix, tag)
				}
				if _, err := tx.ExecContext(ctx, `UPDATE node_routes SET approved_at = NULL, approved_by = NULL, primary_since = NULL
					WHERE pk = ?`, rr.pk); err != nil {
					return err
				}
				changed = true
			}
		}
		if changed {
			if err := s.syncRoutesSince(ctx, tx, ch, net.pk, before, n.pk, RoutesReasonApproved); err != nil {
				return err
			}
		}
		return s.fillNodeRoutes(ctx, tx, n)
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out.nodeJSON, nil
}
