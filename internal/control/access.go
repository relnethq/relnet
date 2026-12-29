package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"relnet/internal/policy"
)

type accessJSON struct {
	ID            string     `json:"id"`
	NetworkID     string     `json:"network_id"`
	Subject       string     `json:"subject"`
	Target        string     `json:"target"`
	Ports         []int      `json:"ports"`
	Address       *string    `json:"address"`
	TargetIPs     []string   `json:"target_ips"`
	Description   string     `json:"description"`
	Status        string     `json:"status"`
	Effective     bool       `json:"effective"`
	Warnings      []warning  `json:"warnings"`
	SubjectNodeID *string    `json:"subject_node_id"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	RevokedAt     *time.Time `json:"revoked_at"`
	JoinKey       string     `json:"join_key,omitempty"`
}

const accessCols = `a.pk, a.network_pk, a.id, net.id, net.policy, a.subject, a.target, a.ports, a.description,
	(SELECT id FROM nodes WHERE access_pk = a.pk LIMIT 1), a.created_at, a.expires_at, a.revoked_at,
	CASE WHEN net.name = 'tag' THEN 0 ELSE net.dns_tag_names END, net.dns_domain, net.dns_enabled
	FROM access a JOIN networks net ON net.pk = a.network_pk` // a network named tag (pre-M5) serves no tag names

// warning is the Warning schema.
type warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type accessRow struct {
	pk, networkPK int64
	policy        string // of its network
	domain        string // of its network
	accessJSON
}

func (s *Server) scanAccess(sc interface{ Scan(...any) error }) (*accessRow, error) {
	var (
		a                accessRow
		ports            string
		node             sql.NullString
		created, expires int64
		revoked          sql.NullInt64
		tagNames         int64
		dnsDomain        sql.NullString
		dnsEnabled       bool
	)
	err := sc.Scan(&a.pk, &a.networkPK, &a.ID, &a.NetworkID, &a.policy, &a.Subject, &a.Target, &ports, &a.Description,
		&node, &created, &expires, &revoked, &tagNames, &dnsDomain, &dnsEnabled)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(ports), &a.Ports); err != nil {
		return nil, err
	}
	a.SubjectNodeID = optString(node)
	a.CreatedAt, a.ExpiresAt, a.RevokedAt = fromMS(created), fromMS(expires), optTime(revoked)
	a.Status = accessStatus(a.RevokedAt, a.ExpiresAt, s.now())
	a.TargetIPs, a.Effective, a.Warnings = []string{}, a.Status == "active", []warning{}
	if a.Status == "active" && a.policy == policy.Open && isSelectorSubject(a.Subject) {
		// P26: stored, but the open mesh already allows everything.
		a.Effective = false
		a.Warnings = append(a.Warnings, warning{Code: "grant_not_enforced", Message: "the network policy is open: " +
			"its mesh already allows all traffic between regular nodes, so this grant's ports apply only " +
			"once the policy is grants"})
	}
	a.domain = s.domainOf(dnsDomain)
	if !dnsEnabled {
		// No name resolves: target_ips is how to reach it.
	} else if name, ok := strings.CutPrefix(a.Target, "node:"); ok {
		addr := name + "." + a.domain
		if len(a.Ports) == 1 {
			addr += ":" + strconv.Itoa(a.Ports[0])
		}
		a.Address = &addr
	} else {
		// M5 (Q11, dns_glue.go): tag:db → db.tag.<suffix>[:port] when the
		// network serves tag names; host: targets too (Q18).
		a.Address = s.accessAddress(&a, tagNames != 0)
	}
	return &a, nil
}

// isSelectorSubject reports whether a grant subject selects existing nodes
// (node:<name>, tag:<tag>, and since M4 user:<email>: that person's
// untagged SSO nodes, Q3) rather than naming a join-key identity (agent:x,
// service:y).
func isSelectorSubject(subject string) bool {
	return strings.HasPrefix(subject, "node:") || strings.HasPrefix(subject, "tag:") || strings.HasPrefix(subject, "user:")
}

// fillTargetIPs sets target_ips (P9): the mesh IPs of the live regular nodes
// the target selects, at read time. q must not have open rows (one
// connection).
func (s *Server) fillTargetIPs(ctx context.Context, q querier, as ...*accessRow) error {
	for _, a := range as {
		kind, name, _ := strings.Cut(a.Target, ":")
		if kind == "host" || kind == "cidr" {
			// M5 (Q14): a prefix behind a router selects no mesh node,
			// even if a node happened to carry the same name.
			a.TargetIPs = []string{}
			continue
		}
		cond := `n.name = ?`
		if kind == "tag" {
			cond = s.sqlTagMatch("n.tags")
		}
		rows, err := q.QueryContext(ctx, `SELECT n.ip FROM nodes n WHERE n.network_pk = ? AND n.subject IS NULL AND `+
			cond+` AND `+liveNodes, append([]any{a.networkPK, name}, s.liveArgs()...)...)
		if err != nil {
			return err
		}
		var ips []netip.Addr
		for rows.Next() {
			var ip string
			if err := rows.Scan(&ip); err != nil {
				rows.Close()
				return err
			}
			if addr, err := netip.ParseAddr(ip); err == nil {
				ips = append(ips, addr)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		slices.SortFunc(ips, netip.Addr.Compare)
		a.TargetIPs = []string{}
		for _, ip := range ips {
			a.TargetIPs = append(a.TargetIPs, ip.String())
		}
	}
	return nil
}

// loadAccess reads one grant and fills its target IPs.
func (s *Server) loadAccess(ctx context.Context, q querier, where string, args ...any) (*accessRow, error) {
	a, err := s.scanAccess(q.QueryRowContext(ctx, `SELECT `+accessCols+` WHERE `+where, args...))
	if err != nil {
		return nil, err
	}
	return a, s.fillTargetIPs(ctx, q, a)
}

func accessStatus(revoked *time.Time, expires, now time.Time) string {
	switch {
	case revoked != nil:
		return "revoked"
	case !expires.After(now):
		return "expired"
	}
	return "active"
}

func (s *Server) listAccess(r *http.Request, c *caller) (int, any, error) {
	net, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	p, err := parsePage(r)
	if err != nil {
		return 0, nil, err
	}
	q := `SELECT ` + accessCols + ` WHERE a.network_pk = ? AND a.pk > ?`
	args := []any{net.pk, p.after}
	now := ms(s.now())
	switch st := r.URL.Query().Get("status"); st {
	case "":
	case "active":
		q += ` AND a.revoked_at IS NULL AND a.expires_at > ?`
		args = append(args, now)
	case "expired":
		q += ` AND a.revoked_at IS NULL AND a.expires_at <= ?`
		args = append(args, now)
	case "revoked":
		q += ` AND a.revoked_at IS NOT NULL`
	default:
		return 0, nil, errf(http.StatusBadRequest, "invalid_request", "status must be active, expired or revoked")
	}
	if subj := r.URL.Query().Get("subject"); subj != "" {
		q += ` AND a.subject = ?`
		args = append(args, subj)
	}
	rows, err := s.db.QueryContext(r.Context(), q+` ORDER BY a.pk LIMIT ?`, append(args, p.limit+1)...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	var got []*accessRow
	for rows.Next() {
		a, err := s.scanAccess(rows)
		if err != nil {
			return 0, nil, err
		}
		got = append(got, a)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	rows.Close()
	if err := s.fillTargetIPs(r.Context(), s.db, got...); err != nil {
		return 0, nil, err
	}
	var (
		items []accessJSON
		pks   []int64
	)
	for _, a := range got {
		items, pks = append(items, a.accessJSON), append(pks, a.pk)
	}
	return http.StatusOK, makeList(items, pks, p), nil
}

func (s *Server) createAccess(r *http.Request, c *caller) (int, any, error) {
	net, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	var req struct {
		Subject     string `json:"subject"`
		Target      string `json:"target"`
		Ports       []int  `json:"ports"`
		TTL         string `json:"ttl"`
		Description string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	nodeExists := func(name string) (bool, bool, error) { return s.accessNodeExists(ctx, s.db, net.pk, name) }

	var v validation
	mintJoinKey := false
	if m := subjectRe.FindStringSubmatch(req.Subject); m == nil {
		v.add("subject", "must look like kind:name, e.g. agent:deploy-bot, node:ci or tag:ci")
	} else {
		switch m[1] {
		case "node":
			ok, ident, err := nodeExists(m[2])
			if err != nil {
				return 0, nil, err
			}
			if !ok {
				v.add("subject", "no live node named %q", m[2])
			} else if ident {
				v.add("subject", "node %q joined as an identity; grant its identity subject instead", m[2])
			}
		case "tag":
			if !dnsLabel.MatchString(m[2]) {
				v.add("subject", "tag must be a lowercase DNS label")
			}
		case "group":
			// group: exists only inside the ACL document (and would
			// otherwise fall to the identity branch and mint a join key).
			v.add("subject", "group: is only valid in the ACL; grant each user: or use a tag:")
		case "user":
			// Q3 (M4): a person, matched to the nodes they enrolled by
			// SSO; no join key. Emails are compared lowercase (Q17).
			if local, domain, ok := strings.Cut(m[2], "@"); !ok || local == "" || domain == "" ||
				strings.Contains(domain, "@") || m[2] != strings.ToLower(m[2]) {
				v.add("subject", "user: must be a lowercase email, e.g. user:alice@example.com")
			}
		default:
			if labelFrom(m[2]) == "" {
				v.add("subject", "name must contain letters or digits")
			}
			mintJoinKey = true
		}
	}
	if err := s.checkAccessTarget(ctx, s.db, net.pk, req.Target, &v); err != nil {
		return 0, nil, err
	}
	ports := accessPorts(req.Ports, &v)
	ttl := accessTTL(req.TTL, &v)
	if utf8.RuneCountInString(req.Description) > 200 {
		v.add("description", "at most 200 characters")
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}

	g := newGrant{networkPK: net.pk, subject: req.Subject, target: req.Target, ports: ports, ttl: ttl, description: req.Description}
	var (
		id      string
		joinKey string
	)
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		a, err := s.insertAccess(ctx, tx, ch, g)
		if err != nil {
			return err
		}
		id = a.ID
		if mintJoinKey {
			joinKey, err = s.mintJoinKey(ctx, tx, a, c.aclAuthor())
		}
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	a, err := s.loadAccess(ctx, s.db, `a.id = ?`, id)
	if err != nil {
		return 0, nil, err
	}
	a.JoinKey = joinKey
	return http.StatusCreated, a.accessJSON, nil
}

// newGrant is a validated grant about to be inserted.
type newGrant struct {
	networkPK       int64
	subject, target string
	ports           []int
	ttl             time.Duration
	description     string
}

// insertAccess creates grant g, valid from now, bumps the network's map and
// emits access.created. createAccess and the approval of an access request
// share it.
func (s *Server) insertAccess(ctx context.Context, tx *sql.Tx, ch *txState, g newGrant) (*accessRow, error) {
	ch.bump(g.networkPK) // H2: a new grant can change maps
	now := fromMS(ms(s.now()))
	portsJSON, _ := json.Marshal(g.ports)
	var pk int64
	err := tx.QueryRowContext(ctx, `INSERT INTO access
		(id, network_pk, subject, target, ports, description, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING pk`,
		newID("acc"), g.networkPK, g.subject, g.target, string(portsJSON), g.description, ms(now), ms(now.Add(g.ttl))).Scan(&pk)
	if err != nil {
		return nil, err
	}
	a, err := s.loadAccess(ctx, tx, `a.pk = ?`, pk)
	if err != nil {
		return nil, err
	}
	ch.emit(&a.NetworkID, EventAccessCreated, a.accessJSON) // without a join key
	return a, nil
}

// mintJoinKey makes the join key of identity grant a: single use, for an
// ephemeral node, and it expires with the grant.
func (s *Server) mintJoinKey(ctx context.Context, tx *sql.Tx, a *accessRow, author string) (string, error) {
	key, hash := newSecret("rla")
	_, err := tx.ExecContext(ctx, `INSERT INTO auth_keys
		(id, network_pk, access_pk, description, hash, reusable, ephemeral, created_at, expires_at, created_by)
		VALUES (?, ?, ?, ?, ?, 0, 1, ?, ?, ?)`,
		newID("ak"), a.networkPK, a.pk, "join key for "+a.ID, hash, ms(s.now()), ms(a.ExpiresAt), author) // M7: created_by
	return key, err
}

func (s *Server) pathAccess(r *http.Request, c *caller) (*accessRow, error) {
	net, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return nil, err
	}
	a, err := s.loadAccess(r.Context(), s.db, `a.network_pk = ? AND a.id = ?`, net.pk, r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFound("access grant")
	}
	return a, err
}

func (s *Server) getAccess(r *http.Request, c *caller) (int, any, error) {
	a, err := s.pathAccess(r, c)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, a.accessJSON, nil
}

// revokeAccess marks the grant revoked and ended, disables its join key and
// removes the node that joined with it. The map version goes up (its rules
// disappear, H3) and access.revoked is emitted. Revoking twice is a no-op.
func (s *Server) revokeAccess(r *http.Request, c *caller) (int, any, error) {
	a, err := s.pathAccess(r, c)
	if err != nil {
		return 0, nil, err
	}
	err = s.tx(r.Context(), func(tx *sql.Tx, ch *txState) error { return s.endAccess(r.Context(), tx, ch, a) })
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

// endAccess is revokeAccess inside a transaction.
func (s *Server) endAccess(ctx context.Context, tx *sql.Tx, ch *txState, a *accessRow) error {
	now := ms(s.now())
	res, err := tx.ExecContext(ctx, `UPDATE access SET revoked_at = ?, ended_at = coalesce(ended_at, ?)
		WHERE pk = ? AND revoked_at IS NULL`, now, now, a.pk)
	if err != nil {
		return err
	}
	revoked, _ := res.RowsAffected()
	if _, err := tx.ExecContext(ctx, `UPDATE auth_keys SET revoked_at = ? WHERE access_pk = ? AND revoked_at IS NULL`, now, a.pk); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+nodeCols+` WHERE n.access_pk = ?`, a.pk)
	if err != nil {
		return err
	}
	var joined []*nodeRow
	for rows.Next() {
		n, err := s.scanNode(rows)
		if err != nil {
			rows.Close()
			return err
		}
		joined = append(joined, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if revoked > 0 {
		ch.bump(a.networkPK)
	}
	for _, n := range joined {
		if _, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE pk = ?`, n.pk); err != nil {
			return err
		}
		ch.bump(a.networkPK)
		ch.emitNodeRemoved(n, ReasonAccessRevoked)
	}
	if revoked > 0 {
		snap, err := s.loadAccess(ctx, tx, `a.pk = ?`, a.pk)
		if err != nil {
			return err
		}
		ch.emit(&snap.NetworkID, EventAccessRevoked, snap.accessJSON)
	}
	return nil
}

// accessNodeExists reports whether a live node is called name in the
// network, and whether it joined as an identity (join key): node:/tag:
// selectors never match those (P2), so a grant naming one would never have
// any effect and is refused.
func (s *Server) accessNodeExists(ctx context.Context, q querier, networkPK int64, name string) (exists, identity bool, err error) {
	var n, ident int
	err = q.QueryRowContext(ctx, `SELECT count(*), count(n.subject) FROM nodes n
		WHERE n.network_pk = ? AND n.name = ? AND `+liveNodes,
		append([]any{networkPK, name}, s.liveArgs()...)...).Scan(&n, &ident)
	return n > 0, ident > 0, err
}

// checkAccessTarget validates a grant's target (createAccess, updateAccess,
// access requests).
func (s *Server) checkAccessTarget(ctx context.Context, q querier, networkPK int64, target string, v *validation) error {
	kind, name, _ := strings.Cut(target, ":")
	switch {
	case kind == "host" || kind == "cidr":
		// M5 (Q14): a prefix behind a subnet router (routes_glue.go).
		msg, err := s.routeTargetProblem(ctx, q, networkPK, target)
		if err != nil {
			return err
		}
		if msg != "" {
			v.add("target", "%s", msg)
		}
	case (kind != "node" && kind != "tag") || !dnsLabel.MatchString(name):
		v.add("target", "must be node:<name>, tag:<tag>, host:<name> or cidr:<prefix>")
	case kind == "node":
		ok, ident, err := s.accessNodeExists(ctx, q, networkPK, name)
		if err != nil {
			return err
		}
		if !ok {
			v.add("target", "no live node named %q", name)
		} else if ident {
			v.add("target", "node %q joined as an identity and only reaches its own grant's targets; it cannot be a target", name)
		}
	}
	return nil
}

// accessPorts validates a grant's ports: 1 to 64, deduplicated and sorted.
func accessPorts(in []int, v *validation) []int {
	if len(in) == 0 || len(in) > 64 {
		v.add("ports", "between 1 and 64 ports")
	}
	ports := []int{}
	seen := map[int]bool{}
	for _, p := range in {
		if p < 1 || p > 65535 {
			v.add("ports", "%d is not a valid port", p)
		} else if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	return ports
}

// accessTTL validates a grant's ttl: default 1h, at most 90d (like an auth key).
func accessTTL(in string, v *validation) time.Duration {
	if in == "" {
		return time.Hour
	}
	ttl, err := parseTTL(in)
	if err != nil {
		v.add("ttl", "%v", err)
	} else if ttl > maxAuthKeyTTL {
		v.add("ttl", "at most 90d")
	}
	return ttl
}

var errAccessNotActive = errf(http.StatusConflict, "access_not_active",
	"only an active grant can be changed (this one expired or was revoked): create a new one")

// updateAccess is PATCH /v1/networks/{network}/access/{id} (0.8.0): change
// an active grant's target, ports, duration (ttl counts from now) or
// description. The subject stays: an identity grant's join key and node are
// bound to it (revoke and create another). The map version goes up and
// access.updated is emitted; the join key, if unused, expires with the grant.
func (s *Server) updateAccess(r *http.Request, c *caller) (int, any, error) {
	a, err := s.pathAccess(r, c)
	if err != nil {
		return 0, nil, err
	}
	var req struct {
		Target      *string `json:"target"`
		Ports       *[]int  `json:"ports"`
		TTL         *string `json:"ttl"`
		Description *string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	if a.Status != "active" {
		return 0, nil, errAccessNotActive
	}
	ctx := r.Context()
	target, ports, desc, expires := a.Target, a.Ports, a.Description, a.ExpiresAt
	var v validation
	if req.Target != nil {
		target = *req.Target
		if err := s.checkAccessTarget(ctx, s.db, a.networkPK, target, &v); err != nil {
			return 0, nil, err
		}
	}
	if req.Ports != nil {
		ports = accessPorts(*req.Ports, &v)
	}
	if req.TTL != nil {
		if *req.TTL == "" {
			v.add("ttl", "must be a duration, e.g. 1h or 7d")
		} else {
			expires = fromMS(ms(s.now())).Add(accessTTL(*req.TTL, &v))
		}
	}
	if req.Description != nil {
		if desc = *req.Description; utf8.RuneCountInString(desc) > 200 {
			v.add("description", "at most 200 characters")
		}
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		portsJSON, _ := json.Marshal(ports)
		res, err := tx.ExecContext(ctx, `UPDATE access SET target = ?, ports = ?, description = ?, expires_at = ?
			WHERE pk = ? AND revoked_at IS NULL AND ended_at IS NULL`,
			target, string(portsJSON), desc, ms(expires), a.pk)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errAccessNotActive
		}
		if _, err := tx.ExecContext(ctx, `UPDATE auth_keys SET expires_at = ?
			WHERE access_pk = ? AND revoked_at IS NULL`, ms(expires), a.pk); err != nil {
			return err
		}
		ch.bump(a.networkPK)
		snap, err := s.loadAccess(ctx, tx, `a.pk = ?`, a.pk)
		if err != nil {
			return err
		}
		ch.emit(&snap.NetworkID, EventAccessUpdated, snap.accessJSON)
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	out, err := s.loadAccess(ctx, s.db, `a.pk = ?`, a.pk)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out.accessJSON, nil
}
