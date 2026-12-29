package control

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"relnet/internal/policy"
)

type networkRow struct {
	pk        int64
	ID        string
	Name      string
	Policy    string
	createdAt int64
	// M4: key rotation cadence and key expiry of machines and of people's
	// SSO nodes (milliseconds; NULL = off).
	keyRotation, keyExpiry, humanKeyExpiry sql.NullInt64
	// M6: IPv6 inside the mesh (Q12) and the 16 bits of its /64 inside
	// meta.ula48 (NULL until IPv6 is first turned on).
	ipv6      bool
	ip6Subnet sql.NullInt64
	// M8: off | notify | auto (update_glue.go, R).
	autoUpdate string
	// dns_domain.go: the network's domain (NULL = the server's), the one
	// before it while it still answers, and whether it has DNS at all.
	dnsDomain, dnsOldDomain sql.NullString
	dnsOldUntil             sql.NullInt64
	dnsEnabled              bool
}

type networkJSON struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CIDR      string    `json:"cidr"`
	DNSSuffix string    `json:"dns_suffix"`
	Policy    string    `json:"policy"`
	CreatedAt time.Time `json:"created_at"`
	// M4 (durations like "90d"; null = off).
	KeyRotation    *string `json:"key_rotation"`
	KeyExpiry      *string `json:"key_expiry"`
	HumanKeyExpiry *string `json:"human_key_expiry"`
	// M6: always in API responses; in a network map only for nodes with
	// the "ipv6" capability (s.stripForCaps).
	IPv6 *networkIPv6JSON `json:"ipv6,omitempty"`
	// M8: what happens when a newer verified release exists: off | notify |
	// auto. Always in API responses, never in a network map (buildNetMap).
	AutoUpdate string `json:"auto_update,omitempty"`
}

// Network.auto_update values (M8, Q6).
const (
	autoUpdateOff    = "off"    // nothing is marked nor ordered
	autoUpdateNotify = "notify" // the default: marked; an admin orders it
	autoUpdateAuto   = "auto"   // staged rollout (PROTOCOL-M8 "Escalonado")
)

// networkIPv6JSON is Network.ipv6 (M6): prefix is the network's /64 while
// enabled (s.networkIP6Prefix, ipv6_glue.go), null otherwise.
type networkIPv6JSON struct {
	Enabled bool    `json:"enabled"`
	Prefix  *string `json:"prefix"`
}

// Defaults of a new network: rotate every 90 days, people's
// SSO nodes reauthenticate every 180 days, machine keys never expire.
const (
	defaultKeyRotation    = 90 * 24 * time.Hour
	defaultHumanKeyExpiry = 180 * 24 * time.Hour
)

const networkCols = `pk, id, name, policy, created_at, key_rotation_ms, key_expiry_ms, human_key_expiry_ms,
	ipv6, ip6_subnet, auto_update, dns_domain, dns_old_domain, dns_old_until, dns_enabled FROM networks`

func scanNetwork(sc interface{ Scan(...any) error }) (*networkRow, error) {
	n := &networkRow{}
	return n, sc.Scan(&n.pk, &n.ID, &n.Name, &n.Policy, &n.createdAt, &n.keyRotation, &n.keyExpiry, &n.humanKeyExpiry,
		&n.ipv6, &n.ip6Subnet, &n.autoUpdate, &n.dnsDomain, &n.dnsOldDomain, &n.dnsOldUntil, &n.dnsEnabled)
}

// optDuration renders a duration column ("90d"; nil when NULL).
func optDuration(v sql.NullInt64) *string {
	if !v.Valid {
		return nil
	}
	s := formatTTL(time.Duration(v.Int64) * time.Millisecond)
	return &s
}

func (s *Server) networkJSON(n *networkRow) networkJSON {
	return networkJSON{ID: n.ID, Name: n.Name, CIDR: meshCIDR, DNSSuffix: s.domainOf(n.dnsDomain), Policy: n.Policy, CreatedAt: fromMS(n.createdAt),
		KeyRotation: optDuration(n.keyRotation), KeyExpiry: optDuration(n.keyExpiry), HumanKeyExpiry: optDuration(n.humanKeyExpiry),
		IPv6: &networkIPv6JSON{Enabled: n.ipv6, Prefix: s.networkIP6Prefix(n)}, AutoUpdate: n.autoUpdate}
}

// resolveNetwork finds a network by ID or name, as visible to the caller.
// Networks outside a network-scoped token's scope are reported as missing.
func (s *Server) resolveNetwork(ctx context.Context, q querier, ref string, c *caller) (*networkRow, error) {
	col := "name"
	if strings.HasPrefix(ref, "net_") {
		col = "id"
	}
	n, err := scanNetwork(q.QueryRowContext(ctx, `SELECT `+networkCols+` WHERE `+col+` = ?`, ref))
	if errors.Is(err, sql.ErrNoRows) || (err == nil && c.tokenNetwork != nil && *c.tokenNetwork != n.pk) {
		return nil, notFound("network")
	}
	return n, err
}

func (s *Server) pathNetwork(r *http.Request, q querier, c *caller) (*networkRow, error) {
	return s.resolveNetwork(r.Context(), q, r.PathValue("network"), c)
}

func (s *Server) listNetworks(r *http.Request, c *caller) (int, any, error) {
	p, err := parsePage(r)
	if err != nil {
		return 0, nil, err
	}
	q := `SELECT ` + networkCols + ` WHERE pk > ?`
	args := []any{p.after}
	if c.tokenNetwork != nil {
		q += ` AND pk = ?`
		args = append(args, *c.tokenNetwork)
	}
	rows, err := s.db.QueryContext(r.Context(), q+` ORDER BY pk LIMIT ?`, append(args, p.limit+1)...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	var (
		items []networkJSON
		pks   []int64
	)
	for rows.Next() {
		n, err := scanNetwork(rows)
		if err != nil {
			return 0, nil, err
		}
		items = append(items, s.networkJSON(n))
		pks = append(pks, n.pk)
	}
	return http.StatusOK, makeList(items, pks, p), rows.Err()
}

func (s *Server) createNetwork(r *http.Request, c *caller) (int, any, error) {
	if !c.serverScoped() {
		return 0, nil, errForbidden
	}
	var req struct {
		Name   string `json:"name"`
		Policy string `json:"policy"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	if !dnsLabel.MatchString(req.Name) {
		v.add("name", "must be a lowercase DNS label")
	} else if req.Name == reservedNetworkName {
		v.add("name", "%q is reserved for tag names (<tag>.tag.<suffix>, M5)", req.Name)
	}
	switch req.Policy {
	case "":
		req.Policy = policy.Open // P1: open by default (M1 behaviour)
	case policy.Open, policy.Grants:
	default:
		v.add("policy", "must be open or grants")
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	n := &networkRow{ID: newID("net"), Name: req.Name, Policy: req.Policy, createdAt: ms(s.now()),
		keyRotation:    sql.NullInt64{Int64: defaultKeyRotation.Milliseconds(), Valid: true},
		humanKeyExpiry: sql.NullInt64{Int64: defaultHumanKeyExpiry.Milliseconds(), Valid: true}, autoUpdate: autoUpdateNotify, dnsEnabled: true}
	err := s.tx(r.Context(), func(tx *sql.Tx, ch *txState) error {
		if s.singleNet {
			// One network per server. Writers are serialized (tx1), so
			// two creates cannot both see an empty table.
			var existing string
			err := tx.QueryRowContext(r.Context(), `SELECT name FROM networks ORDER BY created_at LIMIT 1`).Scan(&existing)
			if err == nil {
				return errf(http.StatusConflict, "network_limit", "this server already has a network (%q); relnet runs one network per server", existing)
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		res, err := tx.ExecContext(r.Context(), `INSERT INTO networks
			(id, name, policy, created_at, key_rotation_ms, key_expiry_ms, human_key_expiry_ms) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT DO NOTHING`,
			n.ID, n.Name, n.Policy, n.createdAt, n.keyRotation, n.keyExpiry, n.humanKeyExpiry)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			return errf(http.StatusConflict, "conflict", "a network named %q already exists", req.Name)
		}
		ch.emit(&n.ID, EventNetworkCreated, s.networkJSON(n))
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, s.networkJSON(n), nil
}

func (s *Server) getNetwork(r *http.Request, c *caller) (int, any, error) {
	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, s.networkJSON(n), nil
}

func (s *Server) deleteNetwork(r *http.Request, c *caller) (int, any, error) {
	if !c.serverScoped() {
		return 0, nil, errForbidden
	}
	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	// Only network.deleted is emitted: its nodes, keys, grants and webhooks
	// go with it (ON DELETE CASCADE) without events of their own. Its nodes'
	// keys are noted first so their relay connections are closed.
	err = s.tx(r.Context(), func(tx *sql.Tx, ch *txState) error {
		ch.emit(&n.ID, EventNetworkDeleted, s.networkJSON(n)) // before the row goes
		ch.bump(n.pk)                                         // wakes pending polls: they re-check and get 401
		rows, err := tx.QueryContext(r.Context(), `SELECT public_key FROM nodes WHERE network_pk = ?`, n.pk)
		if err != nil {
			return err
		}
		for rows.Next() {
			var pub string
			if err := rows.Scan(&pub); err != nil {
				rows.Close()
				return err
			}
			ch.noteRemoved(pub)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		_, err = tx.ExecContext(r.Context(), `DELETE FROM networks WHERE pk = ?`, n.pk)
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

// ---- API tokens ----

type apiTokenJSON struct {
	ID          string     `json:"id"`
	NetworkID   *string    `json:"network_id"`
	Description string     `json:"description"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	// M4: the SSO user it was issued to (relnet login), and the last
	// rotation.
	UserID    *string    `json:"user_id"`
	RotatedAt *time.Time `json:"rotated_at"`
	Token     string     `json:"token,omitempty"`
	// CreatedBy is user:<email> or token:<id>; null if unknown.
	CreatedBy *string `json:"created_by"`
	// Subject is agent:<name> for an agent token (agent_token.go), else null.
	Subject *string `json:"subject"`
}

const apiTokenCols = `t.pk, t.id, net.id, t.description, t.created_at, t.expires_at, t.last_used_at, u.id, t.rotated_at, t.created_by, t.subject
	FROM api_tokens t LEFT JOIN networks net ON net.pk = t.network_pk LEFT JOIN users u ON u.pk = t.user_pk`

func scanAPIToken(sc interface{ Scan(...any) error }) (int64, apiTokenJSON, error) {
	var (
		pk                         int64
		t                          apiTokenJSON
		network, user, by, subject sql.NullString
		created                    int64
		expires, lastUsed, rotated sql.NullInt64
	)
	err := sc.Scan(&pk, &t.ID, &network, &t.Description, &created, &expires, &lastUsed, &user, &rotated, &by, &subject)
	t.NetworkID, t.CreatedAt, t.ExpiresAt, t.LastUsedAt = optString(network), fromMS(created), optTime(expires), optTime(lastUsed)
	t.UserID, t.RotatedAt, t.CreatedBy = optString(user), optTime(rotated), optString(by)
	t.Subject = optString(subject)
	return pk, t, err
}

func (s *Server) listAPITokens(r *http.Request, c *caller) (int, any, error) {
	p, err := parsePage(r)
	if err != nil {
		return 0, nil, err
	}
	q := `SELECT ` + apiTokenCols + ` WHERE t.pk > ?`
	args := []any{p.after}
	if c.tokenNetwork != nil {
		q += ` AND t.network_pk = ?`
		args = append(args, *c.tokenNetwork)
	}
	rows, err := s.db.QueryContext(r.Context(), q+` ORDER BY t.pk LIMIT ?`, append(args, p.limit+1)...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	var (
		items []apiTokenJSON
		pks   []int64
	)
	for rows.Next() {
		pk, t, err := scanAPIToken(rows)
		if err != nil {
			return 0, nil, err
		}
		items, pks = append(items, t), append(pks, pk)
	}
	return http.StatusOK, makeList(items, pks, p), rows.Err()
}

func (s *Server) createAPIToken(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Network     string `json:"network"`
		Description string `json:"description"`
		TTL         string `json:"ttl"`
		// Subject makes it an agent token (agent_token.go).
		Subject string `json:"subject"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	if len(req.Description) > 200 {
		v.add("description", "at most 200 characters")
	}
	if req.Subject != "" {
		if !validAgentSubject(req.Subject) {
			v.add("subject", "must be agent:<name>, e.g. agent:deploy-bot")
		}
		if req.Network == "" {
			v.add("network", "an agent token belongs to one network")
		}
	}
	var expires *time.Time
	if req.TTL != "" {
		d, err := parseTTL(req.TTL)
		if err != nil {
			v.add("ttl", "%v", err)
		} else {
			t := s.now().Add(d)
			expires = &t
		}
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	var networkPK sql.NullInt64
	author := c.aclAuthor()
	out := apiTokenJSON{ID: newID("tok"), CreatedBy: &author, Description: req.Description, CreatedAt: fromMS(ms(s.now())), ExpiresAt: expires}
	if req.Network == "" {
		if !c.serverScoped() {
			return 0, nil, errForbidden
		}
	} else {
		n, err := s.resolveNetwork(r.Context(), s.db, req.Network, c)
		if err != nil {
			return 0, nil, err
		}
		networkPK = sql.NullInt64{Int64: n.pk, Valid: true}
		out.NetworkID = &n.ID
	}
	if req.Subject != "" {
		out.Subject = &req.Subject
	}
	secret, hash := newSecret(tokenPrefix(req.Subject))
	err := s.tx(r.Context(), func(tx *sql.Tx, ch *txState) error {
		if _, err := tx.ExecContext(r.Context(),
			`INSERT INTO api_tokens (id, network_pk, description, hash, created_at, expires_at, created_by, subject) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			out.ID, networkPK, out.Description, hash, ms(out.CreatedAt), nullMS(expires), author, out.Subject); err != nil {
			return err
		}
		ch.emit(out.NetworkID, EventAPITokenCreated, out) // M6 (Q16); no secret yet
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	out.Token = secret
	return http.StatusCreated, out, nil
}

func (s *Server) deleteAPIToken(r *http.Request, c *caller) (int, any, error) {
	q := `SELECT ` + apiTokenCols + ` WHERE t.id = ?`
	args := []any{r.PathValue("id")}
	if c.tokenNetwork != nil {
		q += ` AND t.network_pk = ?`
		args = append(args, *c.tokenNetwork)
	}
	err := s.tx(r.Context(), func(tx *sql.Tx, ch *txState) error {
		pk, tok, err := scanAPIToken(tx.QueryRowContext(r.Context(), q, args...))
		if errors.Is(err, sql.ErrNoRows) {
			return notFound("api token")
		}
		if err != nil {
			return err
		}
		// Nobody approves a request of an agent token that is gone.
		if err := s.cancelRequestsOf(r.Context(), tx, ch, "requester_token_pk", pk, c.aclAuthor()); err != nil {
			return err
		}
		// Nor does what it got outlive it: a join key it claimed may be unused.
		if err := s.revokeGrantsOf(r.Context(), tx, ch, pk); err != nil {
			return err
		}
		if _, err := tx.ExecContext(r.Context(), `DELETE FROM api_tokens WHERE pk = ?`, pk); err != nil {
			return err
		}
		ch.emit(tok.NetworkID, EventAPITokenRevoked, tok) // M6 (Q16)
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}
