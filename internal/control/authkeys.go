package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

type authKeyRow struct {
	pk          int64
	ID          string
	networkPK   int64
	networkID   string
	accessPK    sql.NullInt64
	Description string
	Reusable    bool
	Ephemeral   bool
	Tags        []string
	nodeTTL     sql.NullInt64 // ms
	Uses        int
	CreatedAt   time.Time
	ExpiresAt   time.Time
	RevokedAt   *time.Time
	LastUsedAt  *time.Time // last registration with it
	// M7: who created it (c.aclAuthor(): user:<email> | token:<id>; nil
	// = before M7). Rotating a key: whoever rotates.
	CreatedBy *string
}

type authKeyJSON struct {
	ID          string     `json:"id"`
	NetworkID   string     `json:"network_id"`
	Description string     `json:"description"`
	Reusable    bool       `json:"reusable"`
	Ephemeral   bool       `json:"ephemeral"`
	Tags        []string   `json:"tags"`
	NodeTTL     *string    `json:"node_ttl"`
	Uses        int        `json:"uses"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	// 0.11.0: last registration with it; null = never (or before this field).
	LastUsedAt *time.Time `json:"last_used_at"`
	// M7: user:<email> | token:<id> of the credential that created it
	// (null = created before M7).
	CreatedBy *string `json:"created_by"`
	Key       string  `json:"key,omitempty"`
}

const authKeyCols = `k.pk, k.id, k.network_pk, net.id, k.access_pk, k.description, k.reusable, k.ephemeral,
	k.tags, k.node_ttl_ms, k.uses, k.created_at, k.expires_at, k.revoked_at, k.created_by, k.last_used_at
	FROM auth_keys k JOIN networks net ON net.pk = k.network_pk`

func scanAuthKey(sc interface{ Scan(...any) error }) (*authKeyRow, error) {
	var (
		k                authKeyRow
		tags             string
		created, expires int64
		revoked, used    sql.NullInt64
		createdBy        sql.NullString
	)
	err := sc.Scan(&k.pk, &k.ID, &k.networkPK, &k.networkID, &k.accessPK, &k.Description, &k.Reusable, &k.Ephemeral,
		&tags, &k.nodeTTL, &k.Uses, &created, &expires, &revoked, &createdBy, &used)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(tags), &k.Tags); err != nil {
		return nil, err
	}
	k.CreatedAt, k.ExpiresAt, k.RevokedAt = fromMS(created), fromMS(expires), optTime(revoked)
	k.CreatedBy, k.LastUsedAt = optString(createdBy), optTime(used)
	return &k, nil
}

func (s *Server) authKeyByHash(ctx context.Context, q querier, hash []byte) (*authKeyRow, error) {
	return scanAuthKey(q.QueryRowContext(ctx, `SELECT `+authKeyCols+` WHERE k.hash = ?`, hash))
}

func (k *authKeyRow) status(now time.Time) string {
	switch {
	case k.RevokedAt != nil:
		return "revoked"
	case !k.ExpiresAt.After(now):
		return "expired"
	case !k.Reusable && k.Uses > 0:
		return "used"
	}
	return "active"
}

func (k *authKeyRow) json(now time.Time) authKeyJSON {
	out := authKeyJSON{
		ID: k.ID, NetworkID: k.networkID, Description: k.Description, Reusable: k.Reusable,
		Ephemeral: k.Ephemeral, Tags: k.Tags, Uses: k.Uses, Status: k.status(now),
		CreatedAt: k.CreatedAt, ExpiresAt: k.ExpiresAt, RevokedAt: k.RevokedAt, CreatedBy: k.CreatedBy, LastUsedAt: k.LastUsedAt,
	}
	if out.Tags == nil {
		out.Tags = []string{}
	}
	if k.nodeTTL.Valid {
		t := formatTTL(time.Duration(k.nodeTTL.Int64) * time.Millisecond)
		out.NodeTTL = &t
	}
	return out
}

func (s *Server) listAuthKeys(r *http.Request, c *caller) (int, any, error) {
	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	p, err := parsePage(r)
	if err != nil {
		return 0, nil, err
	}
	rows, err := s.db.QueryContext(r.Context(),
		`SELECT `+authKeyCols+` WHERE k.network_pk = ? AND k.access_pk IS NULL AND k.pk > ? ORDER BY k.pk LIMIT ?`,
		n.pk, p.after, p.limit+1)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	var (
		items []authKeyJSON
		pks   []int64
		now   = s.now()
	)
	for rows.Next() {
		k, err := scanAuthKey(rows)
		if err != nil {
			return 0, nil, err
		}
		items, pks = append(items, k.json(now)), append(pks, k.pk)
	}
	return http.StatusOK, makeList(items, pks, p), rows.Err()
}

func (s *Server) createAuthKey(r *http.Request, c *caller) (int, any, error) {
	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	var req struct {
		Description string   `json:"description"`
		Reusable    bool     `json:"reusable"`
		Ephemeral   bool     `json:"ephemeral"`
		Tags        []string `json:"tags"`
		TTL         string   `json:"ttl"`
		NodeTTL     string   `json:"node_ttl"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	if len(req.Description) > 200 {
		v.add("description", "at most 200 characters")
	}
	if len(req.Tags) > 32 {
		v.add("tags", "at most 32 tags")
	}
	tags := []string{}
	seen := map[string]bool{}
	for _, t := range req.Tags {
		if !dnsLabel.MatchString(t) {
			v.add("tags", "%q is not a lowercase DNS label", t)
		} else if !seen[t] {
			seen[t] = true
			tags = append(tags, t)
		}
	}
	ttl := time.Hour
	if req.TTL != "" {
		if ttl, err = parseTTL(req.TTL); err != nil {
			v.add("ttl", "%v", err)
		} else if ttl > 90*24*time.Hour {
			v.add("ttl", "at most 90d")
		}
	}
	var nodeTTL sql.NullInt64
	if req.NodeTTL != "" {
		if d, err := parseTTL(req.NodeTTL); err != nil {
			v.add("node_ttl", "%v", err)
		} else {
			nodeTTL = sql.NullInt64{Int64: d.Milliseconds(), Valid: true}
		}
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}

	now := fromMS(ms(s.now()))
	k := &authKeyRow{
		ID: newID("ak"), networkPK: n.pk, networkID: n.ID, Description: req.Description,
		Reusable: req.Reusable, Ephemeral: req.Ephemeral, Tags: tags, nodeTTL: nodeTTL,
		CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	author := c.aclAuthor() // M7: auth_keys.created_by
	k.CreatedBy = &author
	secret, hash := newSecret("rla")
	tagsJSON, _ := json.Marshal(tags)
	err = s.tx(r.Context(), func(tx *sql.Tx, ch *txState) error {
		_, err := tx.ExecContext(r.Context(), `INSERT INTO auth_keys
			(id, network_pk, description, hash, reusable, ephemeral, tags, node_ttl_ms, created_at, expires_at, created_by)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			k.ID, n.pk, k.Description, hash, k.Reusable, k.Ephemeral, string(tagsJSON), nodeTTL, ms(now), ms(k.ExpiresAt), author)
		if err != nil {
			return err
		}
		ch.emit(&n.ID, EventAuthKeyCreated, k.json(now)) // without the key
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	out := k.json(now)
	out.Key = secret
	return http.StatusCreated, out, nil
}

func (s *Server) pathAuthKey(r *http.Request, c *caller) (*authKeyRow, error) {
	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return nil, err
	}
	k, err := scanAuthKey(s.db.QueryRowContext(r.Context(),
		`SELECT `+authKeyCols+` WHERE k.network_pk = ? AND k.id = ? AND k.access_pk IS NULL`, n.pk, r.PathValue("id")))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFound("auth key")
	}
	return k, err
}

func (s *Server) getAuthKey(r *http.Request, c *caller) (int, any, error) {
	k, err := s.pathAuthKey(r, c)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, k.json(s.now()), nil
}

func (s *Server) revokeAuthKey(r *http.Request, c *caller) (int, any, error) {
	k, err := s.pathAuthKey(r, c)
	if err != nil {
		return 0, nil, err
	}
	now := fromMS(ms(s.now()))
	err = s.tx(r.Context(), func(tx *sql.Tx, ch *txState) error {
		res, err := tx.ExecContext(r.Context(), `UPDATE auth_keys SET revoked_at = ? WHERE pk = ? AND revoked_at IS NULL`,
			ms(now), k.pk)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			k.RevokedAt = &now
			ch.emit(&k.networkID, EventAuthKeyRevoked, k.json(now))
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}
