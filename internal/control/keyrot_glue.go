package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Key rotation and key expiry (stream K, PROTOCOL-M4
// "Rotation"). Signatures frozen in server.go; bodies are K's.

const (
	// prevKeyOverlap is how long the previous node key works after a
	// rotation if the new one is never used (a lost response).
	prevKeyOverlap = 24 * time.Hour
	// prevKeyCommitted is how long it still works once the new one was
	// used: requests in flight signed with the old key.
	prevKeyCommitted = 5 * time.Minute
	// rotationJitter spreads the cadence of a network's nodes: each one
	// rotates up to this much after its due time (fixed per node).
	rotationJitter = 10 * time.Minute
	// API token grace periods (Q30).
	defaultTokenGrace = time.Hour
	maxTokenGrace     = 7 * 24 * time.Hour
	// reuseEventEvery is the least time between two node.key_reuse_detected
	// events for the same retired key (a stolen key used in a loop must not
	// flood the event log and the webhooks).
	reuseEventEvery = time.Minute
)

// Kinds of retired keys (retired_keys.kind).
const (
	retiredNodeKey = "node_key"
	retiredWG      = "wg"
)

// keyRotState is stream K's runtime state (initKeyRot).
type keyRotState struct {
	mu        sync.Mutex
	lastReuse map[string]time.Time // retired key hash → last reuse event
}

func (s *Server) initKeyRot() { s.keyrot = &keyRotState{lastReuse: map[string]time.Time{}} }

// reuseDue reports whether a reuse event for hash may be emitted at now,
// and records it.
func (k *keyRotState) reuseDue(hash []byte, now time.Time) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	h := string(hash)
	if last, ok := k.lastReuse[h]; ok && now.Sub(last) < reuseEventEvery {
		return false
	}
	for x, t := range k.lastReuse { // keep it small
		if now.Sub(t) >= reuseEventEvery {
			delete(k.lastReuse, x)
		}
	}
	k.lastReuse[h] = now
	return true
}

// wgKeyHash is retired_keys.hash of a WireGuard public key retired in
// network netPK. The network is part of the hash: the same machine may be
// in several networks and the column is the table's primary key.
func wgKeyHash(netPK int64, pub string) []byte {
	h := sha256.New()
	h.Write([]byte("wg\x00"))
	_ = binary.Write(h, binary.BigEndian, netPK)
	h.Write([]byte(pub))
	return h.Sum(nil)
}

// rotationOffset is node id's fixed share of rotationJitter.
func rotationOffset(id string) time.Duration {
	h := sha256.Sum256([]byte("rotate\x00" + id))
	return time.Duration(binary.BigEndian.Uint64(h[:8]) % uint64(rotationJitter))
}

// rotationDue reports whether n's cadence asks for a rotation at now.
// Ephemeral nodes never rotate on their own (Q6).
func rotationDue(n *nodeRow, net *networkRow, now time.Time) bool {
	if n.Ephemeral || !net.keyRotation.Valid {
		return false
	}
	base := n.CreatedAt
	if n.KeyRotatedAt != nil {
		base = *n.KeyRotatedAt
	}
	due := base.Add(time.Duration(net.keyRotation.Int64)*time.Millisecond + rotationOffset(n.ID))
	return !now.Before(due)
}

// nodeKeyRotatedJSON is the data of node.key_rotated.
type nodeKeyRotatedJSON struct {
	nodeJSON
	PreviousPublicKey string `json:"previous_public_key"`
}

// nodeKeyReuseJSON is the data of node.key_reuse_detected.
type nodeKeyReuseJSON struct {
	nodeJSON
	Kind     string  `json:"kind"`
	RemoteIP *string `json:"remote_ip"`
}

// selfRotate is POST /v1/self/rotate ({public_key, probe_key?} +
// mandatory Idempotency-Key → {node, node_key}).
//
// The wrapper replays a repeated request (same node, key and body) before
// this runs, with either the current or the previous node key; so here a
// request signed with the previous key is always a new rotation: refused.
func (s *Server) selfRotate(r *http.Request, c *caller) (int, any, error) {
	if r.Header.Get("Idempotency-Key") == "" {
		return 0, nil, errf(http.StatusBadRequest, "invalid_request", "Idempotency-Key is required")
	}
	var req struct {
		PublicKey string  `json:"public_key"`
		ProbeKey  *string `json:"probe_key"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	if c.node.viaPrevKey {
		return 0, nil, errf(http.StatusConflict, "conflict", "only the current node key may start a rotation; the previous one can only repeat the same rotation")
	}
	var v validation
	pub := req.PublicKey
	if b, err := base64.StdEncoding.DecodeString(pub); err != nil || len(b) != 32 {
		v.add("public_key", "must be a base64 WireGuard public key (32 bytes)")
	} else {
		pub = base64.StdEncoding.EncodeToString(b)
		if pub == c.node.PublicKey {
			v.add("public_key", "is the node's current key")
		}
	}
	var probe sql.NullString
	if req.ProbeKey != nil {
		probe = sql.NullString{String: normalizeProbeKey(&v, *req.ProbeKey, pub), Valid: true}
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}

	ctx := r.Context()
	cred := hashSecret(bearer(r))
	var (
		out     *nodeRow
		secret  string
		reused  bool
		netPK   = c.node.networkPK
		oldNode = c.node
	)
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		var (
			oldPub  string
			oldHash []byte
			prev    []byte
		)
		err := tx.QueryRowContext(ctx, `SELECT public_key, key_hash, prev_key_hash FROM nodes WHERE pk = ?`, c.node.pk).
			Scan(&oldPub, &oldHash, &prev)
		if errors.Is(err, sql.ErrNoRows) {
			return errUnauthorized
		}
		if err != nil {
			return err
		}
		if !bytes.Equal(oldHash, cred) {
			// Another rotation committed since this request authenticated.
			return errf(http.StatusConflict, "conflict", "the node's key changed while this request ran; use the current one")
		}
		if retired, err := s.wgRetired(ctx, tx, netPK, pub); err != nil {
			return err
		} else if retired {
			reused = true
			return errf(http.StatusConflict, "key_reused", "this public key was retired by a key rotation in this network")
		}
		var taken int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE network_pk = ? AND public_key = ?`,
			netPK, pub).Scan(&taken); err != nil {
			return err
		}
		if taken > 0 {
			return errf(http.StatusConflict, "conflict", "public_key is already registered in this network")
		}
		net, err := scanNetwork(tx.QueryRowContext(ctx, `SELECT `+networkCols+` WHERE pk = ?`, netPK))
		if err != nil {
			return err
		}
		now := fromMS(ms(s.now()))
		// The old WireGuard key can never come back in this network.
		if _, err := tx.ExecContext(ctx, `INSERT INTO retired_keys (hash, network_pk, node_id, kind, retired_at)
			VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, wgKeyHash(netPK, oldPub), netPK, c.node.ID, retiredWG, ms(now)); err != nil {
			return err
		}
		// A previous rotation still in its overlap ends now: its key is
		// two rotations old.
		if prev != nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO retired_keys (hash, network_pk, node_id, kind, retired_at)
				VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, prev, netPK, c.node.ID, retiredNodeKey, ms(now)); err != nil {
				return err
			}
		}
		var newHash []byte
		secret, newHash = newSecret("rln")
		// Rotating renews the key's expiry.
		keyExpires := nullMS(s.keyExpiresAt(net, now, c.node.ownerUserPK.Valid))
		q := `UPDATE nodes SET public_key = ?, key_hash = ?, prev_key_hash = ?, prev_key_until = ?, key_rotated_at = ?,
			rotate_requested_at = NULL, key_expires_at = ?`
		args := []any{pub, newHash, oldHash, ms(now.Add(prevKeyOverlap)), ms(now), keyExpires}
		if probe.Valid {
			q += `, probe_key = ?`
			args = append(args, probe)
		}
		if _, err := tx.ExecContext(ctx, q+` WHERE pk = ?`, append(args, c.node.pk)...); err != nil {
			return err
		}
		out, err = s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, c.node.pk))
		if err != nil {
			return err
		}
		ch.bump(netPK)
		ch.emit(&out.NetworkID, EventNodeKeyRotated, nodeKeyRotatedJSON{out.nodeJSON, oldPub})
		ch.noteRotated(oldPub)
		ch.noteRekeyed(oldPub, pub) // M8 SP5: the relay keeps the connection
		return nil
	})
	if reused {
		s.emitReuse(context.WithoutCancel(ctx), netPK, wgKeyHash(netPK, pub), oldNode.ID, retiredWG, s.observedIP(r))
	}
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, struct {
		Node    nodeJSON `json:"node"`
		NodeKey string   `json:"node_key"`
	}{out.nodeJSON, secret}, nil
}

// adminNode is the node of an admin route (network + id or name, see
// refNode), read in q.
func (s *Server) adminNode(r *http.Request, q querier, c *caller) (*nodeRow, *networkRow, error) {
	net, err := s.pathNetwork(r, q, c)
	if err != nil {
		return nil, nil, err
	}
	n, err := s.refNode(r, q, net.pk)
	return n, net, err
}

// rotateNode is POST /v1/networks/{network}/nodes/{id}/rotate (202; sets
// rotate_requested_at → NetMap.key.rotate).
func (s *Server) rotateNode(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	var out *nodeRow
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		n, _, err := s.adminNode(r, tx, c)
		if err != nil {
			return err
		}
		out = n
		if n.rotateRequestedAt != nil {
			return nil // already asked: its map says so
		}
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET rotate_requested_at = ? WHERE pk = ?`, ms(s.now()), n.pk); err != nil {
			return err
		}
		ch.bump(n.networkPK)
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusAccepted, out.nodeJSON, nil
}

// renewNode is POST /v1/networks/{network}/nodes/{id}/renew (extends
// key_expires_at).
func (s *Server) renewNode(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	var out *nodeRow
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		n, net, err := s.adminNode(r, tx, c)
		if err != nil {
			return err
		}
		exp := s.keyExpiresAt(net, fromMS(ms(s.now())), n.ownerUserPK.Valid)
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET key_expires_at = ?, key_renewed_at = ? WHERE pk = ?`,
			nullMS(exp), ms(s.now()), n.pk); err != nil {
			return err
		}
		if out, err = s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, n.pk)); err != nil {
			return err
		}
		ch.bump(n.networkPK) // back in the maps if it was expired
		ch.emit(&out.NetworkID, EventNodeUpdated, out.nodeJSON)
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out.nodeJSON, nil
}

// rotateAPIToken is POST /v1/api-tokens/{id}/rotate ({grace?} →
// ApiTokenCreated; the old secret works until the grace ends).
func (s *Server) rotateAPIToken(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Grace string `json:"grace"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err != nil {
		return 0, nil, errf(http.StatusBadRequest, "invalid_request", "cannot read body: %v", err)
	}
	if len(bytes.TrimSpace(body)) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(body))
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, err
		}
	}
	grace := defaultTokenGrace
	if req.Grace != "" {
		var v validation
		d, err := parseTTL(req.Grace)
		switch {
		case err != nil:
			v.add("grace", "%v", err)
		case d > maxTokenGrace:
			v.add("grace", "at most 7d")
		default:
			grace = d
		}
		if err := v.err(); err != nil {
			return 0, nil, err
		}
	}
	ctx := r.Context()
	var out apiTokenJSON
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		var (
			pk      int64
			network sql.NullInt64
			subject sql.NullString
			hash    []byte
		)
		err := tx.QueryRowContext(ctx, `SELECT pk, network_pk, subject, hash FROM api_tokens WHERE id = ?`, r.PathValue("id")).
			Scan(&pk, &network, &subject, &hash)
		if errors.Is(err, sql.ErrNoRows) {
			return notFound("api token")
		}
		if err != nil {
			return err
		}
		// A network token rotates only tokens of its own network.
		if c.tokenNetwork != nil && (!network.Valid || network.Int64 != *c.tokenNetwork) {
			return errForbidden
		}
		now := fromMS(ms(s.now()))
		secret, newHash := newSecret(tokenPrefix(subject.String))
		if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET hash = ?, prev_hash = ?, prev_until = ?, rotated_at = ? WHERE pk = ?`,
			newHash, hash, ms(now.Add(grace)), ms(now), pk); err != nil {
			return err
		}
		if _, out, err = scanAPIToken(tx.QueryRowContext(ctx, `SELECT `+apiTokenCols+` WHERE t.pk = ?`, pk)); err != nil {
			return err
		}
		ch.emit(out.NetworkID, EventAPITokenRotated, out) // no secret yet
		out.Token = secret
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out, nil
}

// keyExpiresAt is the key expiry of a node created (or rotated) at base in
// net: base + key_expiry, or + human_key_expiry for a person's SSO node;
// nil = never.
func (s *Server) keyExpiresAt(net *networkRow, base time.Time, human bool) *time.Time {
	d := net.keyExpiry
	if human {
		d = net.humanKeyExpiry
	}
	if !d.Valid {
		return nil
	}
	t := base.Add(time.Duration(d.Int64) * time.Millisecond)
	return &t
}

// keyExpiryGrace is how long nodes that had no key expiry keep working
// when the network turns it on: old machines do not drop off at once.
const keyExpiryGrace = 7 * 24 * time.Hour

// keyExpiryChanged recomputes key_expires_at of net's nodes after its
// key_expiry or human_key_expiry changed (inside the PATCH transaction):
// max(key_rotated_at | created_at, key_renewed_at) + the expiry of the
// node's kind, so an earlier renew is kept. A node without an expiry until
// now (the expiry is being turned on) gets at least keyExpiryGrace from
// now.
func (s *Server) keyExpiryChanged(ctx context.Context, tx *sql.Tx, net *networkRow) error {
	now := ms(s.now())
	for _, k := range []struct {
		human bool
		d     sql.NullInt64
	}{{false, net.keyExpiry}, {true, net.humanKeyExpiry}} {
		owner := `owner_user_pk IS NULL`
		if k.human {
			owner = `owner_user_pk IS NOT NULL`
		}
		var err error
		if k.d.Valid {
			_, err = tx.ExecContext(ctx, `UPDATE nodes SET key_expires_at = CASE
				WHEN key_expires_at IS NULL THEN `+s.sqlMax(s.sqlMax("coalesce(key_rotated_at, created_at)", "coalesce(key_renewed_at, 0)")+" + ?1", "?2")+`
				ELSE `+s.sqlMax("coalesce(key_rotated_at, created_at)", "coalesce(key_renewed_at, 0)")+` + ?1 END
				WHERE network_pk = ?3 AND `+owner, k.d.Int64, now+keyExpiryGrace.Milliseconds(), net.pk)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE nodes SET key_expires_at = NULL WHERE network_pk = ? AND `+owner, net.pk)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// keyRetired reports whether the WireGuard public key pub (base64) was
// retired by a rotation in network netPK (register/rotate → 409 key_reused).
// A hit is reported (node.key_reuse_detected, kind wg) once the caller's
// transaction is over: the caller fails, so its own events roll back.
func (s *Server) keyRetired(ctx context.Context, q querier, netPK int64, pub string) (bool, error) {
	retired, err := s.wgRetired(ctx, q, netPK, pub)
	if retired {
		var nodeID string
		_ = q.QueryRowContext(ctx, `SELECT node_id FROM retired_keys WHERE hash = ?`, wgKeyHash(netPK, pub)).Scan(&nodeID)
		// The caller holds the only connection until it rolls back.
		go s.emitReuse(context.WithoutCancel(ctx), netPK, wgKeyHash(netPK, pub), nodeID, retiredWG, "")
	}
	return retired, err
}

// wgRetired is keyRetired without the report.
func (s *Server) wgRetired(ctx context.Context, q querier, netPK int64, pub string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM retired_keys WHERE hash = ? AND network_pk = ? AND kind = ?`,
		wgKeyHash(netPK, pub), netPK, retiredWG).Scan(&n)
	return n > 0, err
}

// keyRotCommit is called when n authenticates with its current key while
// its previous one is still in its overlap: it shortens prev_key_until to
// at most now+5m. In s.tx: on PostgreSQL a concurrent write to the same
// node (its last_seen_at, a PATCH) makes it lose a serialization conflict,
// which must be retried, not answered as a 500. If the node rotated again
// meanwhile (another public key) there is nothing to shorten: its overlap
// is the new rotation's.
func (s *Server) keyRotCommit(ctx context.Context, n *nodeRow) error {
	until := s.now().Add(prevKeyCommitted)
	if n.prevKeyUntil == nil || !n.prevKeyUntil.After(until) {
		return nil
	}
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		_, err := tx.ExecContext(ctx, `UPDATE nodes SET prev_key_until = ? WHERE pk = ? AND public_key = ? AND prev_key_until > ?`,
			ms(until), n.pk, n.PublicKey, ms(until))
		return err
	})
	if err == nil {
		n.prevKeyUntil = &until
	}
	return err
}

// retireEndedPrevKey moves hash to retired_keys if it is a node's previous
// key whose overlap ended (what sweepKeys does for all of them), so its use
// is a reuse at once (PROTOCOL-M4 3, step 6).
func (s *Server) retireEndedPrevKey(ctx context.Context, hash []byte, now time.Time) error {
	// Read first: unknown keys (the common 401) never take the write lock.
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE prev_key_hash = ?`, hash).Scan(&n); err != nil || n == 0 {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO retired_keys (hash, network_pk, node_id, kind, retired_at)
			SELECT prev_key_hash, network_pk, id, ?, ? FROM nodes WHERE prev_key_hash = ? AND prev_key_until <= ?
			ON CONFLICT DO NOTHING`,
			retiredNodeKey, ms(now), hash, ms(now))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		_, err = tx.ExecContext(ctx, `UPDATE nodes SET prev_key_hash = NULL, prev_key_until = NULL
			WHERE prev_key_hash = ? AND prev_key_until <= ?`, hash, ms(now))
		return err
	})
}

// keyRotReuse handles a request signed with the retired node key whose
// hash is hash: emits node.key_reuse_detected (with the request's
// observed IP). nodeFromBearer then answers 401 key_reused.
func (s *Server) keyRotReuse(r *http.Request, hash []byte) error {
	var (
		netPK  int64
		nodeID string
	)
	err := s.db.QueryRowContext(r.Context(), `SELECT network_pk, node_id FROM retired_keys WHERE hash = ? AND kind = ?`,
		hash, retiredNodeKey).Scan(&netPK, &nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	s.emitReuse(r.Context(), netPK, hash, nodeID, retiredNodeKey, s.observedIP(r))
	return nil
}

// emitReuse emits node.key_reuse_detected for node nodeID of network netPK
// (at most once a minute per retired key hash). A node that no longer
// exists is not reported: the key is just unknown now.
func (s *Server) emitReuse(ctx context.Context, netPK int64, hash []byte, nodeID, kind, remoteIP string) {
	// H5: once a minute per key in the whole cluster (a row in leases);
	// if the database does not answer, this instance's memory decides.
	due, err := s.reuseDueShared(ctx, hash, s.now())
	if err != nil {
		due = s.keyrot.reuseDue(hash, s.now())
	}
	if !due {
		return
	}
	var ip *string
	if remoteIP != "" {
		ip = &remoteIP
	}
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		n, err := s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.network_pk = ? AND n.id = ?`, netPK, nodeID))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		ch.emit(&n.NetworkID, EventNodeKeyReuseDetected, nodeKeyReuseJSON{n.nodeJSON, kind, ip})
		return nil
	})
	if err != nil && ctx.Err() == nil {
		s.log.Printf("key reuse of node %s: %v", nodeID, err)
		return
	}
	s.log.Printf("key reuse: a retired %s of node %s was used (from %s)", kind, nodeID, strconv.Quote(remoteIP))
}

// sweepKeys ends rotation overlaps (prev_key_hash → retired_keys), emits
// node.key_expired for keys that expired, asks nodes whose rotation is due
// to rotate and ends API token grace periods.
func (s *Server) sweepKeys(ctx context.Context) error {
	now := fromMS(ms(s.now()))
	return s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		// 1. Rotation overlaps that ended: the old node key is retired.
		if _, err := tx.ExecContext(ctx, `INSERT INTO retired_keys (hash, network_pk, node_id, kind, retired_at)
			SELECT prev_key_hash, network_pk, id, ?, ? FROM nodes WHERE prev_key_hash IS NOT NULL AND prev_key_until <= ?
			ON CONFLICT DO NOTHING`,
			retiredNodeKey, ms(now), ms(now)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET prev_key_hash = NULL, prev_key_until = NULL
			WHERE prev_key_hash IS NOT NULL AND prev_key_until <= ?`, ms(now)); err != nil {
			return err
		}
		// 2. API token grace periods that ended.
		if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET prev_hash = NULL, prev_until = NULL
			WHERE prev_hash IS NOT NULL AND prev_until <= ?`, ms(now)); err != nil {
			return err
		}
		// 3. Keys that expired and were not reported yet (an event at or
		// after this expiry). Older than the event retention: given up.
		live := s.liveArgs()
		rows, err := tx.QueryContext(ctx, `SELECT `+nodeCols+` WHERE n.key_expires_at IS NOT NULL
			AND n.key_expires_at <= ? AND n.key_expires_at > ? AND `+liveNodes+`
			AND NOT EXISTS (SELECT 1 FROM events e WHERE e.type = ? AND e.network_id = net.id
				AND `+s.sqlJSONField("e.data", "id")+` = n.id AND e.created_at >= n.key_expires_at)`,
			append([]any{ms(now), ms(now.Add(-s.eventRetention))}, append(live, EventNodeKeyExpired)...)...)
		if err != nil {
			return err
		}
		expired, err := s.scanNodes(rows)
		if err != nil {
			return err
		}
		for _, n := range expired {
			ch.bump(n.networkPK)
			ch.emit(&n.NetworkID, EventNodeKeyExpired, n.nodeJSON)
			ch.noteRemoved(n.PublicKey) // its relay connection goes; it cannot come back (403)
		}
		// 4. Cadence: nodes whose rotation is due get rotate_requested_at,
		// and their network's maps are pushed so their agents see it.
		rows, err = tx.QueryContext(ctx, `SELECT `+nodeCols+` WHERE n.rotate_requested_at IS NULL AND n.ephemeral = 0
			AND net.key_rotation_ms IS NOT NULL AND coalesce(n.key_rotated_at, n.created_at) + net.key_rotation_ms <= ?
			AND (n.key_expires_at IS NULL OR n.key_expires_at > ?) AND `+liveNodes,
			append([]any{ms(now), ms(now)}, live...)...)
		if err != nil {
			return err
		}
		due, err := s.scanNodes(rows)
		if err != nil {
			return err
		}
		nets := map[int64]*networkRow{}
		for _, n := range due {
			net := nets[n.networkPK]
			if net == nil {
				if net, err = scanNetwork(tx.QueryRowContext(ctx, `SELECT `+networkCols+` WHERE pk = ?`, n.networkPK)); err != nil {
					return err
				}
				nets[n.networkPK] = net
			}
			if !rotationDue(n, net, now) {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE nodes SET rotate_requested_at = ? WHERE pk = ?`, ms(now), n.pk); err != nil {
				return err
			}
			ch.bump(n.networkPK)
		}
		return nil
	})
}

// scanNodes reads and closes rows of nodeCols.
func (s *Server) scanNodes(rows *sql.Rows) ([]*nodeRow, error) {
	defer rows.Close()
	var out []*nodeRow
	for rows.Next() {
		n, err := s.scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// netmapKey is NetMap.key of self: rotate when an admin asked or the
// network's cadence (with a per-node offset) is due; its key expiry.
func (s *Server) netmapKey(self *nodeRow, net *networkRow) netmapKeyJSON {
	rotate := self.rotateRequestedAt != nil || rotationDue(self, net, s.now())
	return netmapKeyJSON{Rotate: rotate, ExpiresAt: self.KeyExpiresAt}
}
