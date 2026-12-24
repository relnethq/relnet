package control

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// Auth key rotation (M6, stream K, Q15). Signature frozen by the assertion
// in server.go; the body is K's.

const (
	// defaultAuthKeyGrace: without grace the old key stops at once (fails
	// closed; TestM6Red_K_RotateKeepsConfig). The openapi text says 1h.
	defaultAuthKeyGrace time.Duration = 0
	maxAuthKeyTTL                     = 90 * 24 * time.Hour
)

// authKeyRotatedJSON is the data of auth_key.rotated (never the secret).
type authKeyRotatedJSON struct {
	Old authKeyJSON `json:"old"`
	New authKeyJSON `json:"new"`
}

// parseGrace is parseTTL that also takes a zero duration ("0", "0s",
// "0m"…): grace 0 = the old key stops working at once.
func parseGrace(s string) (time.Duration, error) {
	if s != "" && s[0] == '0' && strings.Trim(s, "0smhd") == "" {
		return 0, nil
	}
	return parseTTL(s)
}

// rotateAuthKey is POST /v1/networks/{network}/auth-keys/{id}/rotate
// (AuthKeyRotate → 201 AuthKeyCreated): a new key with the old one's
// configuration; the old one expires at now+grace; auth_key.rotated.
//
// Only an active key that has not been rotated yet rotates (409 conflict
// otherwise): a second rotate of the same key during its grace would
// leave two live successors. Retries are safe with Idempotency-Key.
func (s *Server) rotateAuthKey(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Grace string `json:"grace"`
		TTL   string `json:"ttl"`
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
	var v validation
	grace := defaultAuthKeyGrace
	if req.Grace != "" {
		if d, err := parseGrace(req.Grace); err != nil {
			v.add("grace", "%v", err)
		} else if d > maxAuthKeyTTL {
			v.add("grace", "at most 90d")
		} else {
			grace = d
		}
	}
	var ttl time.Duration // 0 = the old key's validity
	if req.TTL != "" {
		if d, err := parseTTL(req.TTL); err != nil {
			v.add("ttl", "%v", err)
		} else if d > maxAuthKeyTTL {
			v.add("ttl", "at most 90d")
		} else {
			ttl = d
		}
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}

	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	var (
		out    authKeyJSON
		secret string
	)
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		old, err := scanAuthKey(tx.QueryRowContext(ctx,
			`SELECT `+authKeyCols+` WHERE k.network_pk = ? AND k.id = ? AND k.access_pk IS NULL`, n.pk, r.PathValue("id")))
		if errors.Is(err, sql.ErrNoRows) {
			return notFound("auth key")
		}
		if err != nil {
			return err
		}
		// A personal key's machine belongs to its owner: with the new
		// secret, whoever rotates it could add one in their name.
		if !c.isAdmin() {
			var owner sql.NullInt64
			if err := tx.QueryRowContext(ctx, `SELECT owner_user_pk FROM auth_keys WHERE pk = ?`, old.pk).Scan(&owner); err != nil {
				return err
			}
			if owner.Valid && owner.Int64 != c.user.pk {
				return errForbidden
			}
		}
		now := fromMS(ms(s.now()))
		if st := old.status(now); st != "active" {
			return errf(http.StatusConflict, "conflict", "auth key %s is %s: only active keys rotate", old.ID, st)
		}
		var succ int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM auth_keys WHERE rotated_from = ?`, old.ID).Scan(&succ); err != nil {
			return err
		}
		if succ > 0 {
			return errf(http.StatusConflict, "conflict", "auth key %s was already rotated: rotate its successor", old.ID)
		}

		validity := ttl
		if validity == 0 {
			validity = min(old.ExpiresAt.Sub(old.CreatedAt), maxAuthKeyTTL)
			if validity <= 0 {
				validity = time.Hour
			}
		}
		nk := &authKeyRow{
			ID: newID("ak"), networkPK: n.pk, networkID: n.ID, Description: old.Description,
			Reusable: old.Reusable, Ephemeral: old.Ephemeral, Tags: old.Tags, nodeTTL: old.nodeTTL,
			CreatedAt: now, ExpiresAt: now.Add(validity),
		}
		author := c.aclAuthor() // M7: created_by = whoever rotates
		nk.CreatedBy = &author
		if nk.Tags == nil {
			nk.Tags = []string{}
		}
		var hash []byte
		secret, hash = newSecret("rla")
		tagsJSON, _ := json.Marshal(nk.Tags)
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_keys
			(id, network_pk, description, hash, reusable, ephemeral, tags, node_ttl_ms, created_at, expires_at, rotated_from, created_by,
			 owner_user_pk)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT owner_user_pk FROM auth_keys WHERE pk = ?))`,
			nk.ID, n.pk, nk.Description, hash, nk.Reusable, nk.Ephemeral, string(tagsJSON), nk.nodeTTL,
			ms(now), ms(nk.ExpiresAt), old.ID, author, old.pk); err != nil { // a personal key stays its owner's
			return err
		}
		// The grace only shortens the old key's life, never extends it.
		if until := now.Add(grace); until.Before(old.ExpiresAt) {
			if _, err := tx.ExecContext(ctx, `UPDATE auth_keys SET expires_at = ? WHERE pk = ?`, ms(until), old.pk); err != nil {
				return err
			}
			old.ExpiresAt = until
		}
		out = nk.json(now)
		ch.emit(&n.ID, EventAuthKeyRotated, authKeyRotatedJSON{Old: old.json(now), New: out}) // without the key
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	out.Key = secret
	return http.StatusCreated, out, nil
}
