package control

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// Webhook CRUD under /v1/networks/{network}/webhooks (P24: per network
// only). A network-scoped token manages its own network's webhooks (P25).

type webhookJSON struct {
	ID             string     `json:"id"`
	NetworkID      string     `json:"network_id"`
	URL            string     `json:"url"`
	Description    string     `json:"description"`
	EventTypes     []string   `json:"event_types"`
	Enabled        bool       `json:"enabled"`
	Status         string     `json:"status"`
	LastDeliveryAt *time.Time `json:"last_delivery_at"`
	LastError      *string    `json:"last_error"`
	CreatedAt      time.Time  `json:"created_at"`
}

type webhookCreatedJSON struct {
	webhookJSON
	Secret string `json:"secret"`
}

const webhookCols = `w.pk, w.id, n.id, w.url, w.description, w.event_types, w.enabled, w.status,
	w.last_delivery_at, w.last_error, w.created_at
	FROM webhooks w JOIN networks n ON n.pk = w.network_pk`

func scanWebhook(sc interface{ Scan(...any) error }) (int64, *webhookJSON, error) {
	var (
		pk       int64
		w        webhookJSON
		types    string
		last     sql.NullInt64
		lastErr  sql.NullString
		creation int64
	)
	if err := sc.Scan(&pk, &w.ID, &w.NetworkID, &w.URL, &w.Description, &types, &w.Enabled, &w.Status,
		&last, &lastErr, &creation); err != nil {
		return 0, nil, err
	}
	if err := json.Unmarshal([]byte(types), &w.EventTypes); err != nil {
		return 0, nil, err
	}
	if w.EventTypes == nil {
		w.EventTypes = []string{}
	}
	w.LastDeliveryAt = optTime(last)
	w.LastError = optString(lastErr)
	w.CreatedAt = fromMS(creation)
	return pk, &w, nil
}

func (s *Server) webhookByPK(ctx context.Context, q querier, pk int64) (*webhookJSON, error) {
	_, w, err := scanWebhook(q.QueryRowContext(ctx, `SELECT `+webhookCols+` WHERE w.pk = ?`, pk))
	return w, err
}

// pathWebhook resolves {network}/{id} within the caller's scope.
func (s *Server) pathWebhook(r *http.Request, c *caller) (int64, *webhookJSON, error) {
	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	pk, w, err := scanWebhook(s.db.QueryRowContext(r.Context(), `SELECT `+webhookCols+` WHERE w.network_pk = ? AND w.id = ?`,
		n.pk, r.PathValue("id")))
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, notFound("webhook")
	}
	return pk, w, err
}

func validateEventTypes(v *validation, types []string) {
	for i, t := range types {
		if !validEventType(t) {
			v.add("event_types", "item %d: unknown event type %q", i, t)
		}
	}
}

// newWebhookSecret returns a Standard Webhooks signing secret.
func newWebhookSecret() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return "whsec_" + base64.StdEncoding.EncodeToString(b)
}

func (s *Server) listWebhooks(r *http.Request, c *caller) (int, any, error) {
	p, err := parsePage(r)
	if err != nil {
		return 0, nil, err
	}
	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT `+webhookCols+` WHERE w.network_pk = ? AND w.pk > ? ORDER BY w.pk LIMIT ?`,
		n.pk, p.after, p.limit+1)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	var (
		items []webhookJSON
		pks   []int64
	)
	for rows.Next() {
		pk, w, err := scanWebhook(rows)
		if err != nil {
			return 0, nil, err
		}
		items, pks = append(items, *w), append(pks, pk)
	}
	return http.StatusOK, makeList(items, pks, p), rows.Err()
}

func (s *Server) createWebhook(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	var req struct {
		URL         string   `json:"url"`
		Description string   `json:"description"`
		EventTypes  []string `json:"event_types"`
		Enabled     *bool    `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	var v validation
	if len(req.Description) > 200 {
		v.add("description", "at most 200 characters")
	}
	validateEventTypes(&v, req.EventTypes)
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	if err := s.validateWebhookURL(ctx, req.URL); err != nil { // may resolve DNS: outside the database
		return 0, nil, err
	}
	if req.EventTypes == nil {
		req.EventTypes = []string{}
	}
	enabled := req.Enabled == nil || *req.Enabled
	status := webhookStatusOK
	if !enabled {
		status = webhookStatusOff
	}
	types, _ := json.Marshal(req.EventTypes)
	secret := newWebhookSecret()
	w := webhookJSON{ID: newID("wh"), NetworkID: n.ID, URL: req.URL, Description: req.Description,
		EventTypes: req.EventTypes, Enabled: enabled, Status: status, CreatedAt: fromMS(ms(s.now()))}
	sealed := s.wh.box.seal([]byte(secret), []byte(w.ID))
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		// Deliver only events created after this call.
		_, err := tx.ExecContext(ctx, `INSERT INTO webhooks (id, network_pk, url, description, secret, event_types, enabled, status, cursor_seq, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, (SELECT coalesce(max(seq), 0) FROM events), ?)`,
			w.ID, n.pk, w.URL, w.Description, sealed, string(types), enabled, status, ms(w.CreatedAt))
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	s.webhookCreated()
	return http.StatusCreated, webhookCreatedJSON{w, secret}, nil
}

func (s *Server) getWebhook(r *http.Request, c *caller) (int, any, error) {
	_, w, err := s.pathWebhook(r, c)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, w, nil
}

// updateWebhook is a JSON merge patch. enabled=true on a disabled webhook
// resumes delivery at its cursor (the event that failed) with a fresh 24 h
// failure window; enabled=false stops it.
func (s *Server) updateWebhook(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	var req struct {
		URL         json.RawMessage `json:"url"`
		Description json.RawMessage `json:"description"`
		EventTypes  json.RawMessage `json:"event_types"`
		Enabled     json.RawMessage `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	pk, w, err := s.pathWebhook(r, c)
	if err != nil {
		return 0, nil, err
	}
	isNull := func(m json.RawMessage) bool { return string(m) == "null" }
	var v validation
	var (
		url, desc *string
		types     *[]string
		enabled   *bool
	)
	if req.URL != nil {
		if err := json.Unmarshal(req.URL, &url); err != nil || url == nil {
			v.add("url", "must be a string")
		}
	}
	if req.Description != nil {
		desc = new(string)
		if !isNull(req.Description) {
			if err := json.Unmarshal(req.Description, desc); err != nil {
				v.add("description", "must be a string")
			} else if len(*desc) > 200 {
				v.add("description", "at most 200 characters")
			}
		}
	}
	if req.EventTypes != nil {
		types = &[]string{}
		if !isNull(req.EventTypes) {
			if err := json.Unmarshal(req.EventTypes, types); err != nil {
				v.add("event_types", "must be an array of event types")
			}
			validateEventTypes(&v, *types)
			if *types == nil {
				*types = []string{}
			}
		}
	}
	if req.Enabled != nil {
		if err := json.Unmarshal(req.Enabled, &enabled); err != nil || enabled == nil {
			v.add("enabled", "must be a boolean")
		}
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	if url != nil {
		if err := s.validateWebhookURL(ctx, *url); err != nil { // outside the database
			return 0, nil, err
		}
	}

	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		exec := func(q string, args ...any) error {
			_, err := tx.ExecContext(ctx, q, args...)
			return err
		}
		if url != nil {
			if err := exec(`UPDATE webhooks SET url = ? WHERE pk = ?`, *url, pk); err != nil {
				return err
			}
		}
		if desc != nil {
			if err := exec(`UPDATE webhooks SET description = ? WHERE pk = ?`, *desc, pk); err != nil {
				return err
			}
		}
		if types != nil {
			b, _ := json.Marshal(*types)
			if err := exec(`UPDATE webhooks SET event_types = ? WHERE pk = ?`, string(b), pk); err != nil {
				return err
			}
		}
		switch {
		case enabled == nil:
		case *enabled && !w.Enabled:
			if err := exec(`UPDATE webhooks SET enabled = 1, status = 'active', fail_since = NULL, next_attempt_at = NULL WHERE pk = ?`, pk); err != nil {
				return err
			}
		case !*enabled && w.Enabled:
			if err := exec(`UPDATE webhooks SET enabled = 0, status = 'disabled', fail_since = NULL, next_attempt_at = NULL WHERE pk = ?`, pk); err != nil {
				return err
			}
		}
		w, err = s.webhookByPK(ctx, tx, pk)
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	s.webhookChanged(pk)
	return http.StatusOK, w, nil
}

func (s *Server) deleteWebhook(r *http.Request, c *caller) (int, any, error) {
	pk, _, err := s.pathWebhook(r, c)
	if err != nil {
		return 0, nil, err
	}
	if _, err := s.execRetry(r.Context(), `DELETE FROM webhooks WHERE pk = ?`, pk); err != nil {
		return 0, nil, err
	}
	s.webhookChanged(pk)
	return http.StatusNoContent, nil, nil
}

type webhookDeliveryJSON struct {
	ID         string    `json:"id"`
	EventID    string    `json:"event_id"`
	Attempt    int       `json:"attempt"`
	StatusCode *int      `json:"status_code"`
	Error      *string   `json:"error"`
	DurationMS int64     `json:"duration_ms"`
	CreatedAt  time.Time `json:"created_at"`
}

func (s *Server) listDeliveries(r *http.Request, c *caller) (int, any, error) {
	p, err := parsePage(r)
	if err != nil {
		return 0, nil, err
	}
	whPK, _, err := s.pathWebhook(r, c)
	if err != nil {
		return 0, nil, err
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT pk, id, event_id, attempt, status_code, error, duration_ms, created_at
		FROM webhook_deliveries WHERE webhook_pk = ? AND pk > ? ORDER BY pk LIMIT ?`, whPK, p.after, p.limit+1)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	var (
		items []webhookDeliveryJSON
		pks   []int64
	)
	for rows.Next() {
		var (
			pk      int64
			d       webhookDeliveryJSON
			status  sql.NullInt64
			errText sql.NullString
			created int64
		)
		if err := rows.Scan(&pk, &d.ID, &d.EventID, &d.Attempt, &status, &errText, &d.DurationMS, &created); err != nil {
			return 0, nil, err
		}
		if status.Valid {
			code := int(status.Int64)
			d.StatusCode = &code
		}
		d.Error = optString(errText)
		d.CreatedAt = fromMS(created)
		items, pks = append(items, d), append(pks, pk)
	}
	return http.StatusOK, makeList(items, pks, p), rows.Err()
}

// testWebhook appends a webhook.test event that only this webhook delivers.
func (s *Server) testWebhook(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	_, w, err := s.pathWebhook(r, c)
	if err != nil {
		return 0, nil, err
	}
	var ev *eventJSON
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		ch.emit(&w.NetworkID, EventWebhookTest, map[string]string{"webhook_id": w.ID})
		if ch.err != nil {
			return ch.err
		}
		ev, err = scanEvent(tx.QueryRowContext(ctx, `SELECT `+eventCols+` WHERE seq = ?`, ch.lastSeq))
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusAccepted, ev, nil
}
