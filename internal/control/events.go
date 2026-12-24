package control

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// eventJSON is an Event of the API (and the body of a webhook delivery).
type eventJSON struct {
	ID        string          `json:"id"`
	Seq       int64           `json:"seq"`
	Type      string          `json:"type"`
	NetworkID *string         `json:"network_id"`
	CreatedAt time.Time       `json:"created_at"`
	Data      json.RawMessage `json:"data"`
}

const eventCols = `seq, id, type, network_id, created_at, data FROM events`

func scanEvent(sc interface{ Scan(...any) error }) (*eventJSON, error) {
	var (
		e       eventJSON
		network sql.NullString
		created int64
		data    string
	)
	if err := sc.Scan(&e.Seq, &e.ID, &e.Type, &network, &created, &data); err != nil {
		return nil, err
	}
	e.NetworkID = optString(network)
	e.CreatedAt = fromMS(created)
	e.Data = json.RawMessage(data)
	return &e, nil
}

// Event cursors are opaque to clients; inside they are the seq of the last
// event returned (0 = before the first one).
func encodeEventCursor(seq int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(seq, 10)))
}

func decodeEventCursor(s string) (int64, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return 0, false
	}
	seq, err := strconv.ParseInt(string(b), 10, 64)
	return seq, err == nil && seq >= 0
}

func validEventType(t string) bool { return slices.Contains(EventTypes, t) }

type eventList struct {
	Data       []*eventJSON `json:"data"`
	NextCursor string       `json:"next_cursor"`
}

// listEvents is GET /v1/events: the outbox, oldest first, long-polled via
// s.evNotify. A network-scoped token only ever sees its own network's events
// (never server-level ones). The wake channel is taken before each read and
// no connection is held while waiting.
func (s *Server) listEvents(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	q := r.URL.Query()

	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			return 0, nil, errf(http.StatusBadRequest, "invalid_request", "limit must be between 1 and 200")
		}
		limit = n
	}
	var after int64
	if v := q.Get("cursor"); v != "" {
		seq, ok := decodeEventCursor(v)
		if !ok {
			return 0, nil, errf(http.StatusBadRequest, "invalid_request", "invalid cursor")
		}
		after = seq
	}
	var wait time.Duration
	if v := q.Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 60 {
			return 0, nil, errf(http.StatusBadRequest, "invalid_request", "wait must be between 0 and 60 seconds")
		}
		wait = time.Duration(n) * time.Second
	}
	var types []string
	if v := q.Get("type"); v != "" {
		for _, t := range strings.Split(v, ",") {
			t = strings.TrimSpace(t)
			if !validEventType(t) {
				return 0, nil, errf(http.StatusBadRequest, "invalid_request", "unknown event type %q", t)
			}
			types = append(types, t)
		}
	}

	// Scope: an explicit network (resolved within the token's scope), else
	// the token's own network, else everything.
	where := []string{`seq > ?`}
	args := []any{0} // placeholder for the cursor, set on every read
	key := evAny
	switch ref := q.Get("network"); {
	case ref != "":
		n, err := s.resolveNetwork(ctx, s.db, ref, c)
		if err != nil {
			return 0, nil, err
		}
		where, args, key = append(where, `network_id = ?`), append(args, n.ID), n.pk
	case c.tokenNetwork != nil:
		var id string
		if err := s.db.QueryRowContext(ctx, `SELECT id FROM networks WHERE pk = ?`, *c.tokenNetwork).Scan(&id); err != nil {
			return 0, nil, err
		}
		where, args, key = append(where, `network_id = ?`), append(args, id), *c.tokenNetwork
	}
	if len(types) > 0 {
		where = append(where, `type IN (?`+strings.Repeat(`, ?`, len(types)-1)+`)`)
		for _, t := range types {
			args = append(args, t)
		}
	}
	query := `SELECT ` + eventCols + ` WHERE ` + strings.Join(where, ` AND `) + ` ORDER BY seq LIMIT ?`
	args = append(args, limit)

	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		woken := s.evNotify.wait(key)
		args[0] = after
		out, err := s.readEvents(ctx, query, args)
		if err != nil {
			return 0, nil, err
		}
		if len(out) > 0 || wait == 0 {
			next := after
			if len(out) > 0 {
				next = out[len(out)-1].Seq
			}
			return http.StatusOK, eventList{Data: out, NextCursor: encodeEventCursor(next)}, nil
		}
		select {
		case <-woken:
			// The credential may have lost its access while it waited.
			if c, err := s.tokenCaller(r); err != nil {
				return 0, nil, err
			} else if !c.can(permActivityRead) {
				return 0, nil, errForbidden
			}
		case <-timer.C:
			wait = 0
		case <-ctx.Done(): // client gone
			return http.StatusOK, eventList{Data: []*eventJSON{}, NextCursor: encodeEventCursor(after)}, nil
		}
	}
}

func (s *Server) readEvents(ctx context.Context, query string, args []any) ([]*eventJSON, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*eventJSON{}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// pruneEvents deletes events older than s.eventRetention. Called by Sweep.
func (s *Server) pruneEvents(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE created_at < ?`, ms(s.now().Add(-s.eventRetention)))
	return err
}
