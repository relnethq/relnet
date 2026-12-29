package control

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// webhookState is stream D's runtime state, created by initWebhooks from New.
type webhookState struct {
	box    *secretBox   // seals webhook secrets (and idempotency bodies)
	client *http.Client // never follows redirects; SSRF-guarded if configured
	lookup lookupFunc   // DNS for URL validation and the guarded dialer

	cfg    notifier      // per webhook pk: its row changed (patch, delete, test)
	reload chan struct{} // a webhook was created: start its worker

	mu      sync.Mutex
	workers map[int64]bool // webhook pks with a running worker
}

const (
	webhookTimeout    = 10 * time.Second
	webhookGiveUp     = 24 * time.Hour // continuous failure before disabling
	webhookKeep       = 100            // delivery attempts kept per webhook
	webhookStatusOK   = "active"
	webhookStatusFail = "failing"
	webhookStatusOff  = "disabled"
)

// webhookBackoff is the wait before retry n (n = 1 after the first failure).
func webhookBackoff(n int) time.Duration {
	steps := []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute, 30 * time.Minute}
	if n >= 1 && n <= len(steps) {
		return steps[n-1]
	}
	return time.Hour
}

func (s *Server) initWebhooks() {
	wh := &webhookState{
		lookup:  defaultLookup,
		cfg:     newNotifier(),
		reload:  make(chan struct{}, 1),
		workers: map[int64]bool{},
	}
	key := s.secretKey
	if len(key) == 0 {
		// Embedders that set no key get a per-process one: sealed values
		// do not survive a restart. `relnet control` always sets one.
		key = make([]byte, 32)
		_, _ = rand.Read(key)
		s.log.Printf("WARNING: no SecretKey configured; using a temporary key (webhook secrets will not survive a restart)")
	}
	box, err := newSecretBox(key)
	if err != nil {
		panic("control: Config.SecretKey: " + err.Error())
	}
	wh.box = box

	if s.webhookClient != nil {
		c := *s.webhookClient
		wh.client = &c
	} else {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil // a proxy would dial on our behalf, bypassing the guard
		if s.webhookDenyPrivate {
			tr.DialContext = guardedDial(func(ctx context.Context, host string) ([]netip.Addr, error) { return wh.lookup(ctx, host) })
		}
		wh.client = &http.Client{Transport: tr, Timeout: webhookTimeout}
	}
	wh.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.wh = wh
}

// webhookChanged tells the delivery side (on the leader, M5 bus) that
// webhook pk changed.
func (s *Server) webhookChanged(pk int64) {
	s.broadcast(context.Background(), topicWebhook+strconv.FormatInt(pk, 10))
}

// webhookCreated asks runWebhooks (on the leader, M5 bus) to start workers
// for new webhooks.
func (s *Server) webhookCreated() { s.broadcast(context.Background(), topicWebhook+"new") }

// webhookReload is the local side of webhookCreated.
func (s *Server) webhookReload() {
	select {
	case s.wh.reload <- struct{}{}:
	default:
	}
}

// runWebhooks delivers events to webhooks until ctx is done: one worker
// goroutine per webhook, delivering its network's events one at a time in
// seq order. Never performs HTTP while holding the SQLite connection: each
// step reads, releases the connection, sends, then records the outcome.
func (s *Server) runWebhooks(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		rows, err := s.db.QueryContext(ctx, `SELECT pk FROM webhooks`)
		var pks []int64
		if err == nil {
			for rows.Next() {
				var pk int64
				if rows.Scan(&pk) == nil {
					pks = append(pks, pk)
				}
			}
			err = rows.Err()
			rows.Close()
		}
		if err != nil && ctx.Err() == nil {
			s.log.Printf("webhooks: %v", err)
		}
		s.wh.mu.Lock()
		for _, pk := range pks {
			if !s.wh.workers[pk] {
				s.wh.workers[pk] = true
				wg.Go(func() { s.webhookWorker(ctx, pk) })
			}
		}
		s.wh.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-s.wh.reload:
		case <-time.After(time.Minute): // belt and braces
		}
	}
}

// webhookRow is what a worker needs of its webhook.
type webhookRow struct {
	netPK       int64
	netID       string
	netName     string
	id          string
	url         string
	secret      []byte
	types       []string
	enabled     bool
	cursor      int64
	nextAttempt sql.NullInt64
}

func (s *Server) loadWebhookRow(ctx context.Context, pk int64) (*webhookRow, error) {
	var (
		w     webhookRow
		types string
	)
	err := s.db.QueryRowContext(ctx, `SELECT w.network_pk, n.id, n.name, w.id, w.url, w.secret, w.event_types, w.enabled,
			w.cursor_seq, w.next_attempt_at
		FROM webhooks w JOIN networks n ON n.pk = w.network_pk WHERE w.pk = ?`, pk).
		Scan(&w.netPK, &w.netID, &w.netName, &w.id, &w.url, &w.secret, &types, &w.enabled, &w.cursor, &w.nextAttempt)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(types), &w.types); err != nil {
		return nil, err
	}
	return &w, nil
}

// wants reports whether the webhook delivers ev: its own test events, and
// otherwise the types it subscribed to (none = all) except other webhooks'
// test events.
func (w *webhookRow) wants(ev *eventJSON) bool {
	if ev.Type == EventWebhookTest {
		var d struct {
			WebhookID string `json:"webhook_id"`
		}
		_ = json.Unmarshal(ev.Data, &d)
		return d.WebhookID == w.id
	}
	return len(w.types) == 0 || slices.Contains(w.types, ev.Type)
}

func (s *Server) webhookWorker(ctx context.Context, pk int64) {
	defer func() {
		s.wh.mu.Lock()
		delete(s.wh.workers, pk)
		s.wh.mu.Unlock()
	}()
	for ctx.Err() == nil {
		cfgWake := s.wh.cfg.wait(pk)
		w, err := s.loadWebhookRow(ctx, pk)
		if errors.Is(err, sql.ErrNoRows) {
			return // deleted (directly or with its network)
		}
		if err != nil {
			if ctx.Err() == nil {
				s.log.Printf("webhook %d: %v", pk, err)
			}
			pause(ctx, cfgWake)
			continue
		}
		evWake := s.evNotify.wait(w.netPK)
		if !w.enabled {
			s.sleep(ctx, cfgWake, nil, 0)
			continue
		}
		if w.nextAttempt.Valid {
			if d := fromMS(w.nextAttempt.Int64).Sub(s.now()); d > 0 {
				s.sleep(ctx, cfgWake, nil, d)
				continue
			}
		}
		ev, err := s.nextWebhookEvent(ctx, pk, w)
		if err != nil {
			if ctx.Err() == nil {
				s.log.Printf("webhook %s: %v", w.id, err)
			}
			pause(ctx, cfgWake)
			continue
		}
		if ev == nil {
			s.sleep(ctx, cfgWake, evWake, 0)
			continue
		}
		res := s.deliver(ctx, w, ev)
		if ctx.Err() != nil {
			return // shutting down: the attempt is not recorded and will be retried
		}
		if err := s.recordDelivery(context.WithoutCancel(ctx), pk, ev, res); err != nil {
			s.log.Printf("webhook %s: record delivery: %v", w.id, err)
			pause(ctx, cfgWake)
		}
	}
}

// sleep waits until ctx is done, a wake channel fires, or d of domain time
// (s.clock) passes; d = 0 means no timeout.
func (s *Server) sleep(ctx context.Context, a, b <-chan struct{}, d time.Duration) {
	var timer <-chan struct{}
	if d > 0 {
		c := make(chan struct{})
		stop := s.clock.AfterFunc(d, func() { close(c) })
		defer stop()
		timer = c
	}
	select {
	case <-ctx.Done():
	case <-a:
	case <-b:
	case <-timer:
	}
}

// pause waits a second of real time (after an internal error), or less if
// ctx is done or wake fires.
func pause(ctx context.Context, wake <-chan struct{}) {
	t := time.NewTimer(time.Second)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-wake:
	case <-t.C:
	}
}

// nextWebhookEvent returns the next event after the webhook's cursor that it
// delivers, moving the cursor past the ones it skips. nil = none yet.
func (s *Server) nextWebhookEvent(ctx context.Context, pk int64, w *webhookRow) (*eventJSON, error) {
	for {
		evs, err := s.readEvents(ctx, `SELECT `+eventCols+` WHERE network_id = ? AND seq > ? ORDER BY seq LIMIT 100`,
			[]any{w.netID, w.cursor})
		if err != nil || len(evs) == 0 {
			return nil, err
		}
		skipped := w.cursor
		var next *eventJSON
		for _, ev := range evs {
			if w.wants(ev) {
				next = ev
				break
			}
			skipped = ev.Seq
		}
		if skipped != w.cursor {
			fence, fargs := s.leaderFence() // H2: a zombie leader moves no cursor
			if _, err := s.db.ExecContext(ctx, `UPDATE webhooks SET cursor_seq = ? WHERE pk = ? AND cursor_seq = ?`+fence,
				append([]any{skipped, pk, w.cursor}, fargs...)...); err != nil {
				return nil, err
			}
			w.cursor = skipped
		}
		if next != nil || len(evs) < 100 {
			return next, nil
		}
	}
}

type deliveryResult struct {
	status   int // 0 = no response
	err      string
	duration time.Duration
	at       time.Time
}

func (r *deliveryResult) ok() bool { return r.status >= 200 && r.status < 300 }

// signWebhook returns the Standard Webhooks signature header value of body.
// secret is the whsec_ string.
func signWebhook(secret, msgID string, ts int64, body []byte) (string, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "%s.%d.", msgID, ts)
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

// deliver POSTs ev to the webhook. It runs without the database.
func (s *Server) deliver(ctx context.Context, w *webhookRow, ev *eventJSON) deliveryResult {
	res := deliveryResult{at: s.now()}
	start := time.Now()
	defer func() { res.duration = time.Since(start) }()

	secret, err := s.wh.box.open(w.secret, []byte(w.id))
	if err != nil {
		res.err = err.Error()
		return res
	}
	var payload any = ev
	if isSlack(w.url) {
		payload = s.slackMessage(ev, w.netName)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		res.err = err.Error()
		return res
	}
	ts := res.at.Unix()
	sig, err := signWebhook(string(secret), ev.ID, ts, body)
	if err != nil {
		res.err = err.Error()
		return res
	}
	rctx, cancel := context.WithTimeout(ctx, webhookTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		res.err = err.Error()
		return res
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "relnet-webhook/0.2")
	req.Header.Set("webhook-id", ev.ID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("webhook-signature", sig)
	resp, err := s.wh.client.Do(req)
	if err != nil {
		res.err = err.Error()
		return res
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	res.status = resp.StatusCode
	if !res.ok() {
		res.err = "HTTP " + strconv.Itoa(resp.StatusCode)
	}
	return res
}

// recordDelivery stores the attempt and moves the webhook on: past the
// event on success, to the next backoff step on failure, to disabled (with
// a webhook.disabled event) after webhookGiveUp of continuous failure.
func (s *Server) recordDelivery(ctx context.Context, pk int64, ev *eventJSON, res deliveryResult) error {
	at := ms(res.at)
	var disabled *webhookJSON
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM webhooks WHERE pk = ?`, pk).Scan(&exists); err != nil || exists == 0 {
			return err // deleted while sending: nothing to record
		}
		var prior int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM webhook_deliveries WHERE webhook_pk = ? AND event_seq = ?`,
			pk, ev.Seq).Scan(&prior); err != nil {
			return err
		}
		var status sql.NullInt64
		if res.status != 0 {
			status = sql.NullInt64{Int64: int64(res.status), Valid: true}
		}
		var errText sql.NullString
		if res.err != "" {
			errText = sql.NullString{String: truncate(res.err, 500), Valid: true}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO webhook_deliveries
				(id, webhook_pk, event_seq, event_id, attempt, status_code, error, duration_ms, created_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			newID("whd"), pk, ev.Seq, ev.ID, prior+1, status, errText, res.duration.Milliseconds(), at); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM webhook_deliveries WHERE webhook_pk = ? AND pk NOT IN
				(SELECT pk FROM webhook_deliveries WHERE webhook_pk = ? ORDER BY pk DESC LIMIT ?)`, pk, pk, webhookKeep); err != nil {
			return err
		}

		if res.ok() {
			fence, fargs := s.leaderFence() // H2: fenced by the leader's epoch
			r, err := tx.ExecContext(ctx, `UPDATE webhooks SET cursor_seq = `+s.sqlMax("cursor_seq", "?")+`, fail_since = NULL,
					next_attempt_at = NULL, last_error = NULL, last_delivery_at = ?,
					status = CASE WHEN enabled = 1 THEN 'active' ELSE status END
				WHERE pk = ?`+fence, append([]any{ev.Seq, at, pk}, fargs...)...)
			if err != nil {
				return err
			}
			if n, _ := r.RowsAffected(); n == 0 && fence != "" {
				var exists int
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM webhooks WHERE pk = ?`, pk).Scan(&exists); err != nil {
					return err
				}
				if exists > 0 {
					return errLeaseLost // no longer the leader: record nothing
				}
			}
			return nil
		}

		// Failure. The streak started at the first failure since the last
		// success (or since re-enabling).
		var cur sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT fail_since FROM webhooks WHERE pk = ?`, pk).Scan(&cur); err != nil {
			return err
		}
		failSince := at
		if cur.Valid {
			failSince = cur.Int64
		}
		var streak int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM webhook_deliveries
				WHERE webhook_pk = ? AND event_seq = ? AND created_at >= ? AND (status_code IS NULL OR status_code NOT BETWEEN 200 AND 299)`,
			pk, ev.Seq, failSince).Scan(&streak); err != nil {
			return err
		}
		if at-failSince >= webhookGiveUp.Milliseconds() {
			res, err := tx.ExecContext(ctx, `UPDATE webhooks SET enabled = 0, status = 'disabled', fail_since = NULL,
					next_attempt_at = NULL, last_error = ?, last_delivery_at = ? WHERE pk = ? AND enabled = 1`,
				errText, at, pk)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return nil // disabled meanwhile by the user
			}
			wj, err := s.webhookByPK(ctx, tx, pk)
			if err != nil {
				return err
			}
			disabled = wj
			ch.emit(&wj.NetworkID, EventWebhookDisabled, wj)
			return nil
		}
		_, err := tx.ExecContext(ctx, `UPDATE webhooks SET fail_since = ?, last_error = ?, last_delivery_at = ?,
				next_attempt_at = CASE WHEN enabled = 1 THEN CAST(? AS BIGINT) ELSE NULL END,
				status = CASE WHEN enabled = 1 THEN 'failing' ELSE status END
			WHERE pk = ?`, failSince, errText, at, at+webhookBackoff(streak).Milliseconds(), pk)
		return err
	})
	if err == nil && disabled != nil {
		s.log.Printf("webhook %s disabled after %s of failed deliveries", disabled.ID, webhookGiveUp)
	}
	return err
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
