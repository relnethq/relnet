package control

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- transactions, change notification and the event outbox ----
//
// Frozen in M2 F0; M5 F0 added retries and the bus (PROTOCOL-M5). Every mutation goes through s.tx; inside it, handlers call
// ch.bump(networkPK) when a network's map changed and ch.emit(...) for every
// event. Map versions and events are written in the same transaction as the
// change, so a rollback leaves neither behind and a commit always has both.

type querier interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// txState collects what a transaction changed.
type txState struct {
	ctx    context.Context
	tx     *sql.Tx
	s      *Server
	bumps  map[int64]bool // networks whose map version goes up
	evNets map[int64]bool // networks that got events (evNotify keys)
	events int
	err    error // first emit error; fails the transaction
	// removed are the WireGuard keys of nodes deleted by the transaction;
	// after commit they go to s.onNodesRemoved (the relay closes their
	// connections).
	removed [][32]byte
	// topics are the bus topics fn published (ch.publish), delivered
	// after commit.
	topics []string
	// lastSeq is the seq of the last event emit wrote.
	lastSeq int64
	// rotated are the old WireGuard keys of nodes whose key the
	// transaction replaced (M4 key rotation); after commit they also go to
	// s.onNodesRemoved, so the relay drops the old key's connection.
	rotated [][32]byte
	// rekeyed are the {old, new} WireGuard keys of those rotations (M8
	// SP5): their rekey topics go out before the netmap ones, so the relay
	// moves the connection to the new key before the map change wakes it.
	rekeyed [][2][32]byte
}

// noteRotated records that this transaction replaced a node's WireGuard
// key; old is the previous public key (base64).
func (ch *txState) noteRotated(old string) {
	if k, err := base64.StdEncoding.DecodeString(old); err == nil && len(k) == 32 {
		ch.rotated = append(ch.rotated, [32]byte(k))
	}
}

// noteRemoved records that the node with WireGuard public key pub (base64)
// is deleted by this transaction.
func (ch *txState) noteRemoved(pub string) {
	if k, err := base64.StdEncoding.DecodeString(pub); err == nil && len(k) == 32 {
		ch.removed = append(ch.removed, [32]byte(k))
	}
}

// bump marks the network map of netPK as changed: on commit its version goes
// up once and its netmap long-polls wake.
func (ch *txState) bump(netPK int64) { ch.bumps[netPK] = true }

// publish queues a bus topic (PROTOCOL-M5 "Bus") that is delivered, here and
// on every other instance, only if the transaction commits. bump, emit,
// noteRemoved and noteRotated publish their own topics.
func (ch *txState) publish(topic string) { ch.topics = append(ch.topics, topic) }

// Transaction retries (PROTOCOL-M5 "Transactions"): PostgreSQL runs every
// transaction SERIALIZABLE; one that loses a conflict (s.retryable) is run
// again from scratch, fn included, with a fresh txState.
const (
	txAttempts  = 5
	txRetryBase = 5 * time.Millisecond
)

// errRetryTx makes s.tx run the transaction again from scratch (also on
// SQLite): for a race the database reports as a constraint violation
// instead of a serialization failure.
var errRetryTx = errors.New("retry transaction")

// errDBBusy is 503 db_busy: the transaction lost every attempt.
var errDBBusy = errf(http.StatusServiceUnavailable, "db_busy", "the database is busy; retry")

// tx runs fn in a transaction. Before committing it bumps the map version of
// every network fn marked and hands the bus topics of the transaction to
// s.busPublish (PostgreSQL: pg_notify inside the transaction). After
// committing it delivers them in this process (s.busDeliver): the netmap
// long-polls of bumped networks, the event long-polls of every network that
// got an event plus evAny, and the relay kick of removed nodes and of the old
// keys of rotated ones.
//
// fn may run more than once (retries): it must have no effect outside the
// transaction; whatever must happen after commit goes through ch (bump,
// emit, publish, noteRemoved, noteRotated).
func (s *Server) tx(ctx context.Context, fn func(tx *sql.Tx, ch *txState) error) error {
	for attempt := 1; ; attempt++ {
		err := s.tx1(ctx, fn)
		if err == nil || !(errors.Is(err, errRetryTx) || s.retryable(err)) {
			return err
		}
		s.txRetries.Add(1)
		if attempt == txAttempts {
			s.log.Printf("transaction gave up after %d attempts: %v", attempt, err)
			return errDBBusy
		}
		d := txRetryBase << (attempt - 1)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d/2 + rand.N(d)):
		}
	}
}

func (s *Server) tx1(ctx context.Context, fn func(tx *sql.Tx, ch *txState) error) error {
	// PostgreSQL: writers queue on one lock taken before BEGIN (so the
	// snapshot is taken after waiting), as SQLite's single connection did
	// (H1); SERIALIZABLE conflicts stay rare (SP3) and the retry loop covers
	// the rest. SQLite: a plain BeginTx.
	tx, release, err := s.beginWrite(ctx)
	if err != nil {
		return err
	}
	defer release()
	defer tx.Rollback()
	ch := &txState{ctx: ctx, tx: tx, s: s, bumps: map[int64]bool{}, evNets: map[int64]bool{}}
	if err := fn(tx, ch); err != nil {
		if ch.err != nil && (errors.Is(err, errRetryTx) || s.retryable(err)) && !s.retryable(ch.err) {
			// The reverse case (M6, seen in ssoUser): fn's statement lost a
			// serialization conflict first and a later emit only saw the
			// aborted transaction (25P02). The retryable error is the cause.
			return err
		}
		if ch.err != nil {
			// An emit failed first (PostgreSQL then aborts the transaction
			// and fn's later statements fail with 25P02): that is the cause,
			// and possibly retryable.
			return ch.err
		}
		return err
	}
	if ch.err != nil {
		return ch.err
	}
	for pk := range ch.bumps {
		if _, err := tx.ExecContext(ctx, `UPDATE networks SET version = version + 1 WHERE pk = ?`, pk); err != nil {
			return err
		}
	}
	topics := ch.allTopics()
	if len(topics) > 0 {
		if err := s.busPublish(ctx, tx, topics); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, t := range topics {
		s.busDeliver(t)
	}
	return nil
}

// allTopics is every bus topic of a transaction about to commit.
func (ch *txState) allTopics() []string {
	var out []string
	out = append(out, rekeyTopics(ch.rekeyed)...) // first: before the netmap wake (M8 SP5)
	for pk := range ch.bumps {
		out = append(out, topicNetmap+strconv.FormatInt(pk, 10))
	}
	for pk := range ch.evNets {
		out = append(out, topicEvents+strconv.FormatInt(pk, 10))
	}
	if ch.events > 0 {
		out = append(out, topicEvents+"any")
	}
	out = append(out, kickTopics(append(ch.removed, ch.rotated...))...)
	return append(out, ch.topics...)
}

// Bus topics (PROTOCOL-M5 "Bus"): the prefix and a decimal pk, "any"
// (events), "new" (webhook) or base64 WireGuard keys (kick).
const (
	topicNetmap  = "netmap:"
	topicEvents  = "events:"
	topicKick    = "kick:"
	topicLogin   = "login:"
	topicWebhook = "webhook:"
	// maxTopic bounds one notification's payload (pg_notify takes < 8000
	// bytes); kick topics are split to fit.
	maxTopic = 7900
)

// kickTopics splits keys into kick topics of at most maxTopic bytes.
func kickTopics(keys [][32]byte) []string {
	var out []string
	var b strings.Builder
	for _, k := range keys {
		e := base64.StdEncoding.EncodeToString(k[:])
		if b.Len() > 0 && b.Len()+1+len(e) > maxTopic {
			out = append(out, b.String())
			b.Reset()
		}
		if b.Len() == 0 {
			b.WriteString(topicKick)
		} else {
			b.WriteByte(',')
		}
		b.WriteString(e)
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// broadcast delivers topic here and, through s.busSend, on every other
// instance, outside any transaction (changes made with s.db directly).
func (s *Server) broadcast(ctx context.Context, topic string) {
	if err := s.busSend(ctx, topic); err != nil {
		s.log.Printf("bus: %v", err)
	}
	s.busDeliver(topic)
}

// busDeliver acts on a bus topic in this process: a committed change made
// here or, through the bus, on another instance. Unknown topics are
// ignored (a newer instance may send more).
func (s *Server) busDeliver(topic string) {
	kind, arg, _ := strings.Cut(topic, ":")
	kind += ":"
	pk, perr := strconv.ParseInt(arg, 10, 64)
	switch {
	case kind == topicNetmap && perr == nil:
		s.notify.wake(pk)
	case kind == topicEvents && arg == "any":
		s.evNotify.wake(evAny)
	case kind == topicEvents && perr == nil:
		s.evNotify.wake(pk)
	case kind == topicRekey:
		s.onNodesRekeyed(parseRekeyTopic(arg))
	case kind == topicKick:
		var keys [][32]byte
		for _, e := range strings.Split(arg, ",") {
			if k, err := base64.StdEncoding.DecodeString(e); err == nil && len(k) == 32 {
				keys = append(keys, [32]byte(k))
			}
		}
		if len(keys) > 0 {
			s.onNodesRemoved(keys)
		}
	case kind == topicLogin && perr == nil:
		s.sso.wake.wake(pk)
	case kind == topicWebhook && arg == "new":
		s.webhookReload()
	case kind == topicWebhook && perr == nil:
		s.wh.cfg.wake(pk)
	}
}

// wakeAll wakes every local waiter: after the bus lost notifications (a
// LISTEN connection dropped) long-polls re-read their version, so nothing
// is missed.
func (s *Server) wakeAll() {
	s.notify.wakeAll()
	s.evNotify.wakeAll()
	s.sso.wake.wakeAll()
	s.wh.cfg.wakeAll()
	s.webhookReload()
}

// evAny is the evNotify key woken by every committed event (readers not
// filtered to one network wait on it).
const evAny int64 = -1

// notifier wakes long-polls waiting on a key (a network pk, or evAny). A
// waiter takes the current channel before reading state; wake closes it and
// starts a new one, so a change committed in between is never missed.
type notifier struct {
	mu sync.Mutex
	ch map[int64]chan struct{}
}

func newNotifier() notifier { return notifier{ch: map[int64]chan struct{}{}} }

func (n *notifier) wait(key int64) <-chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, ok := n.ch[key]
	if !ok {
		c = make(chan struct{})
		n.ch[key] = c
	}
	return c
}

// wakeAll wakes every waiter.
func (n *notifier) wakeAll() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, c := range n.ch {
		close(c)
		delete(n.ch, k)
	}
}

func (n *notifier) wake(key int64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if c, ok := n.ch[key]; ok {
		close(c)
		delete(n.ch, key)
	}
}
