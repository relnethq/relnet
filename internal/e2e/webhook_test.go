package e2e

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// delivery is one webhook request as the receiver saw it.
type delivery struct {
	ID       string // webhook-id header
	Valid    bool   // Standard Webhooks signature verified
	Event    cc.Event
	Rejected bool // the receiver answered 500 on purpose
}

// receiver is a webhook endpoint that verifies Standard Webhooks signatures
// (docs: api/openapi.yaml "Webhooks"). failOnce lets a test make the first
// delivery of chosen events fail with 500 to see the retry.
type receiver struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	key      []byte // HMAC key: the base64-decoded part of whsec_…
	got      []delivery
	failOnce func(cc.Event) bool
	failed   map[string]bool
}

func newReceiver(t *testing.T) *receiver {
	r := &receiver{t: t, failed: map[string]bool{}}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) URL() string { return r.srv.URL + "/hook" }

// setSecret installs the whsec_ secret returned by webhook create.
func (r *receiver) setSecret(secret string) {
	r.t.Helper()
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil || !strings.HasPrefix(secret, "whsec_") {
		r.t.Fatalf("webhook secret %q is not whsec_<base64>: %v", secret, err)
	}
	r.mu.Lock()
	r.key = key
	r.mu.Unlock()
}

func (r *receiver) serve(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	id, ts := req.Header.Get("webhook-id"), req.Header.Get("webhook-timestamp")
	d := delivery{ID: id}
	_ = json.Unmarshal(body, &d.Event)

	r.mu.Lock()
	defer r.mu.Unlock()
	d.Valid = verifySignature(r.key, id, ts, body, req.Header.Get("webhook-signature"))
	if r.failOnce != nil && r.failOnce(d.Event) && !r.failed[d.Event.ID] {
		r.failed[d.Event.ID] = true
		d.Rejected = true
		r.got = append(r.got, d)
		http.Error(w, "try again", http.StatusInternalServerError)
		return
	}
	r.got = append(r.got, d)
	w.WriteHeader(http.StatusNoContent)
}

// verifySignature checks a Standard Webhooks signature header (one or more
// space-separated "v1,<base64>" values) against key.
func verifySignature(key []byte, id, ts string, body []byte, header string) bool {
	if len(key) == 0 || id == "" || ts == "" {
		return false
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id + "." + ts + "."))
	m.Write(body)
	want := base64.StdEncoding.EncodeToString(m.Sum(nil))
	for _, s := range strings.Fields(header) {
		if v, ok := strings.CutPrefix(s, "v1,"); ok && hmac.Equal([]byte(v), []byte(want)) {
			return true
		}
	}
	return false
}

func (r *receiver) deliveries() []delivery {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]delivery(nil), r.got...)
}

// accepted returns the events the receiver acknowledged, deduplicated by
// webhook-id, in arrival order.
func (r *receiver) accepted() []cc.Event {
	seen := map[string]bool{}
	var out []cc.Event
	for _, d := range r.deliveries() {
		if d.Rejected || seen[d.ID] {
			continue
		}
		seen[d.ID] = true
		out = append(out, d.Event)
	}
	return out
}

// waitFor waits (real time) until cond holds on the accepted events.
func (r *receiver) waitFor(what string, d time.Duration, cond func([]cc.Event) bool) {
	r.t.Helper()
	deadline := time.Now().Add(d)
	for !cond(r.accepted()) {
		if time.Now().After(deadline) {
			r.t.Fatalf("webhook receiver: %s not seen in %s; got %v", what, d, eventTypes(r.accepted()))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// checkSignatures fails the test if any delivery had a bad signature or a
// webhook-id that is not the event id.
func (r *receiver) checkSignatures() {
	r.t.Helper()
	for _, d := range r.deliveries() {
		if !d.Valid {
			r.t.Errorf("delivery of %s (%s): invalid signature", d.ID, d.Event.Type)
		}
		if d.ID != d.Event.ID {
			r.t.Errorf("webhook-id %q != event id %q", d.ID, d.Event.ID)
		}
	}
}

// follower reads GET /v1/events with long-polls from the start, like
// `relnet events -network NET -f`.
type follower struct {
	mu     sync.Mutex
	events []cc.Event
	err    error
}

func follow(t *testing.T, c *cc.Client, network string) *follower {
	f := &follower{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		cursor := ""
		for ctx.Err() == nil {
			page, err := c.Events(ctx, cc.EventsQuery{Network: network, Cursor: cursor, Wait: 2 * time.Second})
			if err != nil {
				if ctx.Err() == nil {
					f.mu.Lock()
					f.err = err
					f.mu.Unlock()
				}
				return
			}
			f.mu.Lock()
			f.events = append(f.events, page.Data...)
			f.mu.Unlock()
			cursor = page.NextCursor
		}
	}()
	t.Cleanup(func() { cancel(); <-done })
	return f
}

func (f *follower) snapshot() ([]cc.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]cc.Event(nil), f.events...), f.err
}

// waitSame waits until the follower has seen at least the webhook's events
// and checks that, from the first event the webhook got, both saw exactly
// the same sequence (webhooks only get events created after them).
func (f *follower) waitSame(t *testing.T, hook []cc.Event) {
	t.Helper()
	if len(hook) == 0 {
		t.Fatal("webhook got no events")
	}
	last := hook[len(hook)-1].Seq
	deadline := time.Now().Add(5 * time.Second)
	for {
		evs, err := f.snapshot()
		if err != nil {
			t.Fatalf("events long-poll: %v", err)
		}
		if n := len(evs); n > 0 && evs[n-1].Seq >= last {
			var tail []cc.Event
			for _, ev := range evs {
				if ev.Seq >= hook[0].Seq && ev.Seq <= last {
					tail = append(tail, ev)
				}
			}
			if got, want := eventIDs(tail), eventIDs(hook); strings.Join(got, " ") != strings.Join(want, " ") {
				t.Fatalf("events long-poll and webhook disagree:\n events:  %v\n webhook: %v", eventTypes(tail), eventTypes(hook))
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("events long-poll did not reach seq %d; got %v", last, eventTypes(evs))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func eventIDs(evs []cc.Event) []string {
	out := make([]string, len(evs))
	for i, e := range evs {
		out[i] = e.ID
	}
	return out
}

func eventTypes(evs []cc.Event) []string {
	out := make([]string, len(evs))
	for i, e := range evs {
		out[i] = e.Type
		if r := removedReason(e); r != "" {
			out[i] += "(" + r + ")"
		}
	}
	return out
}

// removedReason is data.reason of a node.removed event.
func removedReason(e cc.Event) string {
	if e.Type != "node.removed" {
		return ""
	}
	var d struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(e.Data, &d)
	return d.Reason
}

// hasTypes reports whether evs contains each wanted entry ("type" or
// "node.removed(reason)"), counting repeats.
func hasTypes(evs []cc.Event, want ...string) bool {
	have := map[string]int{}
	for _, t := range eventTypes(evs) {
		have[t]++
	}
	for _, w := range want {
		if have[w] == 0 {
			return false
		}
		have[w]--
	}
	return true
}
