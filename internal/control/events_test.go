package control_test

import (
	"context"
	"regexp"
	"slices"
	"sync"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
)

// networkToken creates an API token scoped to network.
func networkToken(t *testing.T, e *env, network string) string {
	t.Helper()
	var tok struct {
		Token string `json:"token"`
	}
	if _, err := e.admin.Do(context.Background(), "POST", "/v1/api-tokens", map[string]string{"network": network}, &tok, nil); err != nil {
		t.Fatal(err)
	}
	return tok.Token
}

func eventTypes(l *cc.EventList) []string {
	var out []string
	for _, ev := range l.Data {
		out = append(out, ev.Type)
	}
	return out
}

// A long-poll with nothing new waits; a registration wakes it at once.
func TestEventsLongPollWakesOnRegister(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	first := must[*cc.EventList](t)(e.admin.Events(ctx, cc.EventsQuery{}))
	if !slices.Equal(eventTypes(first), []string{"network.created", "auth_key.created"}) {
		t.Fatalf("first page: %v", eventTypes(first))
	}

	type res struct {
		l   *cc.EventList
		err error
		at  time.Time
	}
	got := make(chan res, 1)
	go func() {
		l, err := e.admin.Events(ctx, cc.EventsQuery{Network: "lab", Cursor: first.NextCursor, Wait: 5 * time.Second})
		got <- res{l, err, time.Now()}
	}()
	time.Sleep(100 * time.Millisecond) // let the poll start waiting
	start := time.Now()
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	select {
	case r := <-got:
		if r.err != nil {
			t.Fatal(r.err)
		}
		if d := r.at.Sub(start); d > time.Second {
			t.Fatalf("woke after %v", d)
		}
		if !slices.Equal(eventTypes(r.l), []string{"node.registered"}) {
			t.Fatalf("got %v", eventTypes(r.l))
		}
		if r.l.Data[0].Seq <= first.Data[1].Seq || r.l.NextCursor == first.NextCursor {
			t.Fatalf("cursor did not advance: %+v", r.l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("long-poll was not woken by the registration")
	}
}

// Reading from a cursor never repeats events; an expired wait returns an
// empty page with the same cursor.
func TestEventsCursorResumesWithoutRepeats(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	for range 5 {
		must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	}
	var (
		seen   []int64
		cursor string
	)
	for {
		l := must[*cc.EventList](t)(e.admin.Events(ctx, cc.EventsQuery{Cursor: cursor, Limit: 2}))
		if l.NextCursor == "" {
			t.Fatal("next_cursor must never be empty")
		}
		if len(l.Data) == 0 {
			if l.NextCursor != cursor {
				t.Fatalf("empty page moved the cursor: %q → %q", cursor, l.NextCursor)
			}
			break
		}
		for _, ev := range l.Data {
			seen = append(seen, ev.Seq)
		}
		cursor = l.NextCursor
	}
	if len(seen) != 6 || !slices.IsSorted(seen) || len(slices.Compact(slices.Clone(seen))) != 6 {
		t.Fatalf("seqs: %v", seen)
	}

	start := time.Now()
	l := must[*cc.EventList](t)(e.admin.Events(ctx, cc.EventsQuery{Cursor: cursor, Wait: time.Second}))
	if len(l.Data) != 0 || l.NextCursor != cursor || time.Since(start) < 900*time.Millisecond {
		t.Fatalf("wait: %+v after %v", l, time.Since(start))
	}

	must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	l = must[*cc.EventList](t)(e.admin.Events(ctx, cc.EventsQuery{Cursor: cursor}))
	if len(l.Data) != 1 || l.Data[0].Seq <= seen[len(seen)-1] {
		t.Fatalf("after resume: %+v", l.Data)
	}

	for _, bad := range []string{"cursor=!!", "wait=61", "limit=0", "type=node.exploded"} {
		_, err := e.admin.Do(ctx, "GET", "/v1/events?"+bad, nil, nil, nil)
		wantCode(t, err, "invalid_request")
	}
}

// A follower long-polling while many writers commit concurrently sees every
// event exactly once, in seq order, with no gaps.
func TestEventsNoGapsUnderConcurrentWrites(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	start := must[*cc.EventList](t)(e.admin.Events(ctx, cc.EventsQuery{}))

	const writers, perWriter = 8, 15
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for range perWriter {
				if _, err := e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}

	var got []int64
	cursor := start.NextCursor
	deadline := time.Now().Add(20 * time.Second)
	for len(got) < writers*perWriter && time.Now().Before(deadline) {
		l, err := e.admin.Events(ctx, cc.EventsQuery{Cursor: cursor, Wait: 2 * time.Second, Limit: 7})
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range l.Data {
			got = append(got, ev.Seq)
		}
		cursor = l.NextCursor
	}
	wg.Wait()

	var want []int64
	for _, ev := range e.events(start.Data[len(start.Data)-1].Seq) {
		want = append(want, ev.Seq)
	}
	if !slices.Equal(got, want) || len(want) != writers*perWriter {
		t.Fatalf("follower saw %d events, log has %d\n got %v\nwant %v", len(got), len(want), got, want)
	}
}

// A network-scoped token reads only its network's events, never
// server-level ones, and other networks look missing.
func TestEventsTokenScope(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "a"))
	b := must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "b"))
	must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "a", cc.AuthKeyCreate{}))
	must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "b", cc.AuthKeyCreate{}))
	// No M2 mutation emits a server-level event; plant one to check scoping.
	if _, err := e.db.Exec(`INSERT INTO events (id, network_id, type, data, created_at) VALUES ('evt_server', NULL, 'network.updated', '{}', 0)`); err != nil {
		t.Fatal(err)
	}

	tb := e.client(networkToken(t, e, "b"))
	for _, q := range []cc.EventsQuery{{}, {Network: "b"}, {Network: b.ID}} {
		l := must[*cc.EventList](t)(tb.Events(ctx, q))
		// M6: creating b's token is itself a network-level event of b (Q16).
		if !slices.Equal(eventTypes(l), []string{"network.created", "auth_key.created", "api_token.created"}) {
			t.Fatalf("%+v: %v", q, eventTypes(l))
		}
		for _, ev := range l.Data {
			if ev.NetworkID == nil || *ev.NetworkID != b.ID {
				t.Fatalf("token of b saw %+v", ev)
			}
		}
	}
	for _, ref := range []string{"a", a.ID} {
		_, err := tb.Events(ctx, cc.EventsQuery{Network: ref})
		wantCode(t, err, "not_found")
	}

	all := must[*cc.EventList](t)(e.admin.Events(ctx, cc.EventsQuery{}))
	if len(all.Data) != 6 || all.Data[4].ID != "evt_server" || all.Data[4].NetworkID != nil {
		t.Fatalf("server token: %v", eventTypes(all))
	}
	onlyA := must[*cc.EventList](t)(e.admin.Events(ctx, cc.EventsQuery{Network: "a"}))
	if len(onlyA.Data) != 2 || *onlyA.Data[0].NetworkID != a.ID {
		t.Fatalf("server token, network a: %v", eventTypes(onlyA))
	}

	// A network-scoped long-poll is woken by its own network only.
	got := make(chan *cc.EventList, 1)
	go func() {
		l, _ := tb.Events(ctx, cc.EventsQuery{Cursor: all.NextCursor, Wait: 3 * time.Second})
		got <- l
	}()
	time.Sleep(100 * time.Millisecond)
	must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "a", cc.AuthKeyCreate{}))
	must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "b", cc.AuthKeyCreate{Description: "for b"}))
	select {
	case l := <-got:
		if l == nil || len(l.Data) != 1 || *l.Data[0].NetworkID != b.ID {
			t.Fatalf("b's poll got %+v", l)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("b's poll was not woken")
	}
}

func TestEventsTypeFilter(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	reg := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/lab/nodes/"+reg.Node.ID, nil, nil, nil))

	l := must[*cc.EventList](t)(e.admin.Events(ctx, cc.EventsQuery{Types: []string{control.EventNodeRegistered, control.EventNodeRemoved}}))
	if !slices.Equal(eventTypes(l), []string{"node.registered", "node.removed"}) {
		t.Fatalf("filtered: %v", eventTypes(l))
	}
	// A filtered long-poll is not answered by events of other types.
	start := time.Now()
	l2 := must[*cc.EventList](t)(e.admin.Events(ctx, cc.EventsQuery{Types: []string{control.EventNodeRemoved}, Cursor: l.NextCursor, Wait: time.Second}))
	if len(l2.Data) != 0 || time.Since(start) < 900*time.Millisecond {
		t.Fatalf("unexpected %v", eventTypes(l2))
	}
}

// Sweep prunes events older than the retention (7 days by default).
func TestEventsRetention(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	e.clock.Advance(2 * 24 * time.Hour)
	must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	old := must[*cc.EventList](t)(e.admin.Events(ctx, cc.EventsQuery{Limit: 1})) // cursor at network.created

	e.clock.Advance(6 * 24 * time.Hour) // network.created is 8 days old, the key 6
	e.sweep()
	got := e.events(0)
	if len(got) != 1 || got[0].Type != "auth_key.created" {
		t.Fatalf("after 8 days: %+v", got)
	}
	// A cursor pointing at a pruned event continues at the oldest retained one.
	l := must[*cc.EventList](t)(e.admin.Events(ctx, cc.EventsQuery{Cursor: old.NextCursor}))
	if !slices.Equal(eventTypes(l), []string{"auth_key.created"}) {
		t.Fatalf("resume after prune: %v", eventTypes(l))
	}
	e.clock.Advance(24*time.Hour + time.Second)
	e.sweep()
	if got := e.events(0); len(got) != 0 {
		t.Fatalf("after 7 days more: %+v", got)
	}

	// The retention is configurable.
	e2 := newEnv(t, func(c *control.Config) { c.EventRetention = time.Hour })
	must[*cc.Network](t)(e2.admin.CreateNetwork(ctx, "lab"))
	e2.clock.Advance(59 * time.Minute)
	e2.sweep()
	if n := len(e2.events(0)); n != 1 {
		t.Fatalf("pruned too early: %d", n)
	}
	e2.clock.Advance(2 * time.Minute)
	e2.sweep()
	if n := len(e2.events(0)); n != 0 {
		t.Fatalf("not pruned: %d", n)
	}
}

var secretRe = regexp.MustCompile(`rl[tanw]_|whsec_`)

// No event, as stored or as served, carries a secret.
func assertNoSecretsInEvents(t *testing.T, e *env) {
	t.Helper()
	for _, ev := range e.events(0) {
		if secretRe.MatchString(ev.Raw) {
			t.Errorf("%s leaks a secret: %s", ev.Type, ev.Raw)
		}
	}
	l := must[*cc.EventList](t)(e.admin.Events(context.Background(), cc.EventsQuery{Limit: 200}))
	for _, ev := range l.Data {
		if secretRe.Match(ev.Data) {
			t.Errorf("served %s leaks a secret: %s", ev.Type, ev.Data)
		}
	}
	if len(l.Data) == 0 {
		t.Error("no events to check")
	}
}

func TestEventsNeverContainSecrets(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	reg := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:db", Ports: []int{5432}}))
	must[*cc.RegisterResponse](t)(e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)}))
	if err := e.client(reg.NodeKey).Leave(ctx); err != nil {
		t.Fatal(err)
	}
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/lab/access/"+acc.ID, nil, nil, nil))
	must[int](t)(e.admin.Do(ctx, "DELETE", "/v1/networks/lab/auth-keys/"+key.ID, nil, nil, nil))
	if t.Failed() {
		return
	}
	assertNoSecretsInEvents(t, e)
}
