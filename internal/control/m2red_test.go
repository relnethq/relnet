//go:build m2red

package control_test

// Red tests for the M1 gaps M2 must close. Run with
// `go test -tags m2red ./internal/control`. After F0, H2 passes and H3/H4
// fail; stream C (C2) turns them green.

import (
	"context"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// pollChange long-polls from version since and reports whether the map
// changed within d after trigger runs.
func pollChange(t *testing.T, node *cc.Client, since int64, trigger func()) *cc.NetMap {
	t.Helper()
	got := make(chan *cc.NetMap, 1)
	go func() {
		m, err := node.NetMap(context.Background(), since, 3*time.Second)
		if err != nil {
			t.Error(err)
		}
		got <- m
	}()
	time.Sleep(100 * time.Millisecond) // let the poll start waiting
	trigger()
	return <-got // nil = 304, nothing changed
}

// H2: creating a grant changes maps, so it must wake long-polls.
func TestM2RedH2CreateAccessWakesLongPoll(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	db := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	node := e.client(db.NodeKey)
	m := must[*cc.NetMap](t)(node.NetMap(ctx, -1, 0))

	start := time.Now()
	after := pollChange(t, node, m.Version, func() {
		must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:ci", Target: "node:db", Ports: []int{22}}))
	})
	if after == nil || after.Version <= m.Version || time.Since(start) > 2*time.Second {
		t.Fatalf("create access did not wake the long-poll (map %+v after %s)", after, time.Since(start))
	}
}

// H3: revoking any grant changes maps (its rules go away), even when no
// join-key node is removed.
func TestM2RedH3RevokeAccessAlwaysBumps(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	db := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "tag:ci", Target: "node:db", Ports: []int{22}}))
	node := e.client(db.NodeKey)
	m := must[*cc.NetMap](t)(node.NetMap(ctx, -1, 0))

	after := pollChange(t, node, m.Version, func() {
		if err := e.admin.RevokeAccess(ctx, "lab", acc.ID); err != nil {
			t.Error(err)
		}
	})
	if after == nil || after.Version <= m.Version {
		t.Fatalf("revoke did not bump the map version (still %d)", m.Version)
	}
}

// H4: when a grant expires the sweeper processes it: maps change, long-polls
// wake, access.expired is emitted once, and its join-key node is removed
// with reason access_expired (not expired).
func TestM2RedH4AccessExpiryIsProcessed(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	db := must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	acc := must[*cc.Access](t)(e.admin.CreateAccess(ctx, "lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:db", Ports: []int{5432}, TTL: "10m"}))
	bot := must[*cc.RegisterResponse](t)(e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t)}))
	// The bot keeps polling, so it is not removed for inactivity (that would
	// be reason inactive): only the grant's expiry removes it.
	botc := e.client(bot.NodeKey)
	for range 2 {
		e.clock.Advance(4 * time.Minute)
		must[*cc.NetMap](t)(botc.NetMap(ctx, -1, 0))
	}
	node := e.client(db.NodeKey)
	m := must[*cc.NetMap](t)(node.NetMap(ctx, -1, 0))
	seq := e.lastSeq()

	after := pollChange(t, node, m.Version, func() {
		e.clock.Advance(3 * time.Minute) // 11m: grant expired, bot seen 3m ago
		e.sweep()
	})
	if after == nil || after.Version <= m.Version || len(after.Peers) != 0 {
		t.Fatalf("expiry did not wake the long-poll with a map without the bot: %+v", after)
	}
	e.sweep() // a second sweep must not emit again

	var expired, removed int
	for _, ev := range e.events(seq) {
		switch ev.Type {
		case "access.expired":
			expired++
			if ev.Data["id"] != acc.ID {
				t.Errorf("access.expired for %v", ev.Data["id"])
			}
		case "node.removed":
			removed++
			if ev.Data["id"] != bot.Node.ID || ev.Data["reason"] != "access_expired" {
				t.Errorf("node.removed %v reason %v", ev.Data["id"], ev.Data["reason"])
			}
		}
	}
	if expired != 1 || removed != 1 {
		t.Fatalf("want 1 access.expired and 1 node.removed, got %d and %d", expired, removed)
	}
}
