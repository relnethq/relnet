package e2e

import (
	"context"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// TestDemo is the rootless twin of scripts/demo-m2.sh:
// the same steps and assertions, with netstack agents instead of network
// namespaces.
func TestDemo(t *testing.T) {
	ctx := context.Background()
	e := newControl(t)
	e.network("lab", "open")

	// The webhook first: its whsec_ secret is only shown at creation.
	rcv := newReceiver(t)
	wh, err := e.admin.CreateWebhook(ctx, "lab", cc.WebhookCreate{URL: rcv.URL()})
	if err != nil {
		t.Fatal(err)
	}
	rcv.setSecret(wh.Secret)
	events := follow(t, e.admin, "lab") // relnet events -network lab -f

	// relnet authkey create -network lab -tags db -ttl 1h; relnet up -name db
	dbKey, err := e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Tags: []string{"db"}, TTL: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	db := e.up("db", dbKey.Key)
	db.listen(5432)
	db.listen(22)

	e.setPolicy("lab", "grants")
	acc := e.grant("lab", cc.AccessCreate{Subject: "agent:deploy-bot", Target: "node:db", Ports: []int{5432}, TTL: "2m"})
	if len(acc.TargetIPs) == 0 || acc.TargetIPs[0] != db.IP().String() {
		t.Fatalf("access target_ips %v, want [%s]", acc.TargetIPs, db.IP())
	}
	bot := e.up("", acc.JoinKey)
	bot.name = "deploy-bot"

	conn := bot.connect(db, 5432) // nc -zw2 $DBIP 5432
	bot.blocked(db, 22)           // ! nc -zw2 $DBIP 22

	e.revoke("lab", acc.ID)
	waitCut(t, conn, "revoke")
	bot.eventuallyBlocked(db, 5432)
	if err := bot.waitExit(); err == nil { // the agent exits with code 3
		t.Error("bot's agent.Run returned nil after its grant was revoked, want the kicked error")
	}

	rcv.waitFor("the demo events", 5*time.Second, func(evs []cc.Event) bool {
		return hasTypes(evs, "node.registered", "node.registered", "network.updated", "access.created",
			"access.revoked", "node.removed(access_revoked)")
	})
	rcv.checkSignatures()
	events.waitSame(t, rcv.accepted())
}
