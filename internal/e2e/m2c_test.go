package e2e

import (
	"context"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// M2c events (+ D1..D3): every change is an event, readable by long-poll and
// delivered to webhooks, signed, in order, with a stable webhook-id.

// TestM2cWebhookAndEvents drives the node/grant life cycle through the API
// (no dataplane needed) with a webhook whose first delivery of
// access.created fails: the retry carries the same webhook-id, every
// signature verifies, and `events -f` sees exactly the webhook's sequence.
func TestM2cWebhookAndEvents(t *testing.T) {
	ctx := context.Background()
	e := newControl(t)
	e.network("lab", "open")

	rcv := newReceiver(t)
	rcv.failOnce = func(ev cc.Event) bool { return ev.Type == "access.created" }
	wh, err := e.admin.CreateWebhook(ctx, "lab", cc.WebhookCreate{URL: rcv.URL()})
	if err != nil {
		t.Fatal(err)
	}
	rcv.setSecret(wh.Secret)
	events := follow(t, e.admin, "lab")

	key := e.authKey("lab")
	if _, err := e.client(key).Register(ctx, cc.RegisterRequest{PublicKey: randomKey(), Name: "db"}); err != nil {
		t.Fatal(err)
	}
	acc := e.grant("lab", cc.AccessCreate{Subject: "agent:bot", Target: "node:db", Ports: []int{5432}, TTL: "1h"})
	if _, err := e.client(acc.JoinKey).Register(ctx, cc.RegisterRequest{PublicKey: randomKey()}); err != nil {
		t.Fatal(err)
	}
	e.revoke("lab", acc.ID)

	// The first access.created delivery fails; the retry is due 5 s later
	// on the shared fake clock (later events wait behind it).
	retried := retryRejected(t, e, rcv)

	rcv.waitFor("the node and grant life cycle", 5*time.Second, func(evs []cc.Event) bool {
		return hasTypes(evs, "node.registered", "node.registered", "access.created", "access.revoked",
			"node.removed(access_revoked)")
	})
	first, again := retried[0], retried[1]
	if first.ID != again.ID || first.ID != first.Event.ID {
		t.Errorf("webhook-id changed across retries: %q then %q (event %s)", first.ID, again.ID, first.Event.ID)
	}
	rcv.checkSignatures()
	events.waitSame(t, rcv.accepted())
}

// retryRejected waits for the delivery the receiver rejected on purpose,
// then advances the shared fake clock one second at a time until it is
// retried. It returns the rejected delivery and its retry.
func retryRejected(t *testing.T, e *env, rcv *receiver) [2]delivery {
	t.Helper()
	find := func() (rejected, retry *delivery) {
		ds := rcv.deliveries()
		for i := range ds {
			if ds[i].Rejected && rejected == nil {
				rejected = &ds[i]
			} else if rejected != nil && ds[i].Event.ID == rejected.Event.ID {
				return rejected, &ds[i]
			}
		}
		return rejected, nil
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if r, _ := find(); r != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no delivery reached the receiver to reject; got %v", rcv.deliveries())
		}
		time.Sleep(20 * time.Millisecond)
	}
	for range 120 { // up to 2 min of fake time; the first retry is due at 5 s
		if r, again := find(); again != nil {
			return [2]delivery{*r, *again}
		}
		e.clk.Advance(time.Second)
		time.Sleep(20 * time.Millisecond)
	}
	r, _ := find()
	t.Fatalf("rejected delivery of %s (%s) was never retried", r.ID, r.Event.Type)
	return [2]delivery{}
}
