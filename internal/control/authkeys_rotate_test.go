package control_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

func ccStatus(err error) int {
	var e *cc.Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// rotate keeps the configuration, shortens the old key to now+grace,
// emits auth_key.rotated without secrets and gives the new secret once.
func TestCLI_RotateAuthKey(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	newM4Net(e, "lab", "grants")
	old := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{
		Reusable: true, Ephemeral: true, Tags: []string{"ci", "build"}, TTL: "7d", NodeTTL: "2h", Description: "runners"}))
	seq := e.lastSeq()
	nw := must[*cc.AuthKey](t)(e.admin.RotateAuthKey(ctx, "lab", old.ID, cc.AuthKeyRotate{Grace: "30m"}))
	if nw.ID == old.ID || nw.Key == "" || nw.Key == old.Key || !nw.Reusable || !nw.Ephemeral || nw.Description != "runners" ||
		!slices.Equal(nw.Tags, old.Tags) || nw.NodeTTL == nil || *nw.NodeTTL != "2h" || nw.Status != "active" {
		t.Fatalf("rotated %+v from %+v", nw, old)
	}
	// Default ttl = the old key's validity.
	if !nw.ExpiresAt.Equal(e.clock.Now().Add(7 * 24 * time.Hour)) {
		t.Fatalf("new key expires %v", nw.ExpiresAt)
	}
	if g := must[*cc.AuthKey](t)(e.admin.GetAuthKey(ctx, "lab", old.ID)); !g.ExpiresAt.Equal(e.clock.Now().Add(30 * time.Minute)) {
		t.Fatalf("old key expires %v, want now+30m", g.ExpiresAt)
	}
	var found bool
	for _, ev := range e.events(seq) {
		if strings.Contains(ev.Raw, nw.Key) || strings.Contains(ev.Raw, old.Key) {
			t.Fatalf("event %s carries a secret: %s", ev.Type, ev.Raw)
		}
		if ev.Type == "auth_key.rotated" {
			found = true
			o, _ := ev.Data["old"].(map[string]any)
			n, _ := ev.Data["new"].(map[string]any)
			if o["id"] != old.ID || n["id"] != nw.ID || ev.NetworkID == nil {
				t.Fatalf("auth_key.rotated data %s", ev.Raw)
			}
		}
	}
	if !found {
		t.Fatal("no auth_key.rotated")
	}
	// The list never carries secrets.
	for _, k := range must[[]cc.AuthKey](t)(e.admin.ListAuthKeys(ctx, "lab")) {
		if k.Key != "" {
			t.Fatalf("list carries a secret: %+v", k)
		}
	}

	// A rotated key does not rotate again (its successor does).
	if _, err := e.admin.RotateAuthKey(ctx, "lab", old.ID, cc.AuthKeyRotate{}); ccStatus(err) != http.StatusConflict {
		t.Fatalf("second rotate of the same key: %v", err)
	}
	// Explicit ttl, grace 0: the old one is dead at once (401 on register).
	nw2 := must[*cc.AuthKey](t)(e.admin.RotateAuthKey(ctx, "lab", nw.ID, cc.AuthKeyRotate{Grace: "0s", TTL: "1h"}))
	if !nw2.ExpiresAt.Equal(e.clock.Now().Add(time.Hour)) {
		t.Fatalf("ttl 1h: expires %v", nw2.ExpiresAt)
	}
	if _, err := e.client(nw.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "x"}); ccStatus(err) != http.StatusUnauthorized {
		t.Fatalf("grace 0: old key registers: %v", err)
	}
	must[*cc.RegisterResponse](t)(e.client(nw2.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "y"}))

	// A grace longer than what is left never extends the old key.
	short := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{TTL: "10m"}))
	must[*cc.AuthKey](t)(e.admin.RotateAuthKey(ctx, "lab", short.ID, cc.AuthKeyRotate{Grace: "2h"}))
	if g := must[*cc.AuthKey](t)(e.admin.GetAuthKey(ctx, "lab", short.ID)); !g.ExpiresAt.Equal(short.ExpiresAt) {
		t.Fatalf("grace extended the old key: %v → %v", short.ExpiresAt, g.ExpiresAt)
	}
}

func TestCLI_RotateAuthKeyRefused(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	newM4Net(e, "lab", "grants")
	newM4Net(e, "other", "grants")
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))

	for _, tc := range []struct {
		req  cc.AuthKeyRotate
		want int
	}{
		{cc.AuthKeyRotate{Grace: "soon"}, http.StatusUnprocessableEntity},
		{cc.AuthKeyRotate{Grace: "-1h"}, http.StatusUnprocessableEntity},
		{cc.AuthKeyRotate{TTL: "91d"}, http.StatusUnprocessableEntity},
		{cc.AuthKeyRotate{TTL: "0s"}, http.StatusUnprocessableEntity},
	} {
		if _, err := e.admin.RotateAuthKey(ctx, "lab", k.ID, tc.req); ccStatus(err) != tc.want {
			t.Errorf("%+v: %v, want %d", tc.req, err, tc.want)
		}
	}
	if _, err := e.admin.Do(ctx, "POST", "/v1/networks/lab/auth-keys/"+k.ID+"/rotate", map[string]any{"bogus": 1}, nil, nil); ccStatus(err) != http.StatusBadRequest {
		t.Errorf("unknown field: %v", err)
	}
	// Unknown key, key of another network, network token of another network: 404.
	if _, err := e.admin.RotateAuthKey(ctx, "lab", "ak_nope", cc.AuthKeyRotate{}); ccStatus(err) != http.StatusNotFound {
		t.Errorf("unknown key: %v", err)
	}
	if _, err := e.admin.RotateAuthKey(ctx, "other", k.ID, cc.AuthKeyRotate{}); ccStatus(err) != http.StatusNotFound {
		t.Errorf("key of another network: %v", err)
	}
	otherTok := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "other"}))
	if _, err := e.client(otherTok.Token).RotateAuthKey(ctx, "lab", k.ID, cc.AuthKeyRotate{}); ccStatus(err) != http.StatusNotFound && ccStatus(err) != http.StatusForbidden {
		t.Errorf("network token of another network: %v", err)
	}
	// Revoked and expired keys do not rotate.
	if err := e.admin.RevokeAuthKey(ctx, "lab", k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.RotateAuthKey(ctx, "lab", k.ID, cc.AuthKeyRotate{}); ccStatus(err) != http.StatusConflict {
		t.Errorf("revoked key: %v", err)
	}
	exp := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{TTL: "1m"}))
	e.clock.Advance(2 * time.Minute)
	if _, err := e.admin.RotateAuthKey(ctx, "lab", exp.ID, cc.AuthKeyRotate{}); ccStatus(err) != http.StatusConflict {
		t.Errorf("expired key: %v", err)
	}
	// Network-scoped token of its own network rotates.
	labTok := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab"}))
	live := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	must[*cc.AuthKey](t)(e.client(labTok.Token).RotateAuthKey(ctx, "lab", live.ID, cc.AuthKeyRotate{}))
}

// The same Idempotency-Key gives back the same new key (one rotation).
func TestCLI_RotateAuthKeyIdempotent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	newM4Net(e, "lab", "grants")
	k := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true}))
	h := http.Header{"Idempotency-Key": {"rot-1"}}
	var a, b cc.AuthKey
	path := "/v1/networks/lab/auth-keys/" + k.ID + "/rotate"
	if st, err := e.admin.Do(ctx, "POST", path, cc.AuthKeyRotate{Grace: "1h"}, &a, h); err != nil || st != http.StatusCreated {
		t.Fatalf("first: %d %v", st, err)
	}
	if st, err := e.admin.Do(ctx, "POST", path, cc.AuthKeyRotate{Grace: "1h"}, &b, h); err != nil || st != http.StatusCreated {
		t.Fatalf("replay: %d %v", st, err)
	}
	if a.ID != b.ID || a.Key != b.Key {
		t.Fatalf("replay gave another key: %s vs %s", a.ID, b.ID)
	}
	keys := must[[]cc.AuthKey](t)(e.admin.ListAuthKeys(ctx, "lab"))
	if len(keys) != 2 {
		t.Fatalf("%d keys after an idempotent replay, want 2", len(keys))
	}
}

// Q16: creating and revoking an API token emits api_token.created and
// api_token.revoked without the secret, at network level for a network
// token and at server level for a server token.
func TestCLI_APITokenEvents(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	newM4Net(e, "lab", "grants")
	for _, network := range []string{"lab", ""} {
		seq := e.lastSeq()
		tok := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: network, Description: "ci"}))
		if err := e.admin.RevokeAPIToken(ctx, tok.ID); err != nil {
			t.Fatal(err)
		}
		if err := e.admin.RevokeAPIToken(ctx, tok.ID); ccStatus(err) != http.StatusNotFound {
			t.Fatalf("second revoke: %v", err)
		}
		var got []string
		for _, ev := range e.events(seq) {
			if strings.Contains(ev.Raw, tok.Token) || ev.Data["token"] != nil {
				t.Fatalf("event %s carries the secret: %s", ev.Type, ev.Raw)
			}
			if ev.Data["id"] != tok.ID {
				continue
			}
			if (network == "") != (ev.NetworkID == nil) {
				t.Fatalf("network %q: event %s network_id %v", network, ev.Type, ev.NetworkID)
			}
			got = append(got, ev.Type)
		}
		if !slices.Equal(got, []string{"api_token.created", "api_token.revoked"}) {
			t.Fatalf("network %q: events %v", network, got)
		}
	}
}

// Rotating a personal key (POST /v1/me/auth-keys) keeps its owner: the node
// it enrolls belongs to the person, not to nobody nor to the admin.
func TestCLI_RotatePersonalAuthKeyKeepsOwner(t *testing.T) {
	e := newEnv(t)
	admin := setupAdmin(t, e)
	ctx := context.Background()
	must[*cc.Network](t)(e.admin.CreateNetwork(ctx, "lab"))
	var key struct{ ID, Key string }
	admin.want(201, "POST", "/v1/me/auth-keys", map[string]string{"network": "lab"}, &key)
	nw := must[*cc.AuthKey](t)(e.admin.RotateAuthKey(ctx, "lab", key.ID, cc.AuthKeyRotate{}))
	again := must[*cc.AuthKey](t)(e.admin.RotateAuthKey(ctx, "lab", nw.ID, cc.AuthKeyRotate{}))
	reg := must[*cc.RegisterResponse](t)(e.client(again.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "laptop"}))
	if reg.Node.Owner == nil || *reg.Node.Owner != "user:admin@example.com" {
		t.Fatalf("owner %v, want the person the key belongs to", reg.Node.Owner)
	}
	var machines struct{ Data []struct{ Name string } }
	admin.want(200, "GET", "/v1/me/machines", nil, &machines)
	if len(machines.Data) != 1 || machines.Data[0].Name != "laptop" {
		t.Fatalf("machines %+v", machines)
	}

	// A key of nobody stays so.
	plain := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	plain = must[*cc.AuthKey](t)(e.admin.RotateAuthKey(ctx, "lab", plain.ID, cc.AuthKeyRotate{}))
	reg = must[*cc.RegisterResponse](t)(e.client(plain.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	if reg.Node.Owner != nil {
		t.Fatalf("owner %v, want none", *reg.Node.Owner)
	}
}
