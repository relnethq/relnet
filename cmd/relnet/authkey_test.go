package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
)

// kControl is an in-process control server and its admin client.
func kControl(t *testing.T) *cc.Client {
	t.Helper()
	db, err := control.OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "c.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	srv := control.New(control.Config{DB: db, Logger: log.New(io.Discard, "", 0)})
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	tok, err := srv.Bootstrap(context.Background())
	if err != nil || tok == "" {
		t.Fatalf("bootstrap: %q %v", tok, err)
	}
	return &cc.Client{BaseURL: hs.URL, Token: tok}
}

func mustK[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func TestCLI_AuthKey(t *testing.T) {
	c := kControl(t)
	ctx := context.Background()
	mustK[*cc.Network](t)(c.CreateNetwork(ctx, "lab"))
	k := mustK[*cc.AuthKey](t)(c.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true, Tags: []string{"ci"}, TTL: "7d", Description: "runners"}))
	run := func(o authKeyOpts) (string, string, error) {
		var out, errb bytes.Buffer
		o.network = "lab"
		err := authKeyCmd(ctx, c, o, &out, &errb)
		return out.String(), errb.String(), err
	}

	// list: table and -json, never a secret.
	out, _, err := run(authKeyOpts{sub: "list"})
	if err != nil || !strings.Contains(out, k.ID) || !strings.Contains(out, "reusable") || !strings.Contains(out, "runners") || strings.Contains(out, k.Key) {
		t.Fatalf("list: %v\n%s", err, out)
	}
	out, _, err = run(authKeyOpts{sub: "list", json: true})
	var keys []cc.AuthKey
	if err != nil || json.Unmarshal([]byte(out), &keys) != nil || len(keys) != 1 || keys[0].Key != "" || strings.Contains(out, `"key"`) {
		t.Fatalf("list -json: %v\n%s", err, out)
	}
	// get.
	if out, _, err = run(authKeyOpts{sub: "get", pos: []string{k.ID}}); err != nil || !strings.Contains(out, "active") || strings.Contains(out, k.Key) {
		t.Fatalf("get: %v\n%s", err, out)
	}
	// rotate: the new secret on stdout, alone, once.
	out, info, err := run(authKeyOpts{sub: "rotate", pos: []string{k.ID}, grace: "1h"})
	secret := strings.TrimSpace(out)
	if err != nil || !strings.HasPrefix(secret, "rla_") || strings.Count(out, "\n") != 1 || !strings.Contains(info, "keeps working for 1h") {
		t.Fatalf("rotate: %v\nstdout %q\nstderr %q", err, out, info)
	}
	if out, _, _ = run(authKeyOpts{sub: "list", json: true}); strings.Contains(out, secret) {
		t.Fatal("list -json shows the rotated secret")
	}
	// The rotated key does not rotate twice.
	if _, _, err = run(authKeyOpts{sub: "rotate", pos: []string{k.ID}}); err == nil {
		t.Fatal("second rotate of the same key worked")
	}
	keys = mustK[[]cc.AuthKey](t)(c.ListAuthKeys(ctx, "lab"))
	nw := keys[1].ID
	// rotate -json carries the secret (the only time); grace 0 by default.
	out, _, err = run(authKeyOpts{sub: "rotate", pos: []string{nw}, json: true})
	var got cc.AuthKey
	if err != nil || json.Unmarshal([]byte(out), &got) != nil || !strings.HasPrefix(got.Key, "rla_") {
		t.Fatalf("rotate -json: %v\n%s", err, out)
	}
	if g := mustK[*cc.AuthKey](t)(c.GetAuthKey(ctx, "lab", nw)); g.Status != "expired" {
		t.Fatalf("default grace: old key %s", g.Status)
	}
	// revoke.
	if _, info, err = run(authKeyOpts{sub: "revoke", pos: []string{got.ID}}); err != nil || !strings.Contains(info, "revoked") {
		t.Fatalf("revoke: %v %q", err, info)
	}
	if g := mustK[*cc.AuthKey](t)(c.GetAuthKey(ctx, "lab", got.ID)); g.Status != "revoked" {
		t.Fatalf("after revoke: %s", g.Status)
	}
	// Usage errors.
	for _, o := range []authKeyOpts{{sub: "get"}, {sub: "revoke", pos: []string{"a", "b"}}, {sub: "list", pos: []string{"x"}}} {
		if _, _, err := run(o); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%+v: %v", o, err)
		}
	}
	// 4.4: without -network, the server's only network.
	if err := authKeyCmd(ctx, c, authKeyOpts{sub: "list"}, io.Discard, io.Discard); err != nil {
		t.Errorf("no -network: %v", err)
	}
}
