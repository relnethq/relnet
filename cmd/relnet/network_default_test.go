package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
)

// 4.4 (U1): without -network, commands use the server's only network.
func TestDefaultNetwork(t *testing.T) {
	c := kControl(t)
	ctx := context.Background()

	var n string
	if err := resolveNetwork(ctx, c, &n); err == nil || !strings.Contains(err.Error(), "relnet network create") {
		t.Fatalf("no network: %q %v", n, err)
	}
	mustK[*cc.Network](t)(c.CreateNetwork(ctx, "lab"))
	if err := resolveNetwork(ctx, c, &n); err != nil || n != "lab" {
		t.Fatalf("one network: %q %v", n, err)
	}
	n = "other"
	if err := resolveNetwork(ctx, c, &n); err != nil || n != "other" {
		t.Fatalf("-network given: %q %v", n, err)
	}

	// A real command without -network.
	mustK[*cc.AuthKey](t)(c.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Description: "k1"}))
	var out bytes.Buffer
	if err := authKeyCmd(ctx, c, authKeyOpts{sub: "list"}, &out, &bytes.Buffer{}); err != nil || !strings.Contains(out.String(), "k1") {
		t.Fatalf("authkey list: %v\n%s", err, out.String())
	}

	// A 401 while listing keeps its hint.
	n = ""
	err := resolveNetwork(ctx, &cc.Client{BaseURL: c.BaseURL}, &n)
	if err == nil || failHint(err) == "" {
		t.Fatalf("401: %v, hint %q", err, failHint(err))
	}

	// More than one (a server from before the limit, or a future one).
	two := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"net_a","name":"a"},{"id":"net_b","name":"b"}],"next_cursor":null}`))
	}))
	defer two.Close()
	n = ""
	err = resolveNetwork(ctx, &cc.Client{BaseURL: two.URL}, &n)
	if err == nil || !strings.Contains(err.Error(), "-network is required") || !strings.Contains(err.Error(), "a, b") {
		t.Fatalf("two networks: %q %v", n, err)
	}
}
