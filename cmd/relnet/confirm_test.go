package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
)

// The confirmation table (Q14) with a fake terminal.
func TestCLI_Confirm(t *testing.T) {
	const summary = "node ana-mbp (100.64.0.9) will be deleted\n"
	for _, tc := range []struct {
		name   string
		byName bool
		yes    bool
		tty    bool
		input  string
		ok     bool
		err    string // substring of the error
		asked  bool
	}{
		{"yes, no tty", false, true, false, "", true, "", false},
		{"yes, tty", false, true, true, "n\n", true, "", false},
		{"tty y", false, false, true, "y\n", true, "", true},
		{"tty YES", false, false, true, "YES\n", true, "", true},
		{"tty empty = no", false, false, true, "\n", false, "not confirmed", true},
		{"tty n", false, false, true, "n\n", false, "not confirmed", true},
		{"tty other", false, false, true, "sure\n", false, "not confirmed", true},
		{"tty eof", false, false, true, "", false, "no answer", true},
		{"y without newline", false, false, true, "y", true, "", true},
		{"no tty, no -yes", false, false, false, "y\n", false, "-yes", false},
		{"name typed", true, false, true, "lab\n", true, "", true},
		{"name with spaces around", true, false, true, "  lab \n", true, "", true},
		{"name y is not the name", true, false, true, "y\n", false, "not confirmed", true},
		{"name wrong case", true, false, true, "LAB\n", false, "not confirmed", true},
		{"name, no tty", true, false, false, "lab\n", false, "-yes", false},
		{"name, -yes", true, true, false, "", true, "", false},
	} {
		var out strings.Builder
		p := prompt{in: strings.NewReader(tc.input), out: &out, tty: tc.tty}
		var err error
		if tc.byName {
			err = p.confirmName(summary, "network", "lab", tc.yes)
		} else {
			err = p.confirmYN(summary, "delete node ana-mbp?", tc.yes)
		}
		if tc.ok != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: err %v", tc.name, err)
		}
		asked := strings.Contains(out.String(), "[y/N]") || strings.Contains(out.String(), "to confirm")
		if asked != tc.asked {
			t.Errorf("%s: asked %v, out %q", tc.name, asked, out.String())
		}
		// The summary is always shown: on the terminal, or in the error.
		if !strings.Contains(out.String(), "ana-mbp (100.64.0.9)") && (err == nil || !strings.Contains(err.Error(), "ana-mbp (100.64.0.9)")) {
			t.Errorf("%s: summary not shown: out %q err %v", tc.name, out.String(), err)
		}
	}
}

func kKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// kRouter registers name in network and makes it advertise prefixes
// (approved by the admin).
func kRouter(t *testing.T, admin *cc.Client, network, name string, prefixes ...string) *cc.RegisterResponse {
	t.Helper()
	ctx := context.Background()
	k := mustK[*cc.AuthKey](t)(admin.CreateAuthKey(ctx, network, cc.AuthKeyCreate{}))
	r := mustK[*cc.RegisterResponse](t)((&cc.Client{BaseURL: admin.BaseURL, Token: k.Key}).Register(ctx, cc.RegisterRequest{PublicKey: kKey(), Name: name}))
	if len(prefixes) > 0 {
		node := &cc.Client{BaseURL: admin.BaseURL, Token: r.NodeKey}
		mustK[*cc.Node](t)(node.PatchSelf(ctx, cc.SelfUpdate{Capabilities: []string{"routes"}, AdvertisedRoutes: prefixes}))
		mustK[*cc.Node](t)(admin.ApproveRoutes(ctx, network, r.Node.ID, cc.RoutesApproval{Approved: prefixes}))
	}
	return r
}

func TestCLI_NodesRm(t *testing.T) {
	admin := kControl(t)
	ctx := context.Background()
	mustK[*cc.Network](t)(admin.CreateNetwork(ctx, "lab"))
	r1 := kRouter(t, admin, "lab", "r1", "10.20.0.0/24", "0.0.0.0/0")
	kRouter(t, admin, "lab", "r2", "10.20.0.0/24")
	kRouter(t, admin, "lab", "plain")
	if n := mustK[*cc.Node](t)(admin.GetNode(ctx, "lab", "r1")); !slices.Contains(n.Routes.Primary, "10.20.0.0/24") {
		t.Fatalf("r1 is not primary: %+v", n.Routes)
	}
	tty := func(in string) (prompt, *strings.Builder) {
		var out strings.Builder
		return prompt{in: strings.NewReader(in), out: &out, tty: true}, &out
	}
	var stderr strings.Builder

	// No terminal, no -yes: the summary in the error and the node stays.
	err := nodesRm(ctx, admin, "lab", []string{"r1"}, false, prompt{out: &stderr}, &stderr)
	if err == nil || !strings.Contains(err.Error(), "-yes") || !strings.Contains(err.Error(), "r1 ("+r1.Node.ID) ||
		!strings.Contains(err.Error(), "primary router for 10.20.0.0/24: fails over at once to r2") ||
		!strings.Contains(err.Error(), "exit node in use (0.0.0.0/0): nobody else serves it") {
		t.Fatalf("no tty: %v", err)
	}
	// Terminal, no.
	p, out := tty("n\n")
	if err := nodesRm(ctx, admin, "lab", []string{"r1"}, false, p, &stderr); !errors.Is(err, errNotConfirmed) || !strings.Contains(out.String(), "delete node r1? [y/N]") {
		t.Fatalf("tty no: %v %q", err, out.String())
	}
	mustK[*cc.Node](t)(admin.GetNode(ctx, "lab", "r1"))
	// Terminal, yes: deleted, and r2 takes over at once.
	p, _ = tty("y\n")
	if err := nodesRm(ctx, admin, "lab", []string{"r1"}, false, p, &stderr); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.GetNode(ctx, "lab", r1.Node.ID); err == nil {
		t.Fatal("r1 still there")
	}
	if n := mustK[*cc.Node](t)(admin.GetNode(ctx, "lab", "r2")); !slices.Contains(n.Routes.Primary, "10.20.0.0/24") {
		t.Fatalf("r2 did not take over: %+v", n.Routes)
	}
	// -yes by id; unknown node and usage errors.
	if err := nodesRm(ctx, admin, "lab", []string{"plain"}, true, prompt{out: &stderr}, &stderr); err != nil {
		t.Fatal(err)
	}
	var e *cc.Error
	if err := nodesRm(ctx, admin, "lab", []string{"ghost"}, true, prompt{out: &stderr}, &stderr); !errors.As(err, &e) || e.Status != http.StatusNotFound {
		t.Fatalf("unknown node: %v", err)
	}
	// 4.4: without -network, the server's only network ("lab").
	if err := nodesRm(ctx, admin, "", []string{"ghost"}, true, prompt{out: &stderr}, &stderr); !errors.As(err, &e) || e.Status != http.StatusNotFound {
		t.Fatalf("no -network: %v", err)
	}
	if err := nodesRm(ctx, admin, "lab", nil, true, prompt{out: &stderr}, &stderr); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("usage: %v", err)
	}
}

func TestCLI_NetworkRm(t *testing.T) {
	admin := kControl(t)
	ctx := context.Background()
	mustK[*cc.Network](t)(admin.CreateNetwork(ctx, "lab"))
	mustK[*cc.Network](t)(admin.CreateNetwork(ctx, "other"))
	kRouter(t, admin, "lab", "r1", "10.20.0.0/24")
	kRouter(t, admin, "lab", "a")
	mustK[*cc.APIToken](t)(admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab"}))
	mustK[*cc.APIToken](t)(admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "other"}))
	var stderr strings.Builder

	err := networkRm(ctx, admin, []string{"lab"}, false, prompt{out: &stderr}, &stderr)
	for _, want := range []string{"-yes", "network lab", "2 node(s), 1 of them routers", "2 auth key(s)", "1 API token(s)", "0 webhook(s)"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("no tty: lacks %q: %v", want, err)
		}
	}
	// y is not enough: the name has to be typed.
	var out strings.Builder
	if err := networkRm(ctx, admin, []string{"lab"}, false, prompt{in: strings.NewReader("y\n"), out: &out, tty: true}, &stderr); !errors.Is(err, errNotConfirmed) {
		t.Fatalf("y: %v", err)
	}
	mustK[*cc.Network](t)(admin.GetNetwork(ctx, "lab"))
	if err := networkRm(ctx, admin, []string{"lab"}, false, prompt{in: strings.NewReader("lab\n"), out: &out, tty: true}, &stderr); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.GetNetwork(ctx, "lab"); err == nil {
		t.Fatal("lab still there")
	}
	mustK[*cc.Network](t)(admin.GetNetwork(ctx, "other"))
	if err := networkRm(ctx, admin, []string{"other"}, true, prompt{out: &stderr}, &stderr); err != nil {
		t.Fatal(err)
	}
	if err := networkRm(ctx, admin, []string{"other"}, true, prompt{out: &stderr}, &stderr); err == nil {
		t.Fatal("deleted twice")
	}
	if err := networkRm(ctx, admin, nil, true, prompt{out: &stderr}, &stderr); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("usage: %v", err)
	}
}
