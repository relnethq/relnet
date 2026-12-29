package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
)

func TestCLI_Token(t *testing.T) {
	admin := kControl(t)
	ctx := context.Background()
	mustK[*cc.Network](t)(admin.CreateNetwork(ctx, "lab"))
	mustK[*cc.Network](t)(admin.CreateNetwork(ctx, "other"))
	run := func(c *cc.Client, o tokenOpts) (string, string, error) {
		var out, errb bytes.Buffer
		err := tokenCmd(ctx, c, o, &out, &errb)
		return out.String(), errb.String(), err
	}

	// create: the secret alone on stdout, once.
	out, info, err := run(admin, tokenOpts{sub: "create", req: cc.APITokenCreate{Network: "lab", TTL: "30d", Description: "ci"}})
	labSecret := strings.TrimSpace(out)
	if err != nil || !strings.HasPrefix(labSecret, "rlt_") || strings.Count(out, "\n") != 1 || !strings.Contains(info, "network lab") {
		t.Fatalf("create: %v\nstdout %q\nstderr %q", err, out, info)
	}
	out, _, err = run(admin, tokenOpts{sub: "create", req: cc.APITokenCreate{Network: "other"}, json: true})
	var other cc.APIToken
	if err != nil || json.Unmarshal([]byte(out), &other) != nil || !strings.HasPrefix(other.Token, "rlt_") {
		t.Fatalf("create -json: %v\n%s", err, out)
	}

	// list: columns, network names, no secrets (table or -json).
	out, _, err = run(admin, tokenOpts{sub: "list"})
	if err != nil || !strings.HasPrefix(out, "ID") || !strings.Contains(strings.SplitN(out, "\n", 2)[0], "LAST USED") ||
		!strings.Contains(out, "(server)") || !strings.Contains(out, "lab") || !strings.Contains(out, "ci") {
		t.Fatalf("list:\n%s", out)
	}
	for _, j := range []bool{false, true} {
		out, _, _ = run(admin, tokenOpts{sub: "list", json: j})
		if strings.Contains(out, labSecret) || strings.Contains(out, other.Token) || strings.Contains(out, admin.Token) || strings.Contains(out, `"token"`) {
			t.Fatalf("list (json %v) shows a secret:\n%s", j, out)
		}
	}

	// A network token sees only its network's tokens; another network's is 404.
	lab := &cc.Client{BaseURL: admin.BaseURL, Token: labSecret}
	var toks []cc.APIToken
	out, _, err = run(lab, tokenOpts{sub: "list", json: true})
	if err != nil || json.Unmarshal([]byte(out), &toks) != nil || len(toks) != 1 || toks[0].NetworkID == nil {
		t.Fatalf("network token list: %v\n%s", err, out)
	}
	_, _, err = run(lab, tokenOpts{sub: "revoke", pos: []string{other.ID}})
	if e := (*cc.Error)(nil); !errors.As(err, &e) || e.Status != http.StatusNotFound {
		t.Fatalf("revoke another network's token: %v", err)
	}
	// A network token cannot create a server token.
	if _, _, err = run(lab, tokenOpts{sub: "create"}); err == nil {
		t.Fatal("network token created a server token")
	}

	// An agent token: list and whoami say so.
	out, info, err = run(admin, tokenOpts{sub: "create", req: cc.APITokenCreate{Network: "lab", Subject: "agent:bot"}})
	if err != nil || !strings.HasPrefix(out, "rlg_") || !strings.Contains(info, "only asks for access as agent:bot") {
		t.Fatalf("create -subject: %v %q %q", err, out, info)
	}
	w := mustK[*cc.Whoami](t)((&cc.Client{BaseURL: admin.BaseURL, Token: strings.TrimSpace(out)}).Whoami(ctx))
	if s := describeWhoami(w); !strings.Contains(s, "only asks for access as agent:bot") {
		t.Errorf("whoami: %s", s)
	}
	if out, _, err = run(admin, tokenOpts{sub: "list"}); err != nil || !strings.Contains(out, "agent:bot") {
		t.Fatalf("list: %v\n%s", err, out)
	}

	// revoke: the token stops working.
	if _, info, err = run(admin, tokenOpts{sub: "revoke", pos: []string{other.ID}}); err != nil || !strings.Contains(info, "revoked") {
		t.Fatalf("revoke: %v %q", err, info)
	}
	if _, err := (&cc.Client{BaseURL: admin.BaseURL, Token: other.Token}).ListNetworks(ctx); err == nil {
		t.Fatal("revoked token still works")
	}
	for _, o := range []tokenOpts{{sub: "revoke"}, {sub: "list", pos: []string{"x"}}, {sub: "create", pos: []string{"x"}}} {
		if _, _, err := run(admin, o); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%+v: %v", o, err)
		}
	}
}
