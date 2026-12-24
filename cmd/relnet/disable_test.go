package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

func errMembers() error {
	return &cc.Error{Status: 409, Code: "members_have_nodes", Detail: "…", NodesToDisable: []cc.MemberNodes{
		{User: "user:alice@x.com", UserID: "usr_a", Nodes: []cc.NodeRef{{ID: "node_1", Name: "laptop"}, {ID: "node_2", Name: "phone"}}},
		{User: "user:bob@x.com", UserID: "usr_b", Nodes: []cc.NodeRef{{ID: "node_3", Name: "bobpc"}}},
	}}
}

// M5.1: acl set/rollback on 409 members_have_nodes list the nodes, ask
// (or -yes) and repeat with ?disable_nodes=true; without a terminal and
// without -yes nothing is applied.
func TestDisableConfirm(t *testing.T) {
	type result struct {
		calls  []bool
		asked  []string
		out    string
		errMsg string
	}
	run := func(yes bool, confirmed []string, ask func(string) bool, first error) result {
		var r result
		var b strings.Builder
		askRec := ask
		if ask != nil {
			askRec = func(q string) bool { r.asked = append(r.asked, q); return ask(q) }
		}
		err := withDisableConfirm(&b, yes, confirmed, askRec, func(disable bool) error {
			r.calls = append(r.calls, disable)
			if !disable {
				return first
			}
			return nil
		})
		r.out = b.String()
		if err != nil {
			r.errMsg = err.Error()
		}
		return r
	}
	yesAsk := func(string) bool { return true }
	noAsk := func(string) bool { return false }

	// No conflict: applied once, nothing asked.
	if r := run(false, nil, noAsk, nil); !slices.Equal(r.calls, []bool{false}) || len(r.asked) != 0 || r.errMsg != "" {
		t.Fatalf("no conflict: %+v", r)
	}
	// Another error passes through.
	if r := run(true, nil, yesAsk, errors.New("boom")); r.errMsg != "boom" || len(r.calls) != 1 {
		t.Fatalf("other error: %+v", r)
	}
	// Terminal, yes.
	r := run(false, nil, yesAsk, errMembers())
	if !slices.Equal(r.calls, []bool{false, true}) || len(r.asked) != 1 || !strings.Contains(r.asked[0], "disable these 3 node(s)") || r.errMsg != "" {
		t.Fatalf("tty yes: %+v", r)
	}
	for _, want := range []string{"2 node(s) of user:alice@x.com will be disabled", "laptop (node_1), phone (node_2)", "1 node(s) of user:bob@x.com", "bobpc (node_3)"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
	// Terminal, no.
	if r := run(false, nil, noAsk, errMembers()); !slices.Equal(r.calls, []bool{false}) || r.errMsg != "not applied" {
		t.Fatalf("tty no: %+v", r)
	}
	// No terminal, no -yes: fails with the list, never retries.
	r = run(false, nil, nil, errMembers())
	if !slices.Equal(r.calls, []bool{false}) || !strings.Contains(r.errMsg, "-yes") || !strings.Contains(r.out, "laptop (node_1)") {
		t.Fatalf("no tty: %+v", r)
	}
	// -yes: no question.
	if r := run(true, nil, nil, errMembers()); !slices.Equal(r.calls, []bool{false, true}) || r.errMsg != "" || !strings.Contains(r.out, "bobpc") {
		t.Fatalf("-yes: %+v", r)
	}
	// Exactly the nodes already confirmed with the preview: no second question.
	if r := run(false, []string{"node_1", "node_2", "node_3"}, noAsk, errMembers()); !slices.Equal(r.calls, []bool{false, true}) || len(r.asked) != 0 {
		t.Fatalf("previewed: %+v", r)
	}
	// One more than previewed: asked again.
	if r := run(false, []string{"node_1", "node_2"}, noAsk, errMembers()); r.errMsg != "not applied" || len(r.asked) != 1 {
		t.Fatalf("more than previewed: %+v", r)
	}
}

func TestDisableTexts(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if s := nodeState(&cc.Node{}); s != "enabled" {
		t.Fatal(s)
	}
	n := &cc.Node{Disabled: &cc.NodeDisabled{At: at, Reason: "member_removed", By: "user:root@x.com"}}
	if s := nodeState(n); s != "disabled (member_removed)" {
		t.Fatal(s)
	}
	if s := disabledText(n.Disabled); !strings.Contains(s, "removed from the ACL's members") || !strings.Contains(s, "user:root@x.com") {
		t.Fatal(s)
	}
	if s := disabledText(&cc.NodeDisabled{At: at, Reason: "idp_group_removed", By: "idp"}); !strings.Contains(s, "identity provider group") {
		t.Fatal(s)
	}
	if disabledText(nil) != "" || countNodes(errMembers().(*cc.Error).NodesToDisable) != 3 {
		t.Fatal("nil / count")
	}
}
