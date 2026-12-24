package acl

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// G2: idp:<g> members of groups (docs/PROTOCOL-M5.md "Groups").

const idpDoc = `{"groups": {"group:dbas": ["idp:dba-team", "user:bob@x.com", "idp:/eng/ops"], "group:empty": ["idp:nobody"]},
 "tag_owners": {"tag:db": ["group:dbas"]},
 "members":    ["group:dbas"],
 "rules": [{"id": "dbas", "src": ["group:dbas"], "dst": ["tag:db"], "ports": [5432]},
           {"id": "none", "src": ["group:empty"], "dst": ["tag:db"], "ports": [22]}],
 "tests": [{"from": "user:alice@x.com", "to": "tag:db", "port": 5432, "expect": "allow"}]}`

func idpMembers(m map[string][]string) func(string) []string {
	return func(g string) []string { return m[g] }
}

func TestGRP_Resolve(t *testing.T) {
	d := mustParse(t, idpDoc)
	before := string(Canonical(d))
	r := Resolve(d, idpMembers(map[string][]string{
		"dba-team": {"user:alice@x.com", "user:bob@x.com"},
		"/eng/ops": {"user:carol@x.com", "user:alice@x.com"},
		"DBA-team": {"user:mallory@x.com"}, // case matters
	}))
	if got := r.Groups["group:dbas"]; !slices.Equal(got, []string{"user:alice@x.com", "user:bob@x.com", "user:carol@x.com"}) {
		t.Fatalf("group:dbas = %q", got)
	}
	if got := r.Groups["group:empty"]; got == nil || len(got) != 0 {
		t.Fatalf("group:empty = %#v (must stay defined and empty)", got)
	}
	if string(Canonical(d)) != before {
		t.Fatal("Resolve modified its input")
	}
	// What resolves is what Compile, MayJoin, OwnsTag and RunTests see.
	if !MayJoin(r, "user:alice@x.com") || !OwnsTag(r, "user:carol@x.com", "tag:db") || MayJoin(r, "user:mallory@x.com") {
		t.Fatal("MayJoin/OwnsTag on the resolved document")
	}
	if MayJoin(d, "user:alice@x.com") {
		t.Fatal("an unresolved idp: member let someone in")
	}
	if res := RunTests(r, 1); len(res) != 1 || !res[0].Passed {
		t.Fatalf("tests on the resolved document: %+v", res)
	}
	if res := RunTests(d, 1); len(res) != 1 || res[0].Passed {
		t.Fatalf("tests on the unresolved document: %+v", res)
	}
	var subjects []string
	for _, g := range Compile(r, 1) {
		subjects = append(subjects, g.Subject)
	}
	if !slices.Equal(subjects, []string{"user:alice@x.com", "user:bob@x.com", "user:carol@x.com"}) {
		t.Fatalf("compiled subjects %q", subjects)
	}
	// Nobody (nil members, or groups nobody has): only the user: members.
	for _, f := range []func(string) []string{nil, idpMembers(nil)} {
		r := Resolve(d, f)
		if got := r.Groups["group:dbas"]; !slices.Equal(got, []string{"user:bob@x.com"}) {
			t.Fatalf("nobody: %q", got)
		}
		for _, g := range Compile(r, 1) {
			if strings.HasPrefix(g.Subject, IdPPrefix) {
				t.Fatalf("idp: reached a grant: %+v", g)
			}
		}
	}
	if Resolve(nil, nil) != nil {
		t.Fatal("Resolve(nil)")
	}
}

// What the provider side returns can only add people: anything that is
// not user:<email> is dropped.
func TestGRP_ResolveOnlyPeople(t *testing.T) {
	d := mustParse(t, idpDoc)
	r := Resolve(d, idpMembers(map[string][]string{"dba-team": {
		"tag:db", "group:dbas", "node:db1", "*", "idp:dba-team", "user:", "user:Alice@X.com", "alice@x.com", "user:ok@x.com"}}))
	if got := r.Groups["group:dbas"]; !slices.Equal(got, []string{"user:ok@x.com", "user:bob@x.com"}) {
		t.Fatalf("group:dbas = %q", got)
	}
}

// A document without idp: members resolves to the same document: ACL
// tests with group: of user: members do not depend on the provider.
func TestGRP_ResolveWithoutIdP(t *testing.T) {
	d := mustParse(t, example)
	r := Resolve(d, func(string) []string { t.Fatal("members called without idp: members"); return nil })
	if !bytes.Equal(Canonical(d), Canonical(r)) || UsesIdP(d) || !UsesIdP(mustParse(t, idpDoc)) {
		t.Fatal("no idp: members, different document")
	}
	if fmt.Sprint(RunTests(d, 3)) != fmt.Sprint(RunTests(r, 3)) {
		t.Fatal("tests changed")
	}
}

// idp: is only valid inside groups (and as a test's from/to: someone in
// that provider group), with the frozen name rules.
func TestGRP_ParseIdP(t *testing.T) {
	for _, bad := range []string{
		`{"members": ["idp:dba-team"]}`,
		`{"tag_owners": {"tag:db": ["idp:dba-team"]}}`,
		`{"rules": [{"src": ["idp:dba-team"], "dst": ["*"], "all_ports": true}]}`,
		`{"rules": [{"src": ["*"], "dst": ["idp:dba-team"], "all_ports": true}]}`,
		`{"tests": [{"from": "idp:dba team", "to": "*", "port": 22, "expect": "deny"}]}`,
		`{"auto_approvers": {"exit_node": ["idp:dba-team"]}}`,
		`{"groups": {"group:a": ["idp:"]}}`,
		`{"groups": {"group:a": ["idp:dba team"]}}`,
		`{"groups": {"group:a": ["idp:` + strings.Repeat("x", 257) + `"]}}`,
		`{"groups": {"group:a": ["idp:a\tb"]}}`,
	} {
		if _, ps := Parse([]byte(bad)); len(ps) == 0 {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, good := range []string{"dba-team", "/dba-team", "3f2a1b7c-0d4e-4f5a-9b8c-7d6e5f4a3b2c", "DBA-Team", "grüpo", "a|b", strings.Repeat("x", 256)} {
		if _, ps := Parse([]byte(`{"groups": {"group:a": ["idp:` + good + `"]}}`)); len(ps) > 0 {
			t.Errorf("refused idp:%s: %+v", good, ps)
		}
	}
}

// A test can name a provider group instead of a person ("from":
// "idp:<g>": someone in g and nothing else), before and after Resolve, and
// that synthetic person never reaches a compiled grant.
func TestGRP_TestsFromIdPGroup(t *testing.T) {
	const doc = `{"groups": {"group:dbas": ["idp:dba-team"], "group:ops": ["idp:/eng/ops", "user:bob@x.com"]},
	 "rules": [{"id": "dbas", "src": ["group:dbas"], "dst": ["tag:db"], "ports": [5432]},
	           {"id": "ops", "src": ["group:ops"], "dst": ["tag:db"], "ports": [22]}],
	 "tests": [{"from": "idp:dba-team", "to": "tag:db", "port": 5432, "expect": "allow"},
	           {"from": "idp:dba-team", "to": "tag:db", "port": 22, "expect": "deny"},
	           {"from": "idp:/eng/ops", "to": "tag:db", "port": 22, "expect": "allow"},
	           {"from": "idp:DBA-team", "to": "tag:db", "port": 5432, "expect": "deny"},
	           {"from": "idp:nobody", "to": "tag:db", "port": 5432, "expect": "deny"},
	           {"from": "tag:db", "to": "idp:/eng/ops", "port": 22, "expect": "deny"}]}`
	d := mustParse(t, doc)
	r := Resolve(d, idpMembers(map[string][]string{"dba-team": {"user:alice@x.com"}}))
	for name, doc := range map[string]*Doc{"unresolved": d, "resolved": r, "resolved to nobody": Resolve(d, nil)} {
		for _, res := range RunTests(doc, 1) {
			if !res.Passed {
				t.Errorf("%s: test %d got %s", name, res.Index, res.Got)
			}
		}
	}
	for _, g := range Compile(r, 1) {
		if strings.Contains(g.Subject, "~") {
			t.Fatalf("a synthetic test person reached a grant: %+v", g)
		}
	}
	if MayJoin(r, idpTestOwner("dba-team")) && !slices.Contains(r.Groups["group:dbas"], "user:alice@x.com") {
		t.Fatal("resolution")
	}
}
