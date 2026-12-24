package acl

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"relnet/internal/policy"
)

const example = `{"groups":     {"group:dbas": ["user:alice@x.com"]},
 "tag_owners": {"tag:db": ["group:dbas"]},
 "members":    ["group:dbas"],
 "rules": [{"id": "ci-db", "description": "ci a postgres", "src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]}],
 "tests": [{"from": "tag:ci", "to": "tag:db", "port": 5432, "expect": "allow"},
           {"from": "tag:ci", "to": "tag:db", "port": 22,   "expect": "deny"}]}`

func mustParse(t testing.TB, s string) *Doc {
	t.Helper()
	d, ps := Parse([]byte(s))
	if len(ps) > 0 || d == nil {
		t.Fatalf("Parse: %+v", ps)
	}
	return d
}

func TestParseExample(t *testing.T) {
	d := mustParse(t, example)
	if len(d.Rules) != 1 || d.Rules[0].ID != "ci-db" || len(d.Tests) != 2 || d.Groups["group:dbas"][0] != "user:alice@x.com" {
		t.Fatalf("%+v", d)
	}
	if got := mustParse(t, `{}`); got == nil || len(got.Rules) != 0 {
		t.Fatal("empty document")
	}
	if got := mustParse(t, `{"rules": [], "groups": {"group:empty": null}}`); got.Groups["group:empty"] == nil {
		t.Fatal("a null group is an empty, defined group")
	}
}

func TestParseErrors(t *testing.T) {
	rule := func(r string) string { return `{"rules": [` + r + `]}` }
	cases := []struct {
		name, doc, path, msg string
	}{
		{"unknown field", `{"rulez": []}`, "", "unknown field"},
		{"unknown rule field", rule(`{"src": ["*"], "dst": ["*"], "ports": [1], "proto": "tcp"}`), "", "unknown field"},
		{"trailing data", `{} {}`, "", "trailing"},
		{"not json", `{"rules": [}`, "", "invalid JSON"},
		{"wrong type", `{"rules": {}}`, "rules", "invalid JSON"},
		{"src empty", rule(`{"src": [], "dst": ["*"], "ports": [1]}`), "rules[0].src", "at least one"},
		{"dst missing", rule(`{"src": ["*"], "ports": [1]}`), "rules[0].dst", "at least one"},
		{"bad selector", rule(`{"src": ["ci"], "dst": ["*"], "ports": [1]}`), "rules[0].src[0]", "not a selector"},
		{"unknown kind", rule(`{"src": ["agent:x"], "dst": ["*"], "ports": [1]}`), "rules[0].src[0]", "unknown selector kind"},
		{"bad tag", rule(`{"src": ["tag:CI"], "dst": ["*"], "ports": [1]}`), "rules[0].src[0]", "DNS label"},
		{"bad node", rule(`{"src": ["*"], "dst": ["node:a_b"], "ports": [1]}`), "rules[0].dst[0]", "DNS label"},
		{"uppercase email", rule(`{"src": ["user:Alice@x.com"], "dst": ["*"], "ports": [1]}`), "rules[0].src[0]", "lowercase email"},
		{"email without @", rule(`{"src": ["user:alice"], "dst": ["*"], "ports": [1]}`), "rules[0].src[0]", "lowercase email"},
		{"group in dst", `{"groups": {"group:g": []}, "rules": [{"src": ["*"], "dst": ["group:g"], "ports": [1]}]}`, "rules[0].dst[0]", "only allowed in src"},
		{"undefined group", rule(`{"src": ["group:nope"], "dst": ["*"], "ports": [1]}`), "rules[0].src[0]", "undefined group"},
		{"nested group", `{"groups": {"group:a": ["group:b"], "group:b": []}}`, "groups.group:a[0]", "do not nest"},
		{"bad group name", `{"groups": {"dbas": []}}`, "groups.dbas", "group:<"},
		{"group member not user", `{"groups": {"group:a": ["tag:x"]}}`, "groups.group:a[0]", "not allowed"},
		{"bad tag owner key", `{"tag_owners": {"db": []}}`, "tag_owners.db", "tag:<"},
		{"tag owner is a tag", `{"tag_owners": {"tag:db": ["tag:ci"]}}`, "tag_owners.tag:db[0]", "not allowed"},
		{"member undefined group", `{"members": ["group:x"]}`, "members[0]", "undefined group"},
		{"member *", `{"members": ["*"]}`, "members[0]", "not allowed"},
		{"ports and all_ports", rule(`{"src": ["*"], "dst": ["*"], "ports": [1], "all_ports": true}`), "rules[0]", "exclusive"},
		{"no ports", rule(`{"src": ["*"], "dst": ["*"]}`), "rules[0].ports", "between 1"},
		{"port 0", rule(`{"src": ["*"], "dst": ["*"], "ports": [0]}`), "rules[0].ports[0]", "not a port"},
		{"port 65536", rule(`{"src": ["*"], "dst": ["*"], "ports": [65536]}`), "rules[0].ports[0]", "not a port"},
		{"repeated port", rule(`{"src": ["*"], "dst": ["*"], "ports": [22, 22]}`), "rules[0].ports[1]", "repeated"},
		{"bad id", rule(`{"id": "Ci_DB", "src": ["*"], "dst": ["*"], "ports": [1]}`), "rules[0].id", "DNS label"},
		{"duplicate id", rule(`{"id": "x", "src": ["*"], "dst": ["*"], "ports": [1]}, {"id": "x", "src": ["*"], "dst": ["*"], "ports": [2]}`), "rules[0].id", "duplicate"},
		{"explicit id equal to an index", rule(`{"id": "1", "src": ["*"], "dst": ["*"], "ports": [1]}, {"src": ["*"], "dst": ["*"], "ports": [2]}`), "rules[0].id", "duplicate"},
		{"long description", rule(`{"description": "` + strings.Repeat("x", 201) + `", "src": ["*"], "dst": ["*"], "ports": [1]}`), "rules[0].description", "200"},
		{"test with group", `{"groups": {"group:g": []}, "tests": [{"from": "group:g", "to": "*", "port": 1, "expect": "allow"}]}`, "tests[0].from", "only allowed"},
		{"test bad port", `{"tests": [{"from": "*", "to": "*", "port": 0, "expect": "allow"}]}`, "tests[0].port", "between"},
		{"test bad expect", `{"tests": [{"from": "*", "to": "*", "port": 1, "expect": "maybe"}]}`, "tests[0].expect", "allow or deny"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, ps := Parse([]byte(tc.doc))
			if d != nil || len(ps) == 0 {
				t.Fatalf("accepted: %+v", d)
			}
			for _, p := range ps {
				if p.Path == tc.path && strings.Contains(p.Message, tc.msg) {
					return
				}
			}
			t.Fatalf("want %q at %q, got %+v", tc.msg, tc.path, ps)
		})
	}
}

func TestParseLimits(t *testing.T) {
	big := `{"rules": [` + strings.Repeat(`{"src": ["*"], "dst": ["*"], "ports": [1]},`, 1001)
	big = strings.TrimSuffix(big, ",") + `]}`
	if _, ps := Parse([]byte(big)); len(ps) == 0 || ps[0].Path != "rules" {
		t.Fatalf("1001 rules: %+v", ps)
	}
	var groups []string
	for i := range 201 {
		groups = append(groups, fmt.Sprintf(`"group:g%d": []`, i))
	}
	if _, ps := Parse([]byte(`{"groups": {` + strings.Join(groups, ",") + `}}`)); len(ps) == 0 || ps[0].Path != "groups" {
		t.Fatalf("201 groups: %+v", ps)
	}
	tests := `{"tests": [` + strings.TrimSuffix(strings.Repeat(`{"from": "*", "to": "*", "port": 1, "expect": "deny"},`, 501), ",") + `]}`
	if _, ps := Parse([]byte(tests)); len(ps) == 0 || ps[0].Path != "tests" {
		t.Fatalf("501 tests: %+v", ps)
	}
	huge := `{"rules": [], "groups": {"group:g": ["user:` + strings.Repeat("a", MaxBytes) + `@x.com"]}}`
	if _, ps := Parse([]byte(huge)); len(ps) != 1 || !strings.Contains(ps[0].Message, "256 KiB") {
		t.Fatalf("huge: %+v", ps)
	}
}

func TestUndefinedTags(t *testing.T) {
	d := mustParse(t, `{"tag_owners": {"tag:db": []},
		"rules": [{"src": ["tag:ci", "tag:db"], "dst": ["tag:web"], "ports": [80]}],
		"tests": [{"from": "tag:ci", "to": "tag:nope", "port": 80, "expect": "deny"}]}`)
	ps := UndefinedTags(d, func(tag string) bool { return tag == "ci" })
	var paths []string
	for _, p := range ps {
		paths = append(paths, p.Path)
	}
	if !slices.Equal(paths, []string{"rules[0].dst[0]", "tests[0].to"}) {
		t.Fatalf("%+v", ps)
	}
}

func TestCanonical(t *testing.T) {
	a := mustParse(t, `{"rules": [{"src": ["*"], "dst": ["tag:x"], "ports": [1]}], "groups": {"group:b": ["user:b@x.com"], "group:a": []}}`)
	b := mustParse(t, `{"groups": {"group:a": null, "group:b": ["user:b@x.com"]}, "members": [], "rules": [{"dst": ["tag:x"], "ports": [1], "src": ["*"]}], "tests": []}`)
	if !bytes.Equal(Canonical(a), Canonical(b)) {
		t.Fatalf("\n%s\n%s", Canonical(a), Canonical(b))
	}
	if got := string(Canonical(nil)); got != `{"groups":{},"tag_owners":{},"members":[],"rules":[],"tests":[]}` {
		t.Fatalf("empty: %s", got)
	}
	again := mustParse(t, string(Canonical(a)))
	if !bytes.Equal(Canonical(again), Canonical(a)) {
		t.Fatal("canonical does not round-trip")
	}
}

func TestCompile(t *testing.T) {
	d := mustParse(t, `{"groups": {"group:dbas": ["user:a@x.com", "user:b@x.com"]},
		"rules": [{"id": "db", "src": ["group:dbas", "user:a@x.com"], "dst": ["tag:db", "tag:db"], "ports": [5433, 5432]},
		          {"src": ["*"], "dst": ["node:web"], "all_ports": true}]}`)
	gs := Compile(d, 7)
	var got []string
	for _, g := range gs {
		if !g.Permanent || !g.Active || g.Source != policy.SourceACL {
			t.Fatalf("grant %+v", g)
		}
		got = append(got, fmt.Sprintf("%s %s→%s %v all=%v", g.ID, g.Subject, g.Target, g.Ports, g.All))
	}
	want := []string{
		"v7:db user:a@x.com→tag:db [5432 5433] all=false",
		"v7:db user:b@x.com→tag:db [5432 5433] all=false",
		"v7:1 *→node:web [] all=true",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if Compile(nil, 1) != nil {
		t.Fatal("nil doc")
	}
}

func TestRunTests(t *testing.T) {
	d := mustParse(t, example)
	for _, r := range RunTests(d, 1) {
		if !r.Passed {
			t.Fatalf("example: %+v", r)
		}
	}
	d = mustParse(t, `{"groups": {"group:dbas": ["user:alice@x.com"]},
		"rules": [{"src": ["group:dbas"], "dst": ["tag:db"], "ports": [5432]},
		          {"src": ["*"], "dst": ["node:web"], "all_ports": true},
		          {"src": ["tag:db"], "dst": ["tag:db"], "ports": [5432]},
		          {"src": ["tag:mon"], "dst": ["*"], "ports": [9100]}],
		"tests": [
			{"from": "user:alice@x.com", "to": "tag:db", "port": 5432, "expect": "allow"},
			{"from": "user:bob@x.com", "to": "tag:db", "port": 5432, "expect": "deny"},
			{"from": "tag:ci", "to": "node:web", "port": 443, "expect": "allow"},
			{"from": "*", "to": "node:web", "port": 1, "expect": "allow"},
			{"from": "tag:db", "to": "tag:db", "port": 5432, "expect": "allow"},
			{"from": "tag:mon", "to": "user:alice@x.com", "port": 9100, "expect": "allow"},
			{"from": "tag:db", "to": "user:alice@x.com", "port": 5432, "expect": "deny"},
			{"from": "tag:ci", "to": "tag:db", "port": 5432, "expect": "allow"},
			{"from": "user:alice@x.com", "to": "tag:db", "port": 22, "expect": "allow"}]}`)
	got := RunTests(d, 3)
	want := []bool{true, true, true, true, true, true, true, false, false}
	for i, r := range got {
		if r.Index != i || r.Passed != want[i] {
			t.Errorf("test %d: %+v, want passed=%v", i, r, want[i])
		}
		if r.Passed == (d.Tests[i].Expect != r.Got) {
			t.Errorf("test %d: got %s expect %s passed %v", i, r.Got, d.Tests[i].Expect, r.Passed)
		}
	}
	if rs := RunTests(nil, 1); rs == nil || len(rs) != 0 {
		t.Fatal("nil doc")
	}
}

// refAllows is the ACL's meaning written plainly for a test: some rule's
// src (groups expanded) names the from selector or is *, its dst names
// the to selector or is *, and it covers port.
func refAllows(d *Doc, t Test) bool {
	for _, r := range d.Rules {
		src := false
		for _, s := range r.Src {
			if s == "*" || s == t.From || (strings.HasPrefix(s, "group:") && slices.Contains(d.Groups[s], t.From)) {
				src = true
			}
		}
		dst := slices.Contains(r.Dst, "*") || slices.Contains(r.Dst, t.To)
		if src && dst && (r.AllPorts || slices.Contains(r.Ports, t.Port)) {
			return true
		}
	}
	return false
}

func randomDoc(r *rand.Rand) *Doc {
	sels := []string{"*", "tag:a", "tag:b", "node:x", "node:y", "user:u@x.com", "user:v@x.com"}
	d := &Doc{Groups: map[string][]string{"group:g": {"user:u@x.com"}, "group:h": {}}}
	for i := range r.IntN(6) {
		rule := Rule{ID: fmt.Sprintf("r%d", i)}
		for range 1 + r.IntN(2) {
			if r.IntN(4) == 0 {
				rule.Src = append(rule.Src, []string{"group:g", "group:h"}[r.IntN(2)])
			} else {
				rule.Src = append(rule.Src, sels[r.IntN(len(sels))])
			}
		}
		for range 1 + r.IntN(2) {
			rule.Dst = append(rule.Dst, sels[r.IntN(len(sels))])
		}
		if r.IntN(4) == 0 {
			rule.AllPorts = true
		} else {
			rule.Ports = []int{1 + r.IntN(3)}
		}
		d.Rules = append(d.Rules, rule)
	}
	for range 10 {
		d.Tests = append(d.Tests, Test{From: sels[r.IntN(len(sels))], To: sels[r.IntN(len(sels))], Port: 1 + r.IntN(4), Expect: Allow})
	}
	return d
}

// TestRunTestsMatchesReference: RunTests (through policy.Compute) agrees
// with the plain reading of the document on random documents.
func TestRunTestsMatchesReference(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 500 {
		d := randomDoc(r)
		b, _ := json.Marshal(d)
		if _, ps := Parse(b); len(ps) > 0 {
			t.Fatalf("random doc invalid: %+v\n%s", ps, b)
		}
		for i, res := range RunTests(d, 1) {
			want := Deny
			if refAllows(d, d.Tests[i]) {
				want = Allow
			}
			if res.Got != want {
				t.Fatalf("test %+v: got %s want %s\n%s", d.Tests[i], res.Got, want, b)
			}
		}
	}
}

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func liveNode(name string, tags ...string) policy.Node {
	return policy.Node{ID: "node_" + name, Name: name, IP: netip.MustParseAddr("100.64.0.1"), Tags: tags}
}

func TestDiff(t *testing.T) {
	ci, db, web, lone := liveNode("ci", "ci"), liveNode("db", "db"), liveNode("web", "web"), liveNode("lone")
	gone := liveNode("gone", "ci")
	gone.ExpiresAt = &t0
	bot := liveNode("bot")
	subj, acc := "agent:bot", "acc1"
	bot.Subject, bot.AccessID = &subj, &acc
	live := []policy.Node{ci, db, web, lone, gone, bot}
	access := policy.Grant{ID: "acc1", Subject: "agent:bot", Target: "node:web", Ports: []int{80}, ExpiresAt: t0.Add(time.Hour), Active: true}
	compile := func(s string) []policy.Grant { return append(Compile(mustParse(t, s), 1), access) }

	none := compile(`{}`)
	ciDB := compile(`{"rules": [{"src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]}]}`)
	ciDBAll := compile(`{"rules": [{"src": ["tag:ci"], "dst": ["tag:db"], "all_ports": true}]}`)
	ciDB22 := compile(`{"rules": [{"src": ["tag:ci"], "dst": ["tag:db"], "ports": [22, 5432]}, {"src": ["tag:db"], "dst": ["tag:ci"], "ports": [1]}]}`)

	str := func(ps []Pair) string {
		var out []string
		for _, p := range ps {
			out = append(out, fmt.Sprintf("%s→%s all=%v %v", p.From, p.To, p.All, p.Ports))
		}
		return strings.Join(out, "; ")
	}
	cases := []struct {
		name                     string
		pol                      string
		before, after            []policy.Grant
		added, removed, isolated string
	}{
		{"add a rule", policy.Grants, none, ciDB, "ci→db all=false [5432]", "", "lone"},
		{"remove it", policy.Grants, ciDB, none, "", "ci→db all=false [5432]", "ci db lone"},
		{"more ports, reverse rule", policy.Grants, ciDB, ciDB22, "ci→db all=false [22]; db→ci all=false [1]", "", "lone"},
		{"ports to all", policy.Grants, ciDB, ciDBAll, "ci→db all=true []", "ci→db all=false [5432]", "lone"},
		{"all to ports", policy.Grants, ciDBAll, ciDB, "ci→db all=false [5432]", "ci→db all=true []", "lone"},
		{"same", policy.Grants, ciDB, ciDB, "", "", "lone"},
		{"open: the ACL changes nothing", policy.Open, none, ciDB, "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			added, removed, isolated := Diff(tc.pol, tc.before, tc.after, live, t0)
			if added == nil || removed == nil || isolated == nil {
				t.Fatal("nil slices (JSON arrays)")
			}
			if str(added) != tc.added || str(removed) != tc.removed || strings.Join(isolated, " ") != tc.isolated {
				t.Fatalf("added %q removed %q isolated %q", str(added), str(removed), isolated)
			}
		})
	}
}

func TestMayJoinOwnsTag(t *testing.T) {
	d := mustParse(t, example)
	d2 := mustParse(t, `{"members": ["user:bob@x.com", "user:ana+dev@x.com"], "tag_owners": {"tag:web": ["user:bob@x.com"]}}`)
	cases := []struct {
		got, want bool
	}{
		{MayJoin(d, "user:alice@x.com"), true},
		{MayJoin(d, "user:bob@x.com"), false},
		{MayJoin(d2, "user:bob@x.com"), true},
		{MayJoin(d2, "user:ana+dev@x.com"), true},
		{MayJoin(d, "group:dbas"), false},
		{MayJoin(nil, "user:alice@x.com"), false},
		{OwnsTag(d, "user:alice@x.com", "tag:db"), true},
		{OwnsTag(d, "user:alice@x.com", "tag:ci"), false},
		{OwnsTag(d, "user:bob@x.com", "tag:db"), false},
		{OwnsTag(d2, "user:bob@x.com", "tag:web"), true},
		{OwnsTag(nil, "user:bob@x.com", "tag:web"), false},
	}
	for i, c := range cases {
		if c.got != c.want {
			t.Errorf("case %d: got %v", i, c.got)
		}
	}
}

func TestStripComments(t *testing.T) {
	in := `{ // comment with "quotes" and /* inside
  "rules": [ /* block
  over lines */ {"src": ["*"], "dst": ["tag:x"], "ports": [1, 2,],},
  ],
  "description": "a // not a comment, /* nor this */, and a \" quote",
  "x": "trailing, ]",
}`
	out, err := StripComments([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if v["description"] != `a // not a comment, /* nor this */, and a " quote` || v["x"] != "trailing, ]" {
		t.Fatalf("strings changed: %v", v)
	}
	if bytes.Count(out, []byte("\n")) != strings.Count(in, "\n") {
		t.Fatal("line numbers moved")
	}
	for _, bad := range []string{`{"a": "x`, `{/* never closed`, "{\"a\": \"x\ny\"}"} {
		if _, err := StripComments([]byte(bad)); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

// FuzzParse: Parse never panics; what it accepts compiles, runs its tests,
// and its canonical form parses to the same canonical form.
func FuzzParse(f *testing.F) {
	f.Add([]byte(example))
	f.Add([]byte(`{"rules": [{"src": ["*"], "dst": ["*"], "all_ports": true}]}`))
	f.Add([]byte(`{"groups": {"group:a": null}, "members": ["group:a"]}`))
	f.Add([]byte(`{"rules": [{"id": "1", "src": ["user:a@b.c"], "dst": ["node:x"], "ports": [1,2,3]}], "tests": [{"from":"*","to":"*","port":1,"expect":"deny"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, ps := Parse(b)
		if (d == nil) == (len(ps) == 0) {
			t.Fatalf("doc %v with problems %v", d, ps)
		}
		if d == nil {
			return
		}
		c := Canonical(d)
		d2, ps := Parse(c)
		if len(ps) > 0 || !bytes.Equal(Canonical(d2), c) {
			t.Fatalf("canonical form does not round-trip: %v\n%s", ps, c)
		}
		Compile(d, 1)
		if rs := RunTests(d, 1); len(rs) != len(d.Tests) {
			t.Fatal("RunTests lost tests")
		}
		if s, err := StripComments(b); err == nil {
			if d3, ps := Parse(s); len(ps) == 0 && !bytes.Equal(Canonical(d3), c) {
				t.Fatal("StripComments changed a valid strict document")
			}
		}
	})
}

// BenchmarkApplyACL is the CPU of applying a new ACL to a 1000-node
// network (dense SP6 shape, 50 tags): parse + compile + tests + every
// node's map + the validate diff.
func BenchmarkApplyACL(b *testing.B) {
	const nNodes, nTags, nRules = 1000, 50, 1000
	var nodes []policy.Node
	for i := range nNodes {
		nodes = append(nodes, policy.Node{ID: fmt.Sprintf("node_%d", i), Name: fmt.Sprintf("n%d", i),
			IP: netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}), Tags: []string{fmt.Sprintf("t%d", i%nTags), fmt.Sprintf("t%d", (i/nTags+i)%nTags)}})
	}
	var rules []string
	for i := range nRules {
		rules = append(rules, fmt.Sprintf(`{"id": "r%d", "src": ["tag:t%d"], "dst": ["tag:t%d"], "ports": [%d]}`, i, i%nTags, (i*7+3)%nTags, 1000+i))
	}
	doc := []byte(`{"rules": [` + strings.Join(rules, ",") + `], "tests": [{"from": "tag:t0", "to": "tag:t3", "port": 1000, "expect": "allow"}]}`)
	v := int64(0)
	var cpu time.Duration
	for b.Loop() {
		start := cpuTime()
		v++
		d, ps := Parse(doc)
		if len(ps) > 0 {
			b.Fatal(ps)
		}
		if !RunTests(d, v)[0].Passed {
			b.Fatal("test failed")
		}
		grants := Compile(d, v)
		for _, n := range nodes {
			policy.Compute(policy.Grants, n, nodes, grants, t0)
		}
		cpu += cpuTime() - start
	}
	b.ReportMetric(float64(cpu.Milliseconds())/float64(b.N), "cpu-ms/op")
}

// cpuTime is the process's user+system CPU time (GC included).
func cpuTime() time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// TestACLTable is the Headscale-style table: a network of
// live nodes, one document (and maybe access grants) per case, and whether
// from may open to:port, as the target's network map enforces it (the
// source's map must mirror it).
func TestACLTable(t *testing.T) {
	mk := func(name string, tags ...string) policy.Node { return liveNode(name, tags...) }
	ci, db1, db2, web, srv := mk("ci", "ci"), mk("db1", "db"), mk("db2", "db", "prod"), mk("web", "web"), mk("srv")
	lapA, lapADB, lapB := mk("lap-a"), mk("lap-a-db", "db"), mk("lap-b")
	alice, bob := "user:alice@x.com", "user:bob@x.com"
	lapA.Owner, lapADB.Owner, lapB.Owner = &alice, &alice, &bob
	bot := mk("bot")
	botSubj, botAcc := "agent:alice@x.com", "acc-bot"
	bot.Subject, bot.AccessID = &botSubj, &botAcc
	gone := mk("gone", "ci")
	gone.ExpiresAt = &t0
	live := []policy.Node{ci, db1, db2, web, srv, lapA, lapADB, lapB, bot, gone}
	byName := map[string]policy.Node{}
	for _, n := range live {
		byName[n.Name] = n
	}
	access := func(id, subj, target string, ports ...int) policy.Grant {
		return policy.Grant{ID: id, Subject: subj, Target: target, Ports: ports, ExpiresAt: t0.Add(time.Hour), Active: true,
			Source: policy.SourceAccess}
	}
	botGrant := access("acc-bot", "agent:alice@x.com", "node:web", 80)
	expiredGrant := access("acc1", "node:srv", "node:db1", 5432)
	expiredGrant.ExpiresAt = t0

	const (
		ciDB     = `{"rules": [{"src": ["tag:ci"], "dst": ["tag:db"], "ports": [5432]}]}`
		star     = `{"rules": [{"src": ["*"], "dst": ["tag:web"], "ports": [443]}]}`
		starStar = `{"rules": [{"src": ["*"], "dst": ["*"], "all_ports": true}]}`
		nodeRule = `{"rules": [{"src": ["node:srv"], "dst": ["node:web"], "ports": [22, 80]}]}`
		allPorts = `{"rules": [{"src": ["tag:ci"], "dst": ["tag:prod"], "all_ports": true}]}`
		userRule = `{"rules": [{"src": ["user:alice@x.com"], "dst": ["tag:db"], "ports": [5432]}]}`
		groupDoc = `{"groups": {"group:dbas": ["user:alice@x.com", "user:bob@x.com"]}, "rules": [{"src": ["group:dbas"], "dst": ["node:db1"], "ports": [5432]}]}`
		toUser   = `{"rules": [{"src": ["node:srv"], "dst": ["user:alice@x.com"], "ports": [22]}]}`
		multi    = `{"rules": [{"src": ["tag:ci", "node:srv"], "dst": ["tag:db", "node:web"], "ports": [1, 2]}]}`
		empty    = `{"rules": []}`
	)
	cases := []struct {
		name     string
		pol      string
		doc      string
		grants   []policy.Grant
		from, to string
		port     int
		want     bool
	}{
		// tags
		{"tag→tag allowed port", policy.Grants, ciDB, nil, "ci", "db1", 5432, true},
		{"tag→tag every node of the tag", policy.Grants, ciDB, nil, "ci", "db2", 5432, true},
		{"tag→tag other port", policy.Grants, ciDB, nil, "ci", "db1", 22, false},
		{"tag→tag one-way", policy.Grants, ciDB, nil, "db1", "ci", 5432, false},
		{"tag→tag untagged source", policy.Grants, ciDB, nil, "srv", "db1", 5432, false},
		{"tag→tag between targets", policy.Grants, ciDB, nil, "db1", "db2", 5432, false},
		{"tag→tag expired source", policy.Grants, ciDB, nil, "gone", "db1", 5432, false},
		{"tag→tag SSO machine with the tag", policy.Grants, ciDB, nil, "ci", "lap-a-db", 5432, true},
		// all_ports
		{"all_ports any port", policy.Grants, allPorts, nil, "ci", "db2", 6000, true},
		{"all_ports other tag", policy.Grants, allPorts, nil, "ci", "db1", 6000, false},
		// nodes
		{"node→node port 22", policy.Grants, nodeRule, nil, "srv", "web", 22, true},
		{"node→node port 80", policy.Grants, nodeRule, nil, "srv", "web", 80, true},
		{"node→node port 443", policy.Grants, nodeRule, nil, "srv", "web", 443, false},
		{"node→node reverse", policy.Grants, nodeRule, nil, "web", "srv", 22, false},
		// *
		{"* from untagged", policy.Grants, star, nil, "srv", "web", 443, true},
		{"* from SSO machine", policy.Grants, star, nil, "lap-b", "web", 443, true},
		{"* from tagged", policy.Grants, star, nil, "db1", "web", 443, true},
		{"* never from identity (Q29)", policy.Grants, star, nil, "bot", "web", 443, false},
		{"*→* all", policy.Grants, starStar, nil, "lap-a", "db2", 1, true},
		{"*→* never to identity", policy.Grants, starStar, nil, "web", "bot", 1, false},
		{"*→* identity keeps only its grant", policy.Grants, starStar, []policy.Grant{botGrant}, "bot", "srv", 1, false},
		// user: (Q3)
		{"user: untagged SSO machine", policy.Grants, userRule, nil, "lap-a", "db1", 5432, true},
		{"user: tagged SSO machine is not the person", policy.Grants, userRule, nil, "lap-a-db", "db1", 5432, false},
		{"user: other person", policy.Grants, userRule, nil, "lap-b", "db1", 5432, false},
		{"user: identity with the same email", policy.Grants, userRule, nil, "bot", "db1", 5432, false},
		{"user: machine without owner", policy.Grants, userRule, nil, "srv", "db1", 5432, false},
		{"user: as dst", policy.Grants, toUser, nil, "srv", "lap-a", 22, true},
		{"user: as dst not the tagged one", policy.Grants, toUser, nil, "srv", "lap-a-db", 22, false},
		// groups
		{"group: alice", policy.Grants, groupDoc, nil, "lap-a", "db1", 5432, true},
		{"group: bob", policy.Grants, groupDoc, nil, "lap-b", "db1", 5432, true},
		{"group: not a member's machine", policy.Grants, groupDoc, nil, "srv", "db1", 5432, false},
		{"group: other target", policy.Grants, groupDoc, nil, "lap-a", "db2", 5432, false},
		// several src and dst
		{"multi tag→node", policy.Grants, multi, nil, "ci", "web", 2, true},
		{"multi node→tag", policy.Grants, multi, nil, "srv", "db2", 1, true},
		{"multi uncovered port", policy.Grants, multi, nil, "srv", "db2", 3, false},
		// union with access grants (Q2)
		{"grant without ACL", policy.Grants, empty, []policy.Grant{access("acc1", "node:srv", "node:db1", 5432)}, "srv", "db1", 5432, true},
		{"grant adds to the ACL", policy.Grants, ciDB, []policy.Grant{access("acc1", "node:srv", "node:db1", 5432)}, "srv", "db1", 5432, true},
		{"ACL adds to the grant", policy.Grants, ciDB, []policy.Grant{access("acc1", "node:srv", "node:db1", 5432)}, "ci", "db1", 5432, true},
		{"expired grant, no ACL rule", policy.Grants, ciDB, []policy.Grant{expiredGrant}, "srv", "db1", 5432, false},
		{"user: access grant (Q3)", policy.Grants, empty, []policy.Grant{access("acc2", "user:alice@x.com", "tag:db", 5432)}, "lap-a", "db2", 5432, true},
		{"user: access grant not for the tagged machine", policy.Grants, empty, []policy.Grant{access("acc2", "user:alice@x.com", "tag:db", 5432)}, "lap-a-db", "db2", 5432, false},
		// identities and P27
		{"identity reaches its grant's target", policy.Grants, starStar, []policy.Grant{botGrant}, "bot", "web", 80, true},
		{"identity: other port of its target", policy.Grants, starStar, []policy.Grant{botGrant}, "bot", "web", 81, false},
		{"identity: grant of the same subject it did not join with (P27)", policy.Grants, empty,
			[]policy.Grant{botGrant, access("acc-other", "agent:alice@x.com", "node:srv", 22)}, "bot", "srv", 22, false},
		// open (Q2: the ACL is not enforced; the mesh allows everything)
		{"open: mesh beyond the ACL", policy.Open, ciDB, nil, "db1", "ci", 9, true},
		{"open: identity still restricted", policy.Open, starStar, []policy.Grant{botGrant}, "bot", "srv", 22, false},
		{"open: empty ACL closes nothing", policy.Open, empty, nil, "srv", "web", 1, true},
		// empty
		{"grants: empty ACL closes everything", policy.Grants, empty, nil, "ci", "db1", 5432, false},
	}
	if len(cases) < 40 {
		t.Fatalf("%d cases, want at least 40", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			grants := append(Compile(mustParse(t, tc.doc), 1), tc.grants...)
			from, to := byName[tc.from], byName[tc.to]
			views, _ := policy.Compute(tc.pol, to, live, grants, t0)
			got := false
			for _, v := range views {
				if v.PeerID == from.ID {
					got = allows(v.In, tc.port)
				}
			}
			if got != tc.want {
				t.Fatalf("%s → %s:%d: got %v want %v", tc.from, tc.to, tc.port, got, tc.want)
			}
			// The source's map mirrors it (Out), unless the source is
			// expired (it has no map).
			if from.ExpiresAt == nil {
				out := false
				fv, _ := policy.Compute(tc.pol, from, live, grants, t0)
				for _, v := range fv {
					if v.PeerID == to.ID {
						out = allows(v.Out, tc.port)
					}
				}
				if out != tc.want {
					t.Fatalf("%s's Out disagrees: %v", tc.from, out)
				}
			}
		})
	}
}
