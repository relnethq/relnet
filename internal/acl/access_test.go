package acl

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

const approversDoc = `{
 "groups": {"group:dbas": ["user:ana@x.com", "idp:db-team"]},
 "hosts": {"host:nas": "10.20.0.5/32"},
 "tag_owners": {"tag:staging": []},
 "auto_approvers": {"access": [
  {"src": ["agent:bot", "group:dbas"], "dst": ["tag:staging", "host:nas"], "ports": [22, 5432], "max_ttl": "2h"},
  {"src": ["user:bea@x.com"], "dst": ["node:web", "cidr:10.20.0.0/24"], "ports": [80], "max_ttl": "1d"},
  {"src": ["agent:bot"], "dst": ["tag:staging"], "ports": [443], "max_ttl": "10m"}
 ]}}`

func TestApprovesAccess(t *testing.T) {
	d, ps := Parse([]byte(approversDoc))
	if len(ps) > 0 {
		t.Fatal(ps)
	}
	d = Resolve(d, func(string) []string { return []string{"user:carl@x.com"} })
	for _, c := range []struct {
		name, subject, target string
		tags                  []string
		ports                 []int
		ttl                   time.Duration
		want                  bool
	}{
		{"agent, tag", "agent:bot", "tag:staging", nil, []int{22}, time.Hour, true},
		{"all ports, longest", "agent:bot", "tag:staging", nil, []int{22, 5432}, 2 * time.Hour, true},
		{"longer", "agent:bot", "tag:staging", nil, []int{22}, 2*time.Hour + time.Second, false},
		{"one port too many", "agent:bot", "tag:staging", nil, []int{22, 80}, time.Hour, false},
		{"only two rules together", "agent:bot", "tag:staging", nil, []int{22, 443}, time.Minute, false},
		{"another agent", "agent:bot2", "tag:staging", nil, []int{22}, time.Hour, false},
		{"node with the tag", "agent:bot", "node:db", []string{"x", "staging"}, []int{22}, time.Hour, true},
		{"node without it", "agent:bot", "node:db", []string{"prod"}, []int{22}, time.Hour, false},
		{"node named as the tag", "agent:bot", "node:staging", nil, []int{22}, time.Hour, false},
		{"another tag", "agent:bot", "tag:prod", []string{"staging"}, []int{22}, time.Hour, false},
		{"group", "user:ana@x.com", "host:nas", nil, []int{22}, time.Hour, true},
		{"provider group", "user:carl@x.com", "host:nas", nil, []int{22}, time.Hour, true},
		{"not in the group", "user:bea@x.com", "host:nas", nil, []int{22}, time.Hour, false},
		{"node by name", "user:bea@x.com", "node:web", nil, []int{80}, 24 * time.Hour, true},
		{"cidr", "user:bea@x.com", "cidr:10.20.0.0/24", nil, []int{80}, time.Hour, true},
		{"part of a cidr", "user:bea@x.com", "cidr:10.20.0.0/25", nil, []int{80}, time.Hour, false},
		{"no ports", "agent:bot", "tag:staging", nil, nil, time.Hour, false},
	} {
		if got := ApprovesAccess(d, c.subject, c.target, c.tags, c.ports, c.ttl); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if ApprovesAccess(nil, "agent:bot", "tag:staging", nil, []int{22}, time.Hour) {
		t.Error("no document approves nothing")
	}
}

func TestAccessApprovers_Canonical(t *testing.T) {
	d, ps := Parse([]byte(approversDoc))
	if len(ps) > 0 {
		t.Fatal(ps)
	}
	b := Canonical(d)
	if !bytes.Contains(b, []byte(`"access":[{"src":["agent:bot","group:dbas"],"dst":["tag:staging","host:nas"],"ports":[22,5432],"max_ttl":"2h"}`)) {
		t.Fatalf("canonical %s", b)
	}
	again, ps := Parse(b)
	if len(ps) > 0 || !bytes.Equal(Canonical(again), b) {
		t.Fatalf("not stable: %v %s", ps, Canonical(again))
	}
}

func TestAccessApprovers_Refused(t *testing.T) {
	const ok = `"src": ["agent:bot"], "dst": ["tag:a"], "ports": [22], "max_ttl": "1h"`
	for _, c := range []struct{ rule, path, msg string }{
		{strings.Replace(ok, `["agent:bot"]`, `[]`, 1), ".src", "at least one"},
		{strings.Replace(ok, "agent:bot", "agent:", 1), ".src[0]", "agent:<name>"},
		{strings.Replace(ok, "agent:bot", "agent:--", 1), ".src[0]", "agent:<name>"},
		{strings.Replace(ok, "agent:bot", "agent:a b", 1), ".src[0]", "agent:<name>"},
		{strings.Replace(ok, "agent:bot", "*", 1), ".src[0]", "not allowed"},
		{strings.Replace(ok, "agent:bot", "tag:ci", 1), ".src[0]", "not allowed"},
		{strings.Replace(ok, "agent:bot", "node:ci", 1), ".src[0]", "not allowed"},
		{strings.Replace(ok, "agent:bot", "service:x", 1), ".src[0]", "unknown"},
		{strings.Replace(ok, "agent:bot", "group:ghost", 1), ".src[0]", "undefined group"},
		{strings.Replace(ok, `["tag:a"]`, `[]`, 1), ".dst", "at least one"},
		{strings.Replace(ok, "tag:a", "*", 1), ".dst[0]", "not allowed"},
		{strings.Replace(ok, "tag:a", "user:a@x.com", 1), ".dst[0]", "not allowed"},
		{strings.Replace(ok, "tag:a", "tag:A", 1), ".dst[0]", "DNS label"},
		{strings.Replace(ok, "tag:a", "host:ghost", 1), ".dst[0]", "undefined host"},
		{strings.Replace(ok, "tag:a", "cidr:10.0.0.1/8", 1), ".dst[0]", "canonical"},
		{strings.Replace(ok, "tag:a", "cidr:0.0.0.0/0", 1), ".dst[0]", "Internet"},
		{strings.Replace(ok, "tag:a", "autogroup:internet", 1), ".dst[0]", "unknown"},
		{strings.Replace(ok, "[22]", "[]", 1), ".ports", "between 1 and 64"},
		{strings.Replace(ok, "[22]", "[0]", 1), ".ports[0]", "not a port"},
		{strings.Replace(ok, "[22]", "[22, 22]", 1), ".ports[1]", "repeated"},
		{strings.Replace(ok, `"1h"`, `""`, 1), ".max_ttl", "duration"},
		{strings.Replace(ok, `"1h"`, `"forever"`, 1), ".max_ttl", "duration"},
		{strings.Replace(ok, `"1h"`, `"91d"`, 1), ".max_ttl", "at most 90d"},
		{`"src": ["agent:bot"], "dst": ["tag:a"], "ports": [22]`, ".max_ttl", "duration"},
	} {
		_, ps := Parse([]byte(`{"auto_approvers": {"access": [{` + c.rule + `}]}}`))
		if len(ps) != 1 || ps[0].Path != "auto_approvers.access[0]"+c.path || !strings.Contains(ps[0].Message, c.msg) {
			t.Errorf("%s: %+v", c.rule, ps)
		}
	}
	if _, ps := Parse([]byte(`{"auto_approvers": {"access": [{` + ok + `, "all_ports": true}]}}`)); len(ps) == 0 {
		t.Error("unknown field accepted")
	}
	d, ps := Parse([]byte(`{"auto_approvers": {"access": [{` + ok + `}]}}`))
	if len(ps) > 0 {
		t.Fatal(ps)
	}
	if ps := UndefinedTags(d, func(string) bool { return false }); len(ps) != 1 || ps[0].Path != "auto_approvers.access[0].dst[0]" {
		t.Errorf("undefined tag: %+v", ps)
	}
}
