package main

import (
	"slices"
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
)

func TestDNS_EditAliases(t *testing.T) {
	al := func(name, target string) cc.DNSAlias { return cc.DNSAlias{Name: name, Target: target} }
	cur := []cc.DNSAlias{al("pg", "node:db")}
	for _, tc := range []struct {
		op, name, target string
		want             []cc.DNSAlias
		err              string
	}{
		{"add", "www", "web", []cc.DNSAlias{al("pg", "node:db"), al("www", "node:web")}, ""},
		{"add", "www", "node:web", []cc.DNSAlias{al("pg", "node:db"), al("www", "node:web")}, ""},
		{"add", "pg", "node:web", nil, "already exists"},
		{"set", "pg", "db2", []cc.DNSAlias{al("pg", "node:db2")}, ""},
		{"set", "www", "web", []cc.DNSAlias{al("pg", "node:db"), al("www", "node:web")}, ""},
		{"set", "www", "tag:web", nil, "node:<name>"},
		{"rm", "pg", "", []cc.DNSAlias{}, ""},
		{"rm", "nope", "", nil, "no alias"},
	} {
		got, err := editAliases(cur, tc.op, tc.name, tc.target)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s %s: err %v, want %q", tc.op, tc.name, err, tc.err)
			}
			continue
		}
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s %s %s: %v %v, want %v", tc.op, tc.name, tc.target, got, err, tc.want)
		}
	}
	if cur[0].Target != "node:db" {
		t.Fatal("editAliases changed its input")
	}
}

func TestDNS5_OnOffAndSwitches(t *testing.T) {
	var v *bool
	set := onOff(&v)
	for in, want := range map[string]bool{"on": true, "ON": true, "true": true, "off": false, "no": false} {
		v = nil
		if err := set(in); err != nil || v == nil || *v != want {
			t.Errorf("%q: %v %v", in, v, err)
		}
	}
	v = nil
	if err := set("maybe"); err == nil || v != nil {
		t.Errorf("maybe accepted: %v", v)
	}
	var b strings.Builder
	on, off := true, false
	printSwitches(&b, &cc.DNSConfig{Search: &on, TagNames: &off})
	if b.String() != "short names: on\ntag names:   off\n" {
		t.Fatalf("%q", b.String())
	}
	b.Reset()
	printSwitches(&b, &cc.DNSConfig{}) // an M4 server: nothing
	if b.String() != "" {
		t.Fatalf("%q", b.String())
	}
}

func TestDNS_PrintAliases(t *testing.T) {
	var b strings.Builder
	printAliases(&b, nil)
	if b.String() != "no DNS aliases\n" {
		t.Fatalf("%q", b.String())
	}
	b.Reset()
	printAliases(&b, []cc.DNSAlias{{Name: "pg", Target: "node:db"}})
	if !strings.Contains(b.String(), "ALIAS") || !strings.Contains(b.String(), "pg     node:db") {
		t.Fatalf("%q", b.String())
	}
}
