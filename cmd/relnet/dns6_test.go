package main

import (
	"slices"
	"strings"
	"testing"

	cc "relnet/internal/controlclient"
)

func TestDNS6_EditUpstreams(t *testing.T) {
	cur := []cc.DNSUpstream{{Domain: "corp.example.com", Servers: []string{"10.0.0.53"}}}
	eq := func(a, b cc.DNSUpstream) bool { return a.Domain == b.Domain && slices.Equal(a.Servers, b.Servers) }
	for _, c := range []struct {
		op, domain string
		servers    []string
		want       []cc.DNSUpstream
		err        string
	}{
		{"add", "lab.example.org.", []string{"10.1.0.53"}, []cc.DNSUpstream{cur[0], {Domain: "lab.example.org", Servers: []string{"10.1.0.53"}}}, ""},
		{"add", "CORP.example.com", []string{"10.0.0.54", "10.0.0.53"}, []cc.DNSUpstream{{Domain: "corp.example.com", Servers: []string{"10.0.0.53", "10.0.0.54"}}}, ""},
		{"rm", "corp.example.com", nil, []cc.DNSUpstream{}, ""},
		{"rm", "corp.example.com", []string{"10.0.0.53"}, []cc.DNSUpstream{}, ""},
		{"rm", "corp.example.com", []string{"10.9.9.9"}, nil, "not a server"},
		{"rm", "nope.example", nil, nil, "no upstream"},
	} {
		got, err := editUpstreams(cur, c.op, c.domain, c.servers)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s %s %v: err %v, want %q", c.op, c.domain, c.servers, err, c.err)
			}
			continue
		}
		if err != nil || !slices.EqualFunc(got, c.want, eq) {
			t.Errorf("%s %s %v: %+v %v, want %+v", c.op, c.domain, c.servers, got, err, c.want)
		}
		if got == nil {
			t.Errorf("%s: nil list (PUT would leave the upstreams unchanged)", c.op)
		}
	}
	if cur[0].Servers[0] != "10.0.0.53" || len(cur[0].Servers) != 1 {
		t.Fatalf("input modified: %+v", cur)
	}
}

func TestDNS6_PrintUpstreams(t *testing.T) {
	var b strings.Builder
	printUpstreams(&b, []cc.DNSUpstream{{Domain: "corp.example.com", Servers: []string{"10.0.0.53", "10.0.0.54"}}})
	if want := "DOMAIN            SERVERS\ncorp.example.com  10.0.0.53, 10.0.0.54\n"; b.String() != want {
		t.Fatalf("got %q", b.String())
	}
	b.Reset()
	printUpstreams(&b, nil)
	if !strings.Contains(b.String(), "no DNS upstreams") {
		t.Fatalf("got %q", b.String())
	}
}
