package main

import "testing"

func TestACMEFlagsCheck(t *testing.T) {
	ok := acmeFlags{domain: "relnet.example.com", httpListen: ":80"}
	for _, c := range []struct {
		f       acmeFlags
		tlsCert string
		pg      bool
		bad     bool
	}{
		{f: acmeFlags{}},
		{f: acmeFlags{email: "a@example.com"}, bad: true},
		{f: ok},
		{f: ok, tlsCert: "cert.pem", bad: true},
		{f: ok, pg: true, bad: true},
		{f: acmeFlags{domain: "https://relnet.example.com", httpListen: ":80"}, bad: true},
		{f: acmeFlags{domain: "localhost", httpListen: ":80"}, bad: true},
		{f: acmeFlags{domain: "relnet.example.com"}, bad: true},
	} {
		if err := c.f.check(c.tlsCert, c.pg); (err != nil) != c.bad {
			t.Errorf("%+v cert=%q pg=%v: %v", c.f, c.tlsCert, c.pg, err)
		}
	}
	m := acmeFlags{domain: "relnet.example.com", directory: "https://acme-staging-v02.api.letsencrypt.org/directory"}.manager()
	if m.Client == nil || m.Client.DirectoryURL == "" || m.HostPolicy(nil, "other.example.com") == nil {
		t.Fatal("manager: staging directory or host policy")
	}
}
