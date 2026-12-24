package main

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"relnet/internal/agent"
	"relnet/internal/selfupdate"
)

func TestSetChangeArgs(t *testing.T) {
	saved := []string{"-control", "https://c", "--name=web 1", "-insecure", "-authkey-file", "/etc/relnet/authkey"}
	with := func(more ...string) []string { return append(slices.Clone(saved), more...) }
	for _, c := range []struct {
		name          string
		saved         []string
		changes       []upArg
		want, dropped []string
	}{
		{"add", saved, []upArg{{"exit-node", "db"}}, with("-exit-node=db"), nil},
		{"replace every way it was written", with("-exit-node", "a", "--exit-node=b"), []upArg{{"exit-node", "db"}}, with("-exit-node=db"), nil},
		{"off", with("-exit-node", "a", "-exit-node-strict", "-accept-routes"), []upArg{{"exit-node", ""}}, with("-accept-routes"), []string{"exit-node-strict"}},
		{"strict stays with another exit", with("-exit-node", "a", "-exit-node-strict"), []upArg{{"exit-node", "b"}}, with("-exit-node-strict", "-exit-node=b"), nil},
		{"bool on", saved, []upArg{{"advertise-exit-node", "true"}}, with("-advertise-exit-node"), nil},
		{"bool off", with("-advertise-exit-node", "-exit-node-allow-lan=true"), []upArg{{"advertise-exit-node", "false"}}, saved, []string{"exit-node-allow-lan"}},
		{"routes cleared", with("-advertise-routes=10.0.0.0/24", "-lan-ingress", "10.0.0.0/24"), []upArg{{"advertise-routes", ""}}, saved, []string{"lan-ingress"}},
		{"on by default", saved, []upArg{{"exit-node-dns", "false"}}, with("-exit-node-dns=false"), nil},
		{"back to the default", with("-snat=false"), []upArg{{"snat-subnet-routes", "true"}}, saved, nil},
		{"several", with("-exit-node", "a"), []upArg{{"advertise-exit-node", "true"}, {"exit-node", ""}}, with("-advertise-exit-node"), nil},
	} {
		got, dropped, err := changeArgs(c.saved, c.changes)
		if err != nil || !slices.Equal(got, c.want) || !slices.Equal(dropped, c.dropped) {
			t.Errorf("%s: %q dropped %q (%v), want %q dropped %q", c.name, got, dropped, err, c.want, c.dropped)
		}
	}
	for _, bad := range [][]string{{"-nope", "x"}, {"stray"}, {"-control"}} {
		if _, _, err := changeArgs(bad, []upArg{{"exit-node", "db"}}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// Every option of relnet set is one of relnet up.
	fs := newUpFlagSet()
	upFlags(fs)
	for _, n := range settable {
		if fs.Lookup(n) == nil {
			t.Errorf("relnet up has no -%s", n)
		}
	}
}

func TestSetCmd(t *testing.T) {
	saved := []string{"-control", "https://c", "-name", "x", "-state-dir", t.TempDir()}
	run := func(f *fakeService, root bool, args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := setCmd(context.Background(), f, selfupdate.DefaultPaths(), root, args, &out, &errb)
		return code, out.String(), errb.String()
	}
	svc := func() *fakeService {
		return &fakeService{st: selfupdate.ServiceStatus{Installed: true, Args: saved}}
	}

	f := svc()
	if code, out, e := run(f, true, "-accept-routes", "-exit-node", "off"); code != 0 || !slices.Equal(f.set, append(slices.Clone(saved), "-accept-routes")) ||
		!strings.Contains(out, "set      -accept-routes") || !strings.Contains(out, "off      -exit-node\n") {
		t.Fatalf("%d %q %q %q", code, f.set, out, e)
	}
	f = svc()
	if code, out, _ := run(f, true, "-exit-node=off"); code != 0 || f.set != nil || !strings.Contains(out, "nothing to change") {
		t.Fatalf("no change: %d %q %q", code, f.set, out)
	}
	// Refused before the service is touched.
	for want, args := range map[string][]string{
		"not canonical":           {"-advertise-routes", "10.0.0.1/24"},
		"cannot be used together": {"-exit-node", "a", "-advertise-exit-node"},
		"goes with -exit-node":    {"-exit-node-strict"},
		"relnet service install":  {"-control", "https://other"},
		"after =":                 {"-accept-routes", "false"},
		"not defined":             {"-nope"},
		"usage:":                  {},
	} {
		f = svc()
		if code, _, e := run(f, true, args...); code == 0 || f.set != nil || !strings.Contains(e, want) {
			t.Errorf("%q: %d %q, want %q", args, code, e, want)
		}
	}
	f = svc()
	if code, _, e := run(f, false, "-accept-routes"); code != 1 || f.set != nil || !strings.Contains(e, "sudo") {
		t.Fatalf("without root: %d %q", code, e)
	}
	f = &fakeService{}
	if code, _, e := run(f, true, "-advertise-exit-node"); code != 1 || f.set != nil || !strings.Contains(e, "sudo relnet up -control URL -advertise-exit-node") {
		t.Fatalf("without a service: %d %q", code, e)
	}
	f = svc()
	f.setErr = errors.New("boom")
	if code, _, e := run(f, true, "-accept-routes"); code != 1 || !strings.Contains(e, "boom") || !strings.Contains(e, "log:") {
		t.Fatalf("does not start: %d %q", code, e)
	}
}

func TestExitNodeList(t *testing.T) {
	text := func(st *agent.Status) string {
		var b bytes.Buffer
		writeExitNodes(&b, st, exitNodes(st))
		return b.String()
	}
	peers := []agent.StatusPeer{
		{ID: "n1", Name: "db", IP: "100.64.0.2", Path: "direct", ExitNode: true},
		{ID: "n2", Name: "web", IP: "100.64.0.3", Path: "relay"},
	}
	if s := text(&agent.Status{Peers: peers[1:]}); strings.Contains(s, "web") || !strings.Contains(s, "relnet set -advertise-exit-node") || !strings.Contains(s, "autogroup:internet") {
		t.Errorf("none:\n%s", s)
	}
	if s := text(&agent.Status{Peers: peers}); strings.Contains(s, "web") || !strings.Contains(s, "online\n") || !strings.Contains(s, "set -exit-node NAME") {
		t.Errorf("one:\n%s", s)
	}
	// Asked for by IP, in use by name.
	if s := text(&agent.Status{Peers: peers, Routes: &agent.StatusRoutes{ExitNode: "100.64.0.2", ExitNodeInUse: "db"}}); !strings.Contains(s, "in use") ||
		strings.Contains(s, "not available") || !strings.Contains(s, "-exit-node off") {
		t.Errorf("in use:\n%s", s)
	}
	if s := text(&agent.Status{Peers: peers, Routes: &agent.StatusRoutes{ExitNode: "gone"}}); !strings.Contains(s, "not available") || !strings.Contains(s, "db") {
		t.Errorf("unavailable:\n%s", s)
	}
}
