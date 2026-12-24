package netcfg

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"relnet/internal/execx/fake"
)

// M5 stream C (C4): exit-node routing on macOS, golden argv (runs on any
// OS; the real check is scripts/check-exit-macos.sh on a Mac).

var darwinExitOn = []string{
	"route -n add -inet 0.0.0.0/1 -interface utun7",
	"route -n add -inet 128.0.0.0/1 -interface utun7",
	"route -n add -inet6 ::/1 -interface utun7",
	"route -n add -inet6 8000::/1 -interface utun7",
}

var darwinExitOff = []string{
	"route -n delete -inet6 8000::/1 -interface utun7",
	"route -n delete -inet6 ::/1 -interface utun7",
	"route -n delete -inet 128.0.0.0/1 -interface utun7",
	"route -n delete -inet 0.0.0.0/1 -interface utun7",
}

func TestCL_SetExitDarwinGolden(t *testing.T) {
	r := &fake.Runner{}
	c := newFor("darwin", r)
	must(t, c.SetExit(ctx, "utun7", true, ExitMark))
	must(t, c.SetExit(ctx, "utun7", true, ExitMark))
	golden(t, r.Argvs(), darwinExitOn)
	r.Reset()
	must(t, c.SetExit(ctx, "utun7", false, ExitMark))
	must(t, c.SetExit(ctx, "utun7", false, ExitMark))
	golden(t, r.Argvs(), darwinExitOff)
}

// Down with the exit node on leaves the table as before Up: exit routes,
// then peer routes, then the address.
func TestCL_DownUndoesExitDarwin(t *testing.T) {
	r := &fake.Runner{}
	c := newFor("darwin", r)
	must(t, c.Up(ctx, "utun7", netip.MustParsePrefix("100.64.0.1/32"), 1280))
	must(t, c.SetRoutes(ctx, "utun7", routes("10.20.0.0/24")))
	must(t, c.SetExit(ctx, "utun7", true, ExitMark))
	r.Reset()
	must(t, c.Down(ctx, "utun7"))
	golden(t, r.Argvs(), append(append([]string{"scutil"}, darwinExitOff...),
		"route -n delete -inet 10.20.0.0/24 -interface utun7",
		"ifconfig utun7 inet 100.64.0.1 -alias",
		"ifconfig utun7 down",
	))
}

// M6 close-out: after Up, the exit also makes the utun configd's primary
// service (relnetexit-<if>, OverridePrimary + Router), after the routes;
// off removes that key first. Orphan keys of utuns that are gone are
// removed (the listing comes first).
func TestCL_SetExitDarwinPrimaryService(t *testing.T) {
	r := &fake.Runner{Func: func(c fake.Call) ([]byte, error) {
		if c.Name == "scutil" && strings.HasPrefix(string(c.Stdin), "list ") {
			return []byte("  subKey [0] = State:/Network/Service/relnetexit-utun99/IPv4\n" +
				"  subKey [1] = State:/Network/Service/relnetexit-utun7/IPv4\n"), nil
		}
		return nil, nil
	}}
	c := newFor("darwin", r)
	must(t, c.Up(ctx, "utun7", netip.MustParsePrefix("100.64.0.1/32"), 1280))
	r.Reset()
	must(t, c.SetExit(ctx, "utun7", true, ExitMark))
	golden(t, r.Argvs(), append(slices.Clone(darwinExitOn), "scutil", "scutil", "scutil"))
	calls := r.Calls()
	stdin := func(i int) string { return string(calls[len(calls)-3+i].Stdin) }
	if stdin(0) != "list State:/Network/Service/relnetexit-[^/]+/IPv4\n" {
		t.Fatalf("list: %q", stdin(0))
	}
	if stdin(1) != "remove State:/Network/Service/relnetexit-utun99/IPv4\n" {
		t.Fatalf("orphan: %q", stdin(1))
	}
	want := "d.init\nd.add Addresses * 100.64.0.1\nd.add SubnetMasks * 255.255.255.255\n" +
		"d.add InterfaceName utun7\nd.add Router 100.64.0.1\nd.add OverridePrimary # 1\n" +
		"set State:/Network/Service/relnetexit-utun7/IPv4\n"
	if stdin(2) != want {
		t.Fatalf("primary key:\n%s", stdin(2))
	}
	r.Reset()
	must(t, c.SetExit(ctx, "utun7", false, ExitMark))
	golden(t, r.Argvs(), append([]string{"scutil"}, darwinExitOff...))
	if got := string(r.Calls()[0].Stdin); got != "remove State:/Network/Service/relnetexit-utun7/IPv4\n" {
		t.Fatalf("off: %q", got)
	}
}

// A utun that takes no IPv6 route gets reject routes instead (global IPv6
// still blocked); off removes those.
func TestCL_SetExitDarwinIPv6Reject(t *testing.T) {
	fail := fake.Response{Out: []byte("route: writing to routing socket: Network is unreachable"), Err: errors.New("exit 1")}
	r := &fake.Runner{Responses: map[string]fake.Response{
		"route -n add -inet6 ::/1 -interface utun7":     fail,
		"route -n add -inet6 8000::/1 -interface utun7": fail,
	}}
	c := newFor("darwin", r)
	must(t, c.SetExit(ctx, "utun7", true, ExitMark))
	golden(t, r.Argvs(), []string{
		"route -n add -inet 0.0.0.0/1 -interface utun7",
		"route -n add -inet 128.0.0.0/1 -interface utun7",
		"route -n add -inet6 ::/1 -interface utun7",
		"route -n add -inet6 ::/1 ::1 -reject",
		"route -n add -inet6 8000::/1 -interface utun7",
		"route -n add -inet6 8000::/1 ::1 -reject",
	})
	r.Reset()
	must(t, c.SetExit(ctx, "utun7", false, ExitMark))
	golden(t, r.Argvs(), []string{
		"route -n delete -inet6 8000::/1 ::1",
		"route -n delete -inet6 ::/1 ::1",
		"route -n delete -inet 128.0.0.0/1 -interface utun7",
		"route -n delete -inet 0.0.0.0/1 -interface utun7",
	})
}

// IPv4 failing half way: what was added goes away, nothing stays on.
func TestCL_SetExitDarwinFailureUndoes(t *testing.T) {
	r := &fake.Runner{Responses: map[string]fake.Response{
		"route -n add -inet 128.0.0.0/1 -interface utun7": {Out: []byte("route: boom"), Err: errors.New("exit 1")},
	}}
	c := newFor("darwin", r)
	if c.SetExit(ctx, "utun7", true, ExitMark) == nil {
		t.Fatal("expected error")
	}
	golden(t, r.Argvs(), []string{
		"route -n add -inet 0.0.0.0/1 -interface utun7",
		"route -n add -inet 128.0.0.0/1 -interface utun7",
		"route -n delete -inet 0.0.0.0/1 -interface utun7",
	})
	// Another VPN already has 0.0.0.0/1 ("File exists"): fail, and never
	// delete its route.
	r = &fake.Runner{Responses: map[string]fake.Response{
		"route -n add -inet 0.0.0.0/1 -interface utun7": {Out: []byte("route: writing to routing socket: File exists"), Err: errors.New("exit 1")},
	}}
	c = newFor("darwin", r)
	if c.SetExit(ctx, "utun7", true, ExitMark) == nil {
		t.Fatal("expected error")
	}
	must(t, c.SetExit(ctx, "utun7", false, ExitMark))
	golden(t, r.Argvs(), []string{"route -n add -inet 0.0.0.0/1 -interface utun7"})
	// "not in table" on the way down is fine.
	r = &fake.Runner{}
	c = newFor("darwin", r)
	must(t, c.SetExit(ctx, "utun7", true, ExitMark))
	r.Func = func(fake.Call) ([]byte, error) {
		return []byte("route: writing to routing socket: not in table"), errors.New("exit 1")
	}
	must(t, c.SetExit(ctx, "utun7", false, ExitMark))
}
