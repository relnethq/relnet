package netcfg

import (
	"errors"
	"net/netip"
	"testing"

	"relnet/internal/execx/fake"
)

// M6 stream V: IPv6 address, /128 routes and IPv6 exit, golden argv for
// Linux and macOS (both run on any OS; macOS for real:
// scripts/spike-ipv6-macos.sh).

var (
	self6 = netip.MustParsePrefix("fd8a:1b2c:3d4e:7::6440:1/128")
	new6  = netip.MustParsePrefix("fd8a:1b2c:3d4e:9::6440:1/128")
)

func v6Session(t *testing.T, goos, ifn string) []string {
	t.Helper()
	r := &fake.Runner{}
	c := newFor(goos, r)
	must(t, c.Up(ctx, ifn, netip.MustParsePrefix("100.64.0.1/32"), 1280))
	must(t, c.SetAddr6(ctx, ifn, self6))
	must(t, c.SetAddr6(ctx, ifn, self6)) // same: nothing
	must(t, c.SetRoutes(ctx, ifn, routes("100.64.0.2/32", "fd8a:1b2c:3d4e:7::6440:2/128", "fd00:20::/64")))
	must(t, c.SetRoutes(ctx, ifn, routes("100.64.0.2/32", "fd8a:1b2c:3d4e:7::6440:2/128"))) // -fd00:20::/64
	must(t, c.SetAddr6(ctx, ifn, new6))                                                     // replaced
	must(t, c.Down(ctx, ifn))
	return r.Argvs()
}

func TestV6_GoldenLinux(t *testing.T) {
	golden(t, v6Session(t, "linux", "relnet0"), []string{
		"ip address replace 100.64.0.1/32 dev relnet0",
		"ip link set dev relnet0 mtu 1280 up",
		"ip -6 address replace fd8a:1b2c:3d4e:7::6440:1/128 dev relnet0 nodad",
		"ip route replace 100.64.0.2/32 dev relnet0",
		"ip -6 route replace fd00:20::/64 dev relnet0",
		"ip -6 route replace fd8a:1b2c:3d4e:7::6440:2/128 dev relnet0",
		"ip -6 route del fd00:20::/64 dev relnet0",
		"ip -6 address del fd8a:1b2c:3d4e:7::6440:1/128 dev relnet0",
		"ip -6 address replace fd8a:1b2c:3d4e:9::6440:1/128 dev relnet0 nodad",
		"ip route del 100.64.0.2/32 dev relnet0",
		"ip -6 route del fd8a:1b2c:3d4e:7::6440:2/128 dev relnet0",
		"ip -6 address del fd8a:1b2c:3d4e:9::6440:1/128 dev relnet0",
		"ip address del 100.64.0.1/32 dev relnet0",
		"ip link set dev relnet0 down",
	})
}

func TestV6_GoldenDarwin(t *testing.T) {
	golden(t, v6Session(t, "darwin", "utun7"), []string{
		"ifconfig utun7 inet 100.64.0.1 100.64.0.1 netmask 255.255.255.255 mtu 1280 up",
		"ifconfig utun7 inet6 fd8a:1b2c:3d4e:7::6440:1 prefixlen 128 alias",
		"route -n add -inet 100.64.0.2/32 -interface utun7",
		"route -n add -inet6 fd00:20::/64 -interface utun7",
		"route -n add -inet6 fd8a:1b2c:3d4e:7::6440:2/128 -interface utun7",
		"route -n delete -inet6 fd00:20::/64 -interface utun7",
		"ifconfig utun7 inet6 fd8a:1b2c:3d4e:7::6440:1 prefixlen 128 -alias",
		"ifconfig utun7 inet6 fd8a:1b2c:3d4e:9::6440:1 prefixlen 128 alias",
		"route -n delete -inet 100.64.0.2/32 -interface utun7",
		"route -n delete -inet6 fd8a:1b2c:3d4e:7::6440:2/128 -interface utun7",
		"ifconfig utun7 inet6 fd8a:1b2c:3d4e:9::6440:1 prefixlen 128 -alias",
		"ifconfig utun7 inet 100.64.0.1 -alias",
		"ifconfig utun7 down",
	})
}

// Removing the address (zero prefix) runs the delete once; already gone
// is fine.
func TestV6_RemoveAddr(t *testing.T) {
	r := &fake.Runner{Responses: map[string]fake.Response{
		"ip -6 address del fd8a:1b2c:3d4e:7::6440:1/128 dev relnet0": {
			Out: []byte("RTNETLINK answers: Cannot assign requested address"), Err: errors.New("exit 2")},
	}}
	c := newFor("linux", r)
	must(t, c.SetAddr6(ctx, "relnet0", netip.Prefix{})) // nothing to remove
	must(t, c.SetAddr6(ctx, "relnet0", self6))
	must(t, c.SetAddr6(ctx, "relnet0", netip.Prefix{}))
	must(t, c.SetAddr6(ctx, "relnet0", netip.Prefix{}))
	golden(t, r.Argvs(), []string{
		"ip -6 address replace fd8a:1b2c:3d4e:7::6440:1/128 dev relnet0 nodad",
		"ip -6 address del fd8a:1b2c:3d4e:7::6440:1/128 dev relnet0",
	})
	// Down after removal touches no IPv6 address.
	r.Reset()
	must(t, c.Down(ctx, "relnet0"))
	for _, a := range r.Argvs() {
		if a != "ip link set dev relnet0 down" {
			t.Fatalf("Down ran %q", a)
		}
	}
}

func TestV6_RejectsAddr(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		r := &fake.Runner{}
		c := newFor(goos, r)
		for _, a := range []string{"fd52:4c4e:6574::1/128", "2001:db8::1/128", "fd8a::1/64", "100.64.0.1/32",
			"fe80::1/128", "::ffff:100.64.0.1/128", "::1/128"} {
			if c.SetAddr6(ctx, "relnet0", netip.MustParsePrefix(a)) == nil {
				t.Errorf("%s: SetAddr6 accepted %s", goos, a)
			}
		}
		if c.SetAddr6(ctx, "a;b", self6) == nil {
			t.Errorf("%s: bad ifname accepted", goos)
		}
		if len(r.Calls()) != 0 {
			t.Errorf("%s: ran %q", goos, r.Argvs())
		}
	}
}

// SetExitWith V6 on an exit already on: no command (::/0 already goes
// into the interface; WireGuard's ::/0 on the exit peer is what changes);
// off undoes M5's steps exactly; a first SetExitWith{V6} runs M5's argv.
func TestV6_ExitWithV6Linux(t *testing.T) {
	r := &fake.Runner{Responses: svm("0")}
	c := newFor("linux", r)
	must(t, c.SetExitWith(ctx, "relnet0", ExitConfig{On: true, Mark: ExitMark, V6: true}))
	golden(t, r.Argvs(), linuxExitOn)
	r.Reset()
	must(t, c.SetExitWith(ctx, "relnet0", ExitConfig{On: true, Mark: ExitMark}))
	must(t, c.SetExitWith(ctx, "relnet0", ExitConfig{On: true, Mark: ExitMark, V6: true}))
	must(t, c.SetExit(ctx, "relnet0", true, ExitMark))
	if n := len(r.Calls()); n != 0 {
		t.Fatalf("switching V6 ran %q", r.Argvs())
	}
	if c.ifs["relnet0"].exit.v6 {
		t.Fatal("SetExit(on) kept V6")
	}
	must(t, c.SetExitWith(ctx, "relnet0", ExitConfig{On: false}))
	golden(t, r.Argvs(), linuxExitOff)
	if c.SetExitWith(ctx, "relnet0", ExitConfig{On: true, V6: true}) == nil {
		t.Fatal("mark 0 accepted")
	}
}

func TestV6_ExitWithV6Darwin(t *testing.T) {
	r := &fake.Runner{}
	c := newFor("darwin", r)
	must(t, c.SetExitWith(ctx, "utun7", ExitConfig{On: true, Mark: ExitMark, V6: true}))
	golden(t, r.Argvs(), darwinExitOn)
	r.Reset()
	must(t, c.Down(ctx, "utun7"))
	golden(t, r.Argvs(), append(append([]string{}, darwinExitOff...), "ifconfig utun7 down"))
}

// macOS: if the utun takes no IPv6 route, M5 blackholes IPv6 with a
// reject route; V6 is then refused and IPv4 keeps going through the exit.
func TestV6_ExitV6RefusedWhenBlackholed(t *testing.T) {
	r := &fake.Runner{Func: func(c fake.Call) ([]byte, error) {
		if c.Argv() == "route -n add -inet6 ::/1 -interface utun7" || c.Argv() == "route -n add -inet6 8000::/1 -interface utun7" {
			return []byte("route: writing to routing socket: Network is unreachable"), errors.New("exit 1")
		}
		return nil, nil
	}}
	c := newFor("darwin", r)
	if err := c.SetExitWith(ctx, "utun7", ExitConfig{On: true, Mark: ExitMark, V6: true}); !errors.Is(err, errV6Blocked) {
		t.Fatalf("got %v", err)
	}
	st := c.ifs["utun7"].exit
	if st == nil || st.v6 {
		t.Fatalf("exit state %+v: IPv4 exit must stay on, V6 off", st)
	}
	if err := c.SetExitWith(ctx, "utun7", ExitConfig{On: true, Mark: ExitMark, V6: true}); !errors.Is(err, errV6Blocked) {
		t.Fatalf("second try: %v", err)
	}
	must(t, c.SetExitWith(ctx, "utun7", ExitConfig{On: true, Mark: ExitMark}))
}

// KernelWG: the fwmark goes on once; switching V6 leaves it alone.
func TestV6_KernelWireGuardExitWith(t *testing.T) {
	r := &fake.Runner{Responses: svm("0")}
	k := KernelWireGuard(newFor("linux", r), r)
	must(t, k.SetExitWith(ctx, "relnet0", ExitConfig{On: true, Mark: ExitMark, V6: true}))
	golden(t, r.Argvs(), append([]string{"wg set relnet0 fwmark 0xca6c"}, linuxExitOn...))
	r.Reset()
	must(t, k.SetExitWith(ctx, "relnet0", ExitConfig{On: true, Mark: ExitMark}))
	if len(r.Calls()) != 0 {
		t.Fatalf("V6 switch ran %q", r.Argvs())
	}
	must(t, k.SetExitWith(ctx, "relnet0", ExitConfig{}))
	golden(t, r.Argvs(), append(append([]string{}, linuxExitOff...), "wg set relnet0 fwmark 0"))
}

func TestV6_WithoutExit(t *testing.T) {
	why := errors.New("no bind")
	w := WithoutExit(newFor("linux", &fake.Runner{}), why)
	if err := w.SetExitWith(ctx, "relnet0", ExitConfig{On: true, Mark: ExitMark, V6: true}); !errors.Is(err, why) {
		t.Fatalf("got %v", err)
	}
	must(t, w.SetExitWith(ctx, "relnet0", ExitConfig{}))
}
