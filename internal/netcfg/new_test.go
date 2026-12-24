package netcfg

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"relnet/internal/execx/fake"
)

var ctx = context.Background()

func routes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

func run(t *testing.T, goos string) []string {
	t.Helper()
	r := &fake.Runner{}
	c := newFor(goos, r)
	if goos == "darwin" {
		ifn := "utun7"
		must(t, c.Up(ctx, ifn, netip.MustParsePrefix("100.64.0.1/32"), 1280))
		must(t, c.SetRoutes(ctx, ifn, routes("100.64.0.3/32", "100.64.0.2/32")))
		must(t, c.SetRoutes(ctx, ifn, routes("100.64.0.2/32", "100.64.0.4/32"))) // -3 +4
		must(t, c.SetRoutes(ctx, ifn, routes("100.64.0.4/32", "100.64.0.2/32"))) // no-op
		must(t, c.Down(ctx, ifn))
	} else {
		ifn := "relnet0"
		must(t, c.Up(ctx, ifn, netip.MustParsePrefix("100.64.0.1/32"), 1280))
		must(t, c.SetRoutes(ctx, ifn, routes("100.64.0.3/32", "100.64.0.2/32")))
		must(t, c.SetRoutes(ctx, ifn, routes("100.64.0.2/32", "100.64.0.4/32")))
		must(t, c.SetRoutes(ctx, ifn, routes("100.64.0.4/32", "100.64.0.2/32")))
		must(t, c.Down(ctx, ifn))
	}
	return r.Argvs()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestGoldenArgvLinux(t *testing.T) {
	got := run(t, "linux")
	want := []string{
		"ip address replace 100.64.0.1/32 dev relnet0",
		"ip link set dev relnet0 mtu 1280 up",
		"ip route replace 100.64.0.2/32 dev relnet0",
		"ip route replace 100.64.0.3/32 dev relnet0",
		"ip route del 100.64.0.3/32 dev relnet0",
		"ip route replace 100.64.0.4/32 dev relnet0",
		"ip route del 100.64.0.2/32 dev relnet0",
		"ip route del 100.64.0.4/32 dev relnet0",
		"ip address del 100.64.0.1/32 dev relnet0",
		"ip link set dev relnet0 down",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got:\n%q\nwant:\n%q", got, want)
	}
}

func TestGoldenArgvDarwin(t *testing.T) {
	got := run(t, "darwin")
	want := []string{
		"ifconfig utun7 inet 100.64.0.1 100.64.0.1 netmask 255.255.255.255 mtu 1280 up",
		"route -n add -inet 100.64.0.2/32 -interface utun7",
		"route -n add -inet 100.64.0.3/32 -interface utun7",
		"route -n delete -inet 100.64.0.3/32 -interface utun7",
		"route -n add -inet 100.64.0.4/32 -interface utun7",
		"route -n delete -inet 100.64.0.2/32 -interface utun7",
		"route -n delete -inet 100.64.0.4/32 -interface utun7",
		"ifconfig utun7 inet 100.64.0.1 -alias",
		"ifconfig utun7 down",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got:\n%q\nwant:\n%q", got, want)
	}
}

func TestRejectsInjection(t *testing.T) {
	addr := netip.MustParsePrefix("100.64.0.1/32")
	for _, goos := range []string{"linux", "darwin"} {
		r := &fake.Runner{}
		c := newFor(goos, r)
		for _, ifn := range []string{"", "-netns", "relnet0 x", "a;rm -rf /", "a\nb", "$(id)", "aaaaaaaaaaaaaaaa", "..", "utun7/../x"} {
			if c.Up(ctx, ifn, addr, 1280) == nil {
				t.Errorf("%s: Up accepted ifname %q", goos, ifn)
			}
			if c.SetRoutes(ctx, ifn, nil) == nil {
				t.Errorf("%s: SetRoutes accepted ifname %q", goos, ifn)
			}
			if c.Down(ctx, ifn) == nil {
				t.Errorf("%s: Down accepted ifname %q", goos, ifn)
			}
		}
		for _, a := range []netip.Prefix{{}, netip.MustParsePrefix("100.64.0.1/24"), netip.MustParsePrefix("0.0.0.0/32"),
			netip.MustParsePrefix("224.0.0.1/32"), netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("fd00::1/128")} {
			if c.Up(ctx, "relnet0", a, 1280) == nil {
				t.Errorf("%s: Up accepted addr %v", goos, a)
			}
		}
		if c.Up(ctx, "relnet0", addr, 10) == nil {
			t.Errorf("%s: Up accepted mtu 10", goos)
		}
		for _, rt := range [][]netip.Prefix{
			routes("0.0.0.0/0"), routes("100.64.0.2/24"), {{}},
			// M6: IPv6 routes are fine, but never these.
			routes("::/0"), routes("fd00::1/64"), routes("fe80::/64"), routes("ff02::/16"), routes("::1/128"),
			routes("::ffff:0:0/96"), routes("fd52:4c4e:6574::5/128"), routes("fd52::/16"),
			routes("100.64.0.2/32", "0.0.0.0/0"),
		} {
			if c.SetRoutes(ctx, "relnet0", rt) == nil {
				t.Errorf("%s: SetRoutes accepted %v", goos, rt)
			}
		}
		if n := len(r.Calls()); n != 0 {
			t.Errorf("%s: %d commands ran for rejected input: %q", goos, n, r.Argvs())
		}
	}
}

func TestSetRoutesKeepsTrackOnFailure(t *testing.T) {
	r := &fake.Runner{Responses: map[string]fake.Response{
		"ip route replace 100.64.0.3/32 dev relnet0": {Out: []byte("RTNETLINK answers: boom"), Err: errors.New("exit 2")},
	}}
	c := newFor("linux", r)
	if err := c.SetRoutes(ctx, "relnet0", routes("100.64.0.2/32", "100.64.0.3/32")); err == nil {
		t.Fatal("expected error")
	}
	r.Reset()
	// The failed route is retried; the good one is not re-added.
	r.Responses = nil
	must(t, c.SetRoutes(ctx, "relnet0", routes("100.64.0.2/32", "100.64.0.3/32")))
	if got := r.Argvs(); !slices.Equal(got, []string{"ip route replace 100.64.0.3/32 dev relnet0"}) {
		t.Fatalf("got %q", got)
	}
}

func TestDarwinRouteExistsIsOK(t *testing.T) {
	r := &fake.Runner{Func: func(c fake.Call) ([]byte, error) {
		return []byte("route: writing to routing socket: File exists"), errors.New("exit 1")
	}}
	c := newFor("darwin", r)
	must(t, c.SetRoutes(ctx, "utun3", routes("100.64.0.2/32")))
}
