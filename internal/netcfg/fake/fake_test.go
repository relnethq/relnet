package fake

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"relnet/internal/netcfg"
)

func TestSetExit(t *testing.T) {
	ctx := context.Background()
	var c Configurator
	if err := c.Up(ctx, "relnet0", netip.MustParsePrefix("100.64.0.1/32"), 1280); err != nil {
		t.Fatal(err)
	}
	r := []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("10.20.0.0/24")}
	if err := c.SetRoutes(ctx, "relnet0", r); err != nil {
		t.Fatal(err)
	}
	if err := c.SetExit(ctx, "relnet0", true, 0xca6c); err != nil {
		t.Fatal(err)
	}
	if i, _ := c.Get("relnet0"); !i.Exit || i.ExitMark != 0xca6c || !slices.Equal(i.Routes, r) {
		t.Fatalf("after exit on: %+v", i)
	}
	if err := c.SetExit(ctx, "relnet0", false, 0); err != nil {
		t.Fatal(err)
	}
	if i, _ := c.Get("relnet0"); i.Exit || i.ExitMark != 0 {
		t.Fatalf("after exit off: %+v", i)
	}
	want := []string{"up relnet0", "routes relnet0", "exit on relnet0", "exit off relnet0"}
	if !slices.Equal(c.Log(), want) {
		t.Fatalf("log %q, want %q", c.Log(), want)
	}
	c.Err = errors.New("boom")
	if err := c.SetExit(ctx, "relnet0", true, 1); err == nil {
		t.Fatal("Err ignored")
	}
	if i, _ := c.Get("relnet0"); i.Exit {
		t.Fatal("a failed SetExit changed the state")
	}
}

// M6: SetAddr6 and SetExitWith (V6) are recorded; SetExit clears ExitV6.
func TestAddr6AndExitWith(t *testing.T) {
	ctx := context.Background()
	var c Configurator
	a6 := netip.MustParsePrefix("fd8a:1b2c:3d4e:7::6440:5/128")
	if err := c.SetAddr6(ctx, "relnet0", a6); err != nil {
		t.Fatal(err)
	}
	if err := c.SetExitWith(ctx, "relnet0", netcfg.ExitConfig{On: true, Mark: netcfg.ExitMark, V6: true}); err != nil {
		t.Fatal(err)
	}
	i, _ := c.Get("relnet0")
	if i.Addr6 != a6 || !i.Exit || !i.ExitV6 || i.ExitMark != netcfg.ExitMark {
		t.Fatalf("state %+v", i)
	}
	_ = c.SetExit(ctx, "relnet0", false, 0)
	_ = c.SetAddr6(ctx, "relnet0", netip.Prefix{})
	i, _ = c.Get("relnet0")
	if i.Exit || i.ExitV6 || i.ExitMark != 0 || i.Addr6.IsValid() {
		t.Fatalf("state after off %+v", i)
	}
	want := []string{"addr6 relnet0", "exit on v6 relnet0", "exit off relnet0", "addr6 relnet0"}
	if got := c.Log(); !slices.Equal(got, want) {
		t.Fatalf("log %q", got)
	}
}
