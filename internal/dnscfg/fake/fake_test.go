package fake

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"relnet/internal/dnscfg"
)

func TestFakeRecordsSetAndClear(t *testing.T) {
	ctx := context.Background()
	var c Configurator
	if c.Mode() != dnscfg.ModeResolved || c.Current() != nil {
		t.Fatalf("zero value: %s %v", c.Mode(), c.Current())
	}
	s := dnscfg.Settings{Iface: "relnet0", Server: netip.MustParseAddrPort("100.64.0.1:53"), Domains: []string{"mesh", "lab.mesh"}}
	if err := c.Set(ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Domains[0] = "changed" // the fake keeps its own copy
	if cur := c.Current(); cur == nil || cur.Server != s.Server || !slices.Equal(cur.Domains, []string{"mesh", "lab.mesh"}) {
		t.Fatalf("current: %+v", cur)
	}
	if err := c.Clear(ctx); err != nil || c.Current() != nil {
		t.Fatalf("clear: %v %v", err, c.Current())
	}
	if err := c.Clear(ctx); err != nil {
		t.Fatalf("second clear: %v", err)
	}
	if got := c.Log(); !slices.Equal(got, []string{"set relnet0", "clear", "clear"}) || len(c.Sets()) != 1 {
		t.Fatalf("log %v sets %v", got, c.Sets())
	}
	c.Err = errors.New("boom")
	if err := c.Set(ctx, s); err == nil || len(c.Sets()) != 1 {
		t.Fatalf("Err ignored: %v", err)
	}
	c.ModeName = dnscfg.ModeNone
	if c.Mode() != dnscfg.ModeNone {
		t.Fatal(c.Mode())
	}
}

// M5: Search is recorded and copied like Domains.
func TestFakeRecordsSearch(t *testing.T) {
	var c Configurator
	s := dnscfg.Settings{Iface: "relnet0", Server: netip.MustParseAddrPort("100.64.0.1:53"),
		Domains: []string{"mesh"}, Search: []string{"mesh"}}
	if err := c.Set(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	s.Search[0] = "changed"
	if cur := c.Current(); cur == nil || !slices.Equal(cur.Search, []string{"mesh"}) {
		t.Fatalf("current: %+v", cur)
	}
}

// M6: Default is recorded and goes with Clear.
func TestDefault(t *testing.T) {
	ctx := context.Background()
	var c Configurator
	s := dnscfg.Settings{Iface: "relnet0", Server: netip.MustParseAddrPort("100.64.0.1:53"), Domains: []string{"mesh"}, Default: true}
	if err := c.Set(ctx, s); err != nil {
		t.Fatal(err)
	}
	if !c.DefaultOn() || !c.Current().Default || !c.Sets()[0].Default {
		t.Fatal("Default not recorded")
	}
	s.Default = false
	_ = c.Set(ctx, s)
	if c.DefaultOn() {
		t.Fatal("Default still on")
	}
	_ = c.Clear(ctx)
	if c.DefaultOn() {
		t.Fatal("Default on after Clear")
	}
}
