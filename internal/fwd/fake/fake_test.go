package fake

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"relnet/internal/fwd"
)

func TestForwarder(t *testing.T) {
	ctx := context.Background()
	var order []string
	f := &Forwarder{OnUp: func() { order = append(order, "fwd") }}
	if on, _, _ := f.State(); on {
		t.Fatal("on before Up")
	}
	if err := f.Up(ctx, "relnet0", true); err != nil {
		t.Fatal(err)
	}
	if on, snat, ifn := f.State(); !on || !snat || ifn != "relnet0" {
		t.Fatalf("after Up: %v %v %q", on, snat, ifn)
	}
	if err := f.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if on, snat, _ := f.State(); on || snat {
		t.Fatal("still on after Down")
	}
	if want := []string{"up relnet0 snat=true", "down"}; !slices.Equal(f.Log(), want) || !slices.Equal(order, []string{"fwd"}) {
		t.Fatalf("log %q order %q", f.Log(), order)
	}
	f.Err = errors.New("boom")
	if err := f.Up(ctx, "relnet0", false); err == nil {
		t.Fatal("Err ignored")
	}
	if on, _, _ := f.State(); on {
		t.Fatal("a failed Up turned forwarding on")
	}
}

// M6: UpWith records the whole Config; Down clears it.
func TestUpWith(t *testing.T) {
	ctx := context.Background()
	f := &Forwarder{}
	c := fwd.Config{Ifname: "relnet0", SNAT: true, IPv6: true, Uplink: "eth0"}
	if err := f.UpWith(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got := f.Config(); !reflect.DeepEqual(got, c) {
		t.Fatalf("config %+v", got)
	}
	if on, snat, ifn := f.State(); !on || !snat || ifn != "relnet0" {
		t.Fatalf("state %v %v %q", on, snat, ifn)
	}
	_ = f.Down(ctx)
	if got := f.Config(); !reflect.DeepEqual(got, fwd.Config{}) {
		t.Fatalf("config after down %+v", got)
	}
	want := []string{"upwith relnet0 snat=true ipv6=true uplink=eth0", "down"}
	if !slices.Equal(f.Log(), want) {
		t.Fatalf("log %q", f.Log())
	}
}

// M7: UpWith with Routes logs them and SNATRoutes; SetRoutes replaces
// them while up and fails while down.
func TestSetRoutes(t *testing.T) {
	ctx := context.Background()
	f := &Forwarder{}
	r1, r2 := netip.MustParsePrefix("10.1.0.0/24"), netip.MustParsePrefix("10.2.0.0/24")
	if err := f.SetRoutes(ctx, []netip.Prefix{r1}); err == nil {
		t.Fatal("SetRoutes while down")
	}
	c := fwd.Config{Ifname: "relnet0", SNAT: true, SNATRoutes: false, Routes: []netip.Prefix{r1}}
	if err := f.UpWith(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got := f.Config(); !reflect.DeepEqual(got, c) {
		t.Fatalf("config %+v", got)
	}
	if err := f.SetRoutes(ctx, []netip.Prefix{r1, r2}); err != nil {
		t.Fatal(err)
	}
	if got := f.Config().Routes; !slices.Equal(got, []netip.Prefix{r1, r2}) {
		t.Fatalf("routes %v", got)
	}
	want := []string{"setroutes 10.1.0.0/24", "upwith relnet0 snat=true ipv6=false uplink= snat_routes=false routes=10.1.0.0/24",
		"setroutes 10.1.0.0/24,10.2.0.0/24"}
	if !slices.Equal(f.Log(), want) {
		t.Fatalf("log %q", f.Log())
	}
}
