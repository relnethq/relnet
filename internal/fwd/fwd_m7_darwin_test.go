package fwd

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

// M7 (Q14): a macOS router always masquerades; SNATRoutes false with
// routes is refused before anything is touched.
func TestSRC_MacRefusesKeepSource(t *testing.T) {
	ctx := context.Background()
	r := macEnv(t, "0")
	f := New(r).(ForwarderV3)
	err := f.UpWith(ctx, Config{Ifname: "utun7", SNAT: true, Routes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}})
	if !errors.Is(err, errNoKeepSrc) {
		t.Fatalf("got %v", err)
	}
	checkMac(t, r)
	if err := f.SetRoutes(ctx, nil); err == nil {
		t.Fatal("SetRoutes while down")
	}
	// SNATRoutes true with routes: pf masquerades everything, as in M6.
	if err := f.UpWith(ctx, Config{Ifname: "utun7", SNAT: true, SNATRoutes: true, Routes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}}); err != nil {
		t.Fatal(err)
	}
	checkMac(t, r, argvSharing, argvSharingPF, argvRead, argvEnable, argvLoad, argvOn)
	if err := f.SetRoutes(ctx, []netip.Prefix{netip.MustParsePrefix("10.30.0.0/16")}); err != nil {
		t.Fatal(err)
	}
	checkMac(t, r)
	_ = f.Down(ctx)
}
