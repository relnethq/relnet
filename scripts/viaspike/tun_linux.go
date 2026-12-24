//go:build linux

package main

import (
	"context"
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"time"

	"relnet/internal/execx"
	"relnet/internal/via"
)

// runTUN is a router's translator as the agent runs it (via.Open: the TUN,
// its routes, the rule and rp_filter) until ctx ends.
func runTUN(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tun", flag.ExitOnError)
	via64 := fs.String("via64", "", "via /64")
	mesh64 := fs.String("mesh64", "", "the network's /64")
	site := fs.Uint("site", 0, "site id")
	stats := fs.String("stats", "", "write the counters (JSON) here every 200 ms")
	fs.Parse(args)
	v, err := netip.ParsePrefix(*via64)
	if err != nil {
		return err
	}
	m, err := netip.ParsePrefix(*mesh64)
	if err != nil {
		return err
	}
	d, err := via.Open(ctx, execx.New(), via.DeviceConfig{
		Config: via.Config{Via64: v, Mesh64: m, Site: uint32(*site), MSS: via.MSS},
		Mesh4:  netip.MustParsePrefix("100.64.0.0/10"),
	})
	if err != nil {
		return err
	}
	for ctx.Err() == nil {
		if *stats != "" {
			b, _ := json.Marshal(d.Counts())
			os.WriteFile(*stats+".tmp", b, 0o644)
			os.Rename(*stats+".tmp", *stats)
		}
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
	cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return d.Close(cctx)
}
