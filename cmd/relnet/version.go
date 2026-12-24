package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"relnet/internal/buildinfo"
	cc "relnet/internal/controlclient"
)

// runVersion is `relnet version [-check]` (M7, stream I): this binary's
// version (buildinfo.Version) and, with -check, the control's and the
// latest release (GET /v1/server/release). The binary itself never asks
// the release server: only the control does (PROTOCOL-M7 "Release").
func runVersion(args []string) {
	fs := flag.NewFlagSet("version", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	check := fs.Bool("check", false, "also show the control's version and the latest release (server token)")
	_ = fs.Parse(args)
	local := buildinfo.Version()
	if !*check {
		if *asJSON {
			printJSON(struct {
				Version string `json:"version"`
			}{local})
			return
		}
		fmt.Println(local)
		return
	}
	r, err := c.Release(context.Background())
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(struct {
			Version string      `json:"version"`
			Control *cc.Release `json:"control"`
		}{local, r})
		return
	}
	printVersionCheck(os.Stdout, local, r)
}

// printVersionCheck is the text of `relnet version -check`.
func printVersionCheck(w io.Writer, local string, r *cc.Release) {
	latest := ""
	if r.Latest != nil {
		latest = *r.Latest
	}
	mark := func(v string) string {
		if c, ok := buildinfo.Compare(v, latest); ok && c < 0 {
			return v + " (update available)"
		}
		return v
	}
	fmt.Fprintf(w, "relnet:  %s\n", mark(local))
	fmt.Fprintf(w, "control: %s\n", mark(r.Current))
	switch {
	case !r.Enabled:
		why := "update check off"
		if r.Error != nil {
			why = *r.Error
		}
		fmt.Fprintf(w, "latest:  unknown (%s)\n", why)
		return
	case latest == "":
		fmt.Fprintln(w, "latest:  unknown")
	case r.URL != nil:
		fmt.Fprintf(w, "latest:  %s %s\n", latest, *r.URL)
	default:
		fmt.Fprintf(w, "latest:  %s\n", latest)
	}
	if r.CheckedAt != nil {
		fmt.Fprintf(w, "checked: %s\n", r.CheckedAt.UTC().Format(time.RFC3339))
	}
	if r.Error != nil {
		fmt.Fprintf(w, "error:   %s\n", *r.Error)
	}
}
