package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"relnet/internal/execx"
	"relnet/internal/selfupdate"
)

const serviceUsage = `usage:
  relnet service install [-authkey-file FILE] -- <relnet up arguments>
  relnet service uninstall [-purge]
  relnet service status [-json]`

// runService is `relnet service` (M8, stream U; docs/PROTOCOL-M8.md
// "relnet service"): selfupdate.NewService on the OS's paths.
func runService(args []string) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	p := selfupdate.DefaultPaths()
	os.Exit(serviceCmd(ctx, selfupdate.NewService(execx.New(), p), p, os.Geteuid() == 0, args, os.Stdout, os.Stderr))
}

// serviceCmd is the command with its service and output passed in (tests).
func serviceCmd(ctx context.Context, s selfupdate.Service, p selfupdate.Paths, root bool, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, serviceUsage)
		return 2
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet("service "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, serviceUsage) }
	parse := func() (int, bool) {
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			return 0, false
		} else if err != nil {
			return 2, false
		}
		return 0, true
	}
	failed := func(err error) int {
		fmt.Fprintf(stderr, "relnet service %s: %v\n", cmd, err)
		return 1
	}
	needRoot := func() error {
		if !root {
			return errors.New("needs root (run it with sudo)")
		}
		return nil
	}
	noArgs := func() bool {
		if fs.NArg() > 0 {
			fs.Usage()
		}
		return fs.NArg() == 0
	}
	switch cmd {
	case "install":
		keyFile := fs.String("authkey-file", "", "file holding the auth key (else RELNET_AUTH_KEY); copied to "+p.AuthKey)
		if code, ok := parse(); !ok {
			return code
		}
		key := os.Getenv("RELNET_AUTH_KEY")
		_ = os.Unsetenv("RELNET_AUTH_KEY") // children do not need it
		if *keyFile != "" {
			b, err := os.ReadFile(*keyFile)
			if err != nil {
				return failed(err)
			}
			if key = strings.TrimSpace(string(b)); key == "" {
				return failed(fmt.Errorf("%s is empty", *keyFile))
			}
		}
		if err := needRoot(); err != nil {
			return failed(err)
		}
		if err := s.Install(ctx, selfupdate.ServiceConfig{UpArgs: fs.Args(), AuthKey: key}); err != nil {
			return failed(err)
		}
		where := "journalctl -u " + selfupdate.SystemdUnit
		if p.Log != "" {
			where = p.Log
		}
		fmt.Fprintf(stdout, "installed: relnet up runs as a service from %s, now and at boot (log: %s)\n", p.Binary, where)
		return 0
	case "uninstall":
		purge := fs.Bool("purge", false, "also remove "+p.Binary+" and the node's local state (the node stays in the network: relnet down -leave first to delete it)")
		if code, ok := parse(); !ok {
			return code
		}
		if !noArgs() {
			return 2
		}
		if err := needRoot(); err != nil {
			return failed(err)
		}
		if err := s.Uninstall(ctx, *purge); err != nil {
			return failed(err)
		}
		if *purge {
			fmt.Fprintln(stdout, "uninstalled; the binary and the node's local state are gone")
		} else {
			fmt.Fprintf(stdout, "uninstalled; %s and the node's state stay (-purge removes them)\n", p.Binary)
		}
		return 0
	case "status":
		asJSON := fs.Bool("json", false, "print raw JSON")
		if code, ok := parse(); !ok {
			return code
		}
		if !noArgs() {
			return 2
		}
		st, err := s.Status(ctx)
		if err != nil {
			return failed(err)
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(st)
			return 0
		}
		printServiceStatus(stdout, st)
		return 0
	}
	fmt.Fprintln(stderr, serviceUsage)
	return 2
}

func printServiceStatus(w io.Writer, st *selfupdate.ServiceStatus) {
	state := "not installed"
	if st.Installed {
		state = "installed, stopped"
	}
	if st.Running {
		state = fmt.Sprintf("running (pid %d)", st.PID)
	}
	fmt.Fprintf(w, "service  %s\n", state)
	if st.Version != "" {
		fmt.Fprintf(w, "binary   %s\n", st.Version)
	}
	if len(st.Args) > 0 {
		fmt.Fprintf(w, "args     %s\n", strings.Join(st.Args, " "))
	}
	if st.Pending != nil {
		fmt.Fprintf(w, "update   %s → %s, not confirmed yet (until %s)\n", st.Pending.From, st.Pending.To, st.Pending.Deadline.Local().Format("15:04:05"))
	}
	if st.Error != "" {
		fmt.Fprintf(w, "warning  %s\n", st.Error)
	}
}
