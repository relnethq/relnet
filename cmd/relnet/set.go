package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"relnet/internal/agent"
	"relnet/internal/execx"
	"relnet/internal/selfupdate"
)

const setUsage = `usage: sudo relnet set -OPTION[=VALUE]...

Changes only the given options of the installed service (relnet service
install), keeps the others and restarts it:

  -exit-node NAME|IP|off            use an exit node (relnet exit-node list)
  -advertise-exit-node[=false]      offer this machine as exit node
  -advertise-routes CIDR[,CIDR...]  offer subnets ("" = none)
  -accept-routes[=false]            use the subnets other machines offer

Also: %s.
See relnet up -h for what each one does.`

// settable are the options of relnet up that relnet set changes. Where the
// node connects and who it is stay with relnet service install.
var settable = []string{
	"exit-node", "advertise-exit-node", "advertise-routes", "accept-routes", // spelled out in setUsage
	"exit-node-strict", "exit-node-dns", "exit-node-allow-lan", "exit-node-dns-upstream",
	"lan-ingress", "snat-subnet-routes", "dns", "dns-port", "listen-port", "backend", "no-lan-endpoints", "path",
}

// goesWith are the options relnet up refuses without another one: turning
// that one off takes them with it.
var goesWith = map[string][]string{
	"exit-node":           {"exit-node-strict"},
	"advertise-exit-node": {"exit-node-allow-lan", "exit-node-dns-upstream"},
	"advertise-routes":    {"lan-ingress"},
}

// runSet is `relnet set`.
func runSet(args []string) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The restart may cut the SSH session this runs in: the check that the
	// agent works, and the way back, go on.
	signal.Ignore(syscall.SIGHUP)
	p := selfupdate.DefaultPaths()
	os.Exit(setCmd(ctx, selfupdate.NewService(execx.New(), p), p, os.Geteuid() == 0, args, os.Stdout, os.Stderr))
}

func setCmd(ctx context.Context, s selfupdate.Service, p selfupdate.Paths, root bool, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintf(stderr, setUsage+"\n", "-"+strings.Join(settable[4:], ", -")) }
	upFlags(fs)
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	bad := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "relnet set: "+format+"\n", a...)
		return 2
	}
	if fs.NArg() > 0 {
		return bad("unexpected argument %q (a yes/no option takes its value after =, as in -accept-routes=false)", fs.Arg(0))
	}
	var changes []upArg
	for _, f := range given(fs) {
		if !slices.Contains(settable, f.Name) {
			return bad("-%s belongs to the installation: change it with relnet service install", f.Name)
		}
		v := f.Value.String()
		if f.Name == "exit-node" && v == "off" {
			v = ""
		}
		changes = append(changes, upArg{name: f.Name, value: v})
	}
	if len(changes) == 0 {
		fs.Usage()
		return 2
	}
	failed := func(err error) int {
		fmt.Fprintf(stderr, "relnet set: %v\n", err)
		return 1
	}
	if !root {
		return failed(errors.New("needs root (run it with sudo)"))
	}
	st, err := s.Status(ctx)
	if err != nil {
		return failed(err)
	}
	if !st.Installed {
		return failed(notInstalled(changes))
	}
	next, dropped, err := changeArgs(st.Args, changes)
	if err != nil {
		return failed(err)
	}
	if slices.Equal(next, st.Args) {
		fmt.Fprintln(stdout, "nothing to change: the service already runs with these options")
		return 0
	}
	o, err := checkUp(next)
	if err != nil {
		return failed(err)
	}
	dir, err := agent.StateDir(o)
	if err != nil {
		return failed(err)
	}
	fmt.Fprintln(stdout, "restarting relnet with the new options...")
	if err := s.SetArgs(ctx, next, func(pid int) bool { return agentStatus(dir, pid) != nil }); err != nil {
		log := "journalctl -u " + selfupdate.SystemdUnit
		if p.Log != "" {
			log = p.Log
		}
		return failed(fmt.Errorf("%w (log: %s)", err, log))
	}
	for _, a := range changes {
		if a.isDefault() {
			fmt.Fprintf(stdout, "off      -%s\n", a.name)
		} else {
			fmt.Fprintf(stdout, "set      %s\n", a.arg())
		}
	}
	for _, d := range dropped {
		fmt.Fprintf(stdout, "off      -%s (it only goes with the option you turned off)\n", d)
	}
	printAfterSet(ctx, stdout, dir, o)
	return 0
}

// given are the flags that were set on fs.
func given(fs *flag.FlagSet) (out []*flag.Flag) {
	fs.Visit(func(f *flag.Flag) { out = append(out, f) })
	return out
}

// checkUp runs args through the parser and the checks of relnet up.
func checkUp(args []string) (agent.Options, error) {
	fs := newUpFlagSet()
	options := upFlags(fs)
	if err := fs.Parse(args); err != nil {
		return agent.Options{}, err
	}
	if fs.NArg() > 0 {
		return agent.Options{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	o, _, err := options()
	return o, err
}

func newUpFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// upArg is one option of relnet up.
type upArg struct{ name, value string }

func (a upArg) arg() string {
	if a.value == "true" {
		return "-" + a.name
	}
	return "-" + a.name + "=" + a.value
}

// isDefault: not giving the option means the same.
func (a upArg) isDefault() bool {
	fs := newUpFlagSet()
	upFlags(fs)
	return fs.Lookup(a.name).DefValue == a.value
}

// changeArgs applies changes to the saved arguments of relnet up. Those it
// does not touch stay as they are written, in their order; an option back to
// its default goes away. dropped are the options removed with another one.
func changeArgs(saved []string, changes []upArg) (next, dropped []string, err error) {
	remove := map[string]bool{}
	for _, c := range changes {
		remove[c.name] = true
	}
	with := map[string]bool{}
	for _, c := range changes {
		if c.isDefault() {
			for _, d := range goesWith[c.name] {
				with[d] = !remove[d]
			}
		}
	}
	fs := newUpFlagSet()
	upFlags(fs)
	for i := 0; i < len(saved); i++ {
		name, _, eq := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(saved[i], "-"), "-"), "=")
		f := fs.Lookup(name)
		if f == nil || !strings.HasPrefix(saved[i], "-") {
			return nil, nil, fmt.Errorf("the service's saved arguments have %q, which this relnet does not know: run relnet service install again", saved[i])
		}
		n := 1
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); !eq && !(ok && b.IsBoolFlag()) {
			n = 2 // its value is the next argument
		}
		if i+n > len(saved) {
			return nil, nil, fmt.Errorf("the service's saved argument %q has no value: run relnet service install again", saved[i])
		}
		if name == "snat" {
			name = "snat-subnet-routes" // its old name
		}
		switch {
		case with[name]:
			if !slices.Contains(dropped, name) {
				dropped = append(dropped, name)
			}
		case !remove[name]:
			next = append(next, saved[i:i+n]...)
		}
		i += n - 1
	}
	for _, c := range changes {
		if !c.isDefault() {
			next = append(next, c.arg())
		}
	}
	return next, dropped, nil
}

// notInstalled explains what to run instead on a machine without the service.
func notInstalled(changes []upArg) error {
	var args []string
	for _, c := range changes {
		if !c.isDefault() {
			args = append(args, c.arg())
		}
	}
	up := strings.Join(append([]string{"-control URL"}, args...), " ")
	return fmt.Errorf(`%w, so there are no saved options to change.
Where you run relnet up yourself, stop it and start it with all its options:
  sudo relnet up %s
Or install the service, and relnet set works from then on:
  sudo relnet service install -- %s`, selfupdate.ErrNotInstalled, up, up)
}

// agentStatus is the status of the running agent with that pid (0 = any);
// nil while it is starting.
func agentStatus(dir string, pid int) *agent.Status {
	st, running, err := agent.ReadStatus(dir)
	if err != nil || !running || st.Phase != "running" || (pid != 0 && st.PID != pid) {
		return nil
	}
	return st
}

// printAfterSet says how routes and the exit node ended up, waiting a little
// for the control server's answer.
func printAfterSet(ctx context.Context, w io.Writer, dir string, o agent.Options) {
	var r *agent.StatusRoutes
	settled := func() bool {
		st := agentStatus(dir, 0)
		if st == nil || st.Routes == nil {
			return false
		}
		r = st.Routes
		if o.ExitNode != "" {
			return r.ExitNodeInUse != ""
		}
		return len(waiting(r)) == 0
	}
	if o.ExitNode == "" && !o.AdvertiseExit && len(o.AdvertiseRoutes) == 0 {
		return
	}
	for end := time.Now().Add(6 * time.Second); !settled() && time.Now().Before(end) && ctx.Err() == nil; {
		time.Sleep(200 * time.Millisecond)
	}
	if r == nil {
		fmt.Fprintln(w, "relnet is starting; see relnet status")
		return
	}
	writeStatusRoutes(w, r)
	if l := waiting(r); len(l) > 0 {
		fmt.Fprintln(w, "\nWaiting for approval: an admin approves it in the panel (Routes) or with relnet routes approve.")
	}
	if o.ExitNode != "" && r.ExitNodeInUse == "" {
		fmt.Fprintln(w, "\nThe option is saved and applies as soon as the exit node is available. See relnet exit-node list.")
	}
}

// waiting are the routes offered and not approved.
func waiting(r *agent.StatusRoutes) []string {
	return slices.DeleteFunc(slices.Clone(r.Advertised), func(p string) bool { return slices.Contains(r.Approved, p) })
}
