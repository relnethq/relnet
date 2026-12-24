package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"relnet/internal/execx"
)

// manager is the OS's supervisor: systemd (systemd.go) or launchd
// (launchd.go). Both compile everywhere, so both are tested everywhere.
type manager interface {
	// check fails when this machine is not run by it (before anything is
	// written).
	check(ctx context.Context) error
	// unit is the contents of Paths.Unit.
	unit(p Paths) []byte
	// start (re)loads Paths.Unit, enables it at boot and (re)starts it.
	start(ctx context.Context) error
	// stop stops it and waits, and takes it out of the boot.
	stop(ctx context.Context) error
	// removed is told that Paths.Unit is gone.
	removed(ctx context.Context) error
	// pid is the running service's process (0 = not running).
	pid(ctx context.Context) (int, error)
	// dropInterface removes ifname if the agent left it behind.
	dropInterface(ctx context.Context, ifname string) error
}

// service is the Service of systemd and launchd (docs/PROTOCOL-M8.md §5.3).
type service struct {
	x execx.Runner
	p Paths
	m manager
	// owner is who, besides root, may own the directories the service runs
	// from (tests: the user running them).
	owner *uint32
}

// launcherEnv tells the launcher (and so the unit) where things are: its
// own defaults are Linux's.
func launcherEnv(p Paths) [][2]string {
	return [][2]string{{"RELNET_SVC_BIN", p.Binary}, {"RELNET_SVC_ARGS", p.Args}, {"RELNET_SVC_STATE", p.State}}
}

// updateFiles is everything an update leaves in Paths.State.
func updateFiles(p Paths) []string {
	var out []string
	for _, f := range []string{PendingFile, PendingFile + ".tmp", PendingFile + ".claim", ResultFile, ResultFile + ".tmp", InfoFile, InfoFile + ".tmp"} {
		out = append(out, filepath.Join(p.State, f))
	}
	return out
}

// flagValue is the last value of flag name in args ("-name v", "-name=v",
// one dash or two).
func flagValue(args []string, name string) (value string, ok bool) {
	for i, a := range args {
		n, v, eq := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-"), "=")
		if a == n || n != name {
			continue // no dash, or another flag
		}
		if !eq && i+1 < len(args) {
			v = args[i+1]
		}
		value, ok = v, true
	}
	return value, ok
}

// checkUpArgs refuses what the service could not run. The flags themselves
// are checked by relnet up's own parser (checkFlags).
func checkUpArgs(args []string) error {
	for _, a := range args {
		switch {
		case a == "":
			return errors.New("an empty argument cannot be kept in the service's arguments (use -flag=value)")
		case strings.ContainsAny(a, "\n\r\x00"):
			return fmt.Errorf("argument %q has a line break", a)
		case strings.Contains(a, "rla_"):
			return errors.New("do not pass auth keys as arguments (other users can read argv); use relnet service install -authkey-file or RELNET_AUTH_KEY")
		}
	}
	if _, ok := flagValue(args, "authkey-file"); ok {
		return errors.New("-authkey-file goes before --: relnet service install -authkey-file FILE -- <relnet up arguments>")
	}
	if v, _ := flagValue(args, "control"); v == "" {
		return errors.New("-control is required: relnet service install -- -control URL ...")
	}
	if v, ok := flagValue(args, "state-dir"); ok && !filepath.IsAbs(v) {
		return fmt.Errorf("-state-dir %q must be an absolute path: the service does not run from this directory", v)
	}
	return nil
}

// checkFlags runs args through the flag parser of bin's own `relnet up`,
// which stops at -h (exit 0) before doing anything. Twice, because a last
// flag without its value would swallow the first one and up would start.
func (s *service) checkFlags(ctx context.Context, bin string, args []string) error {
	argv := append(append([]string{"up"}, args...), "-h", "-h")
	if out, err := s.x.Run(ctx, bin, argv...); err != nil {
		why, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
		if why == "" {
			why = err.Error()
		}
		return fmt.Errorf("relnet up does not take these arguments: %s", why)
	}
	return nil
}

func (s *service) Install(ctx context.Context, c ServiceConfig) error {
	if err := checkUpArgs(c.UpArgs); err != nil {
		return err
	}
	bin := c.Binary
	if bin == "" {
		var err error
		if bin, err = os.Executable(); err != nil {
			return err
		}
	}
	if err := s.checkFlags(ctx, bin, c.UpArgs); err != nil {
		return err
	}
	if err := s.m.check(ctx); err != nil {
		return err
	}
	for _, d := range []string{filepath.Dir(s.p.Binary), filepath.Dir(s.p.Launcher), filepath.Dir(s.p.Args), filepath.Dir(s.p.Unit)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
		// Root runs what is there: whoever else could write there could
		// replace it and be root at the next start.
		if err := onlyRootWrites(d, s.owner); err != nil {
			return fmt.Errorf("not installed: %w", err)
		}
	}
	if err := os.MkdirAll(s.p.State, 0o700); err != nil {
		return err
	}
	if err := s.installBinary(bin); err != nil {
		return fmt.Errorf("installing %s: %w", s.p.Binary, err)
	}
	if err := s.link(); err != nil {
		return fmt.Errorf("linking %s: %w", s.p.Link, err)
	}
	if err := writeFile(s.p.Launcher, Launcher, 0o755); err != nil {
		return err
	}
	args := c.UpArgs
	if c.AuthKey != "" {
		if err := writeFile(s.p.AuthKey, []byte(c.AuthKey+"\n"), 0o600); err != nil {
			return err
		}
		args = append(args[:len(args):len(args)], "-authkey-file", s.p.AuthKey)
	}
	if err := writeFile(s.p.Args, []byte(strings.Join(args, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	if c.AuthKey == "" { // after the arguments that named it
		if err := remove(s.p.AuthKey); err != nil {
			return err
		}
	}
	if err := writeFile(s.p.Unit, s.m.unit(s.p), 0o644); err != nil {
		return err
	}
	return s.m.start(ctx)
}

// installBinary copies bin over Paths.Binary (a rename: it may be running).
// An update in flight is forgotten first: what the admin installs is final,
// and the launcher must not take it back.
func (s *service) installBinary(bin string) error {
	src, err := os.Open(bin)
	if err != nil {
		return err
	}
	defer src.Close()
	si, err := src.Stat()
	if err != nil {
		return err
	}
	if !si.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", bin)
	}
	di, err := os.Stat(s.p.Binary)
	same := err == nil && os.SameFile(si, di)
	tmp := s.p.Binary + ".install"
	if !same {
		if err := writeNew(tmp, 0o755, func(w io.Writer) error { _, err := io.Copy(w, src); return err }); err != nil {
			return err
		}
	}
	if err := remove(updateFiles(s.p)...); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if same {
		return nil
	}
	if err := os.Rename(tmp, s.p.Binary); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(s.p.Binary))
}

// link points Paths.Link (the CLI in PATH) at Paths.Binary, replacing the
// binary an older relnet put there. Root never runs Paths.Link: its
// directory may be writable by a user (Homebrew's /usr/local/bin).
func (s *service) link() error {
	if s.p.Link == "" || s.p.Link == s.p.Binary {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.p.Link), 0o755); err != nil {
		return err
	}
	if t, err := os.Readlink(s.p.Link); err == nil && t == s.p.Binary {
		return nil
	}
	tmp := s.p.Link + ".install"
	if err := remove(tmp); err != nil {
		return err
	}
	if err := os.Symlink(s.p.Binary, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.p.Link); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// onlyRootWrites: dir and every directory above it belong to root (or to
// *owner) and nobody else can write them. A sticky directory (/tmp) may be
// writable by all: others cannot replace an entry that is not theirs.
func onlyRootWrites(dir string, owner *uint32) error {
	d, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	if d, err = filepath.Abs(d); err != nil {
		return err
	}
	for {
		fi, err := os.Lstat(d)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		switch {
		case !ok || st.Uid != 0 && (owner == nil || st.Uid != *owner):
			return fmt.Errorf("%s does not belong to root", d)
		case fi.Mode().Perm()&0o022 != 0 && fi.Mode()&fs.ModeSticky == 0:
			return fmt.Errorf("%s can be written by others than root (mode %o)", d, fi.Mode().Perm())
		}
		up := filepath.Dir(d)
		if up == d {
			return nil
		}
		d = up
	}
}

// How long SetArgs waits for the agent to say it works, and how long one
// that says nothing (the control server is unreachable) must keep running.
var (
	setArgsTimeout = 20 * time.Second
	setArgsStable  = 10 * time.Second
)

func (s *service) SetArgs(ctx context.Context, args []string, ready func(pid int) bool) error {
	if !exists(s.p.Unit) {
		return ErrNotInstalled
	}
	old, err := os.ReadFile(s.p.Args)
	if err != nil {
		return err
	}
	// A restart now would count against the update being tried.
	if u, err := readPending(s.p); err != nil {
		return err
	} else if u != nil {
		return fmt.Errorf("%w: try again in a minute", ErrPending)
	}
	if err := checkUpArgs(withoutKeyFile(args, s.p.AuthKey)); err != nil {
		return err
	}
	if err := s.checkFlags(ctx, s.p.Binary, args); err != nil {
		return err
	}
	if err := writeFile(s.p.Args, []byte(strings.Join(args, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	if err = s.m.start(ctx); err == nil {
		err = s.keepsRunning(ctx, ready)
	}
	if err == nil {
		return nil
	}
	err = fmt.Errorf("relnet did not start with the new options: %w", err)
	back := context.WithoutCancel(ctx) // also after a Ctrl-C
	if berr := writeFile(s.p.Args, old, 0o600); berr != nil {
		return errors.Join(err, fmt.Errorf("the previous options could not be put back: %w", berr))
	}
	if berr := s.m.start(back); berr != nil {
		return errors.Join(err, fmt.Errorf("the previous options are back, but the service did not start: %w", berr))
	}
	return fmt.Errorf("%w; the previous options are back and the service runs with them", err)
}

// withoutKeyFile is args without the -authkey-file Install adds.
func withoutKeyFile(args []string, path string) []string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-authkey-file" && args[i+1] == path {
			return append(args[:i:i], args[i+2:]...)
		}
	}
	return args
}

// keepsRunning waits for ready, or for one process to last setArgsStable.
func (s *service) keepsRunning(ctx context.Context, ready func(pid int) bool) error {
	var (
		first int
		since time.Time
		err   error
	)
	ok := poll(ctx, setArgsTimeout, func() bool {
		pid, perr := s.m.pid(ctx)
		switch {
		case perr != nil:
			return false
		case first == 0 && pid != 0:
			first, since = pid, time.Now()
		case first != 0 && pid != first:
			err = errors.New("the agent exited")
			return true
		}
		return first != 0 && (ready != nil && ready(pid) || time.Since(since) >= setArgsStable)
	})
	if err == nil && !ok {
		if err = ctx.Err(); err == nil {
			err = errors.New("the agent is not running")
		}
	}
	return err
}

func (s *service) Uninstall(ctx context.Context, purge bool) error {
	args, err := readArgs(s.p.Args)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err // not root: nothing has been touched
	}
	ifname, _ := flagValue(args, "iface")
	// Still running = nothing is removed: it would go on without its files.
	if err := s.m.stop(ctx); err != nil {
		return fmt.Errorf("stopping the service: %w", err)
	}
	errs := []error{s.m.dropInterface(ctx, ifname)}
	errs = append(errs, remove(s.p.Unit), s.m.removed(ctx))
	errs = append(errs, remove(s.p.Launcher, s.p.Args, s.p.AuthKey,
		s.p.Binary+".old", s.p.Binary+".old.tmp", s.p.Binary+".new", s.p.Binary+".new.tmp", s.p.Binary+".install"))
	errs = append(errs, remove(updateFiles(s.p)...))
	if purge {
		dir, ok := flagValue(args, "state-dir")
		if !ok || dir == "" {
			if ifname == "" {
				ifname = "relnet0" // agent.DefaultIfaceKey
			}
			dir = filepath.Join(s.p.State, ifname)
		}
		// Only what the agent wrote: -state-dir may be anybody's directory,
		// and another agent or a control may live under Paths.State.
		errs = append(errs, remove(s.p.Binary, filepath.Join(dir, "state.json"), filepath.Join(dir, "status.json")))
		if t, err := os.Readlink(s.p.Link); err == nil && t == s.p.Binary {
			errs = append(errs, remove(s.p.Link))
		}
		_ = os.Remove(dir) // if empty
		_ = os.Remove(s.p.State)
	}
	_ = os.Remove(filepath.Dir(s.p.Launcher)) // if empty
	_ = os.Remove(filepath.Dir(s.p.Args))
	return errors.Join(errs...)
}

func (s *service) Status(ctx context.Context) (*ServiceStatus, error) {
	st := &ServiceStatus{Installed: exists(s.p.Unit)}
	var errs []string
	note := func(err error) {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err.Error())
		}
	}
	if exists(s.p.Binary) {
		vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		out, err := s.x.Run(vctx, s.p.Binary, "version")
		cancel()
		if err != nil {
			note(err)
		} else {
			st.Version, _, _ = strings.Cut(strings.TrimSpace(string(out)), "\n")
		}
	}
	if st.Installed {
		var err error
		st.PID, err = s.m.pid(ctx)
		note(err)
		st.Running = st.PID > 0
		st.Args, err = readArgs(s.p.Args)
		note(err)
		st.Pending, err = readPending(s.p)
		note(err)
		o, err := readOutcome(s.p)
		note(err)
		if o != nil {
			errs = append(errs, fmt.Sprintf("the update to %s was undone (%s)", o.To, o.Reason))
		}
	}
	st.Error = strings.Join(errs, "; ")
	return st, nil
}

// readArgs reads up.args as the launcher does.
func readArgs(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for a := range strings.SplitSeq(string(b), "\n") {
		if a != "" {
			out = append(out, a)
		}
	}
	return out, nil
}

// poll runs f every 200 ms until it is true, ctx ends or timeout passes.
func poll(ctx context.Context, timeout time.Duration, f func() bool) bool {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for !f() {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(200 * time.Millisecond):
		}
	}
	return true
}
