package selfupdate

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/releasesig"
	sigfake "relnet/internal/releasesig/fake"
)

const platform = runtime.GOOS + "/" + runtime.GOARCH

// Binaries are scripts: a test can see which one the launcher starts.
const (
	oldBin = "#!/bin/sh\necho old \"$@\"\n"
	newBin = "#!/bin/sh\necho new \"$@\"\n"
)

// machine is an installed service as its agent sees it.
type machine struct {
	*applier
	sg    *sigfake.Signer
	waits []time.Duration
}

func newMachine(t *testing.T, current string) *machine {
	p := testPaths(t)
	put(t, p.Binary, oldBin, 0o755)
	put(t, p.Launcher, string(Launcher), 0o755)
	put(t, p.Args, "-control\nhttps://c\n", 0o600)
	return machineAt(p, sigfake.NewSigner(), current)
}

func machineAt(p Paths, sg *sigfake.Signer, current string) *machine {
	m := &machine{applier: newApplier(p, sg.Verifier(), current), sg: sg}
	m.getenv = func(k string) string { return map[string]string{"INVOCATION_ID": "x"}[k] }
	m.exe = func() (string, error) { return p.Binary, nil }
	m.ppid = func() int { return 1 }
	m.owner = uint32(os.Getuid())
	m.wait = func(ctx context.Context, d time.Duration) error { m.waits = append(m.waits, d); return ctx.Err() }
	return m
}

func order(r *sigfake.Release) Order {
	return Order{ID: "upd_" + r.Version, Version: r.Version, Manifest: r.Manifest, Sig: r.Sig}
}

// serve is a Fetch of data that counts its calls.
func serve(data string, calls *int) Fetch {
	return func(_ context.Context, off int64) (io.ReadCloser, bool, error) {
		*calls++
		return io.NopCloser(strings.NewReader(data[off:])), off > 0, nil
	}
}

func (m *machine) untouched(t *testing.T) {
	t.Helper()
	if get(t, m.p.Binary) != oldBin {
		t.Error("the binary changed")
	}
	if i, err := m.Pending(); i != nil || err != nil {
		t.Errorf("pending %v, %v", i, err)
	}
	if exists(m.p.Binary+".new") || exists(m.p.Binary+".new.tmp") {
		t.Error("download left behind")
	}
}

func TestUPD_Apply(t *testing.T) {
	m := newMachine(t, "v0.8.0")
	calls, states := 0, []string{}
	put(t, m.p.State+"/"+ResultFile, "rolled_back deadline 1\n", 0o600) // an old one
	err := m.Apply(t.Context(), order(m.sg.Release("v0.8.1", map[string][]byte{platform: []byte(newBin)})), serve(newBin, &calls), func(s string) {
		states = append(states, s)
		if get(t, m.p.Binary) != oldBin {
			t.Error("applying reported after the swap")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if get(t, m.p.Binary) != newBin || get(t, m.p.Binary+".old") != oldBin || calls != 1 || !slices.Equal(states, []string{"applying"}) {
		t.Fatalf("%d downloads, states %q", calls, states)
	}
	wantMode(t, m.p.Binary, 0o755)
	i, err := m.Pending()
	if err != nil || i == nil || i.Order != "upd_v0.8.1" || i.From != "v0.8.0" || i.To != "v0.8.1" || i.Deadline.Sub(i.At) != HealthyWithin {
		t.Fatalf("pending %+v, %v", i, err)
	}
	if o, _ := m.Outcome(); o != nil {
		t.Fatalf("outcome %+v of another update", o)
	}
	// Not twice, and the old process cannot confirm its successor.
	if err := m.Apply(t.Context(), order(m.sg.Release("v0.8.2", map[string][]byte{platform: []byte(newBin)})), serve(newBin, &calls), nil); !errors.Is(err, ErrPending) {
		t.Fatalf("second Apply: %v", err)
	}
	if ok, err := m.Confirm(); ok || err == nil {
		t.Fatal("the old process confirmed the update")
	}
}

// Golden rule: what the compiled keys did not sign is neither asked for nor
// left on disk, and nothing is ever executed (Apply has no exec at all: the
// download exists only as .new.tmp, 0600, until size and sha256 match).
func TestUPD_ApplyRefuses(t *testing.T) {
	bins := map[string][]byte{platform: []byte(newBin)}
	for _, c := range []struct {
		name, current string
		order         func(m *machine) Order
		served        string
		want          error
		downloads     int
	}{
		{"another key", "v0.8.0", func(*machine) Order { return order(sigfake.NewSigner().Release("v0.8.1", bins)) }, newBin, releasesig.ErrUnknownKey, 0},
		{"no signature", "v0.8.0", func(m *machine) Order { o := order(m.sg.Release("v0.8.1", bins)); o.Sig = nil; return o }, newBin, releasesig.ErrMalformed, 0},
		{"manifest changed", "v0.8.0", func(m *machine) Order {
			o := order(m.sg.Release("v0.8.1", bins))
			o.Manifest = bytes.Replace(o.Manifest, []byte("sha256\":\""), []byte("sha256\": \""), 1)
			return o
		}, newBin, releasesig.ErrBadSignature, 0},
		{"another version", "v0.8.0", func(m *machine) Order { o := order(m.sg.Release("v0.8.1", bins)); o.Version = "v0.8.2"; return o }, newBin, releasesig.ErrVersionMismatch, 0},
		{"older", "v0.9.0", func(m *machine) Order { return order(m.sg.Release("v0.8.1", bins)) }, newBin, ErrDowngrade, 0},
		{"the same", "v0.8.1", func(m *machine) Order { return order(m.sg.Release("v0.8.1", bins)) }, newBin, ErrDowngrade, 0},
		{"older than a prerelease", "v0.9.0-rc1", func(m *machine) Order { return order(m.sg.Release("v0.8.1", bins)) }, newBin, ErrDowngrade, 0},
		{"no binary for us", "v0.8.0", func(m *machine) Order {
			return order(m.sg.Release("v0.8.1", map[string][]byte{"plan9/mips": []byte(newBin)}))
		}, newBin, ErrNoAsset, 0},
		{"another binary", "v0.8.0", func(m *machine) Order { return order(m.sg.Release("v0.8.1", bins)) }, strings.Replace(newBin, "new", "bad", 1), releasesig.ErrFileMismatch, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, calls := newMachine(t, c.current), 0
			err := m.Apply(t.Context(), c.order(m), serve(c.served, &calls), func(string) { t.Error("applying reported") })
			if !errors.Is(err, c.want) || calls != c.downloads {
				t.Fatalf("err %v, want %v; %d downloads", err, c.want, calls)
			}
			m.untouched(t)
		})
	}
	for name, c := range map[string]struct {
		current string
		down    bool
	}{"ordered downgrade": {"v0.9.0", true}, "prerelease of it": {"v0.8.1-rc1", false}, "dev build": {"dev+abc", false}} {
		m, calls := newMachine(t, c.current), 0
		o := order(m.sg.Release("v0.8.1", bins))
		o.Downgrade = c.down
		if err := m.Apply(t.Context(), o, serve(newBin, &calls), nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUPD_Supervised(t *testing.T) {
	calls := 0
	for name, break_ := range map[string]func(m *machine){
		"by hand":              func(m *machine) { m.getenv = func(string) string { return "" } },
		"inherited INVOCATION": func(m *machine) { m.ppid = func() int { return 4321 } },
		"another launchd job": func(m *machine) {
			m.getenv = func(k string) string { return map[string]string{"XPC_SERVICE_NAME": "com.other"}[k] }
		},
		"another binary":     func(m *machine) { m.exe = func() (string, error) { return "/tmp/relnet", nil } },
		"no launcher":        func(m *machine) { _ = os.Remove(m.p.Launcher) },
		"not root's":         func(m *machine) { m.owner++ },
		"writable binary":    func(m *machine) { _ = os.Chmod(m.p.Binary, 0o757) },
		"writable launcher":  func(m *machine) { _ = os.Chmod(m.p.Launcher, 0o775) },
		"writable directory": func(m *machine) { _ = os.Chmod(filepath.Dir(m.p.Binary), 0o777) },
		"writable above":     func(m *machine) { _ = os.Chmod(filepath.Dir(filepath.Dir(m.p.Binary)), 0o777) },
	} {
		m := newMachine(t, "v0.8.0")
		if err := m.Supervised(); err != nil {
			t.Fatal(err)
		}
		break_(m)
		if err := m.Supervised(); !errors.Is(err, ErrNotSupervised) {
			t.Errorf("%s: %v", name, err)
		}
		err := m.Apply(t.Context(), order(m.sg.Release("v0.8.1", map[string][]byte{platform: []byte(newBin)})), serve(newBin, &calls), nil)
		if !errors.Is(err, ErrNotSupervised) || calls != 0 {
			t.Errorf("%s: Apply %v, %d downloads", name, err, calls)
		}
	}
	m := newMachine(t, "v0.8.0")
	m.getenv = func(k string) string { return map[string]string{"XPC_SERVICE_NAME": LaunchdLabel}[k] }
	if err := m.Supervised(); err != nil {
		t.Errorf("launchd: %v", err)
	}
}

// cut gives n bytes and then breaks.
type cut struct {
	io.Reader
	err error
}

func (c *cut) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	if err == io.EOF {
		err = c.err
	}
	return n, err
}

func TestUPD_DownloadResumes(t *testing.T) {
	data := newBin + strings.Repeat("# filler\n", 9000)
	for name, resumes := range map[string]bool{"with Range": true, "without": false} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t, "v0.8.0")
			var offs []int64
			fetch := func(_ context.Context, off int64) (io.ReadCloser, bool, error) {
				offs = append(offs, off)
				switch len(offs) {
				case 1:
					return nil, false, &cc.Error{Status: 503, Code: "rate_limited"}
				case 2: // cut with an error
					return io.NopCloser(&cut{strings.NewReader(data[:30000]), io.ErrUnexpectedEOF}), false, nil
				case 3: // cut without one
					if resumes {
						return io.NopCloser(strings.NewReader(data[off:50000])), true, nil
					}
					return io.NopCloser(strings.NewReader(data[:50000])), false, nil
				}
				if resumes {
					return io.NopCloser(strings.NewReader(data[off:])), true, nil
				}
				return io.NopCloser(strings.NewReader(data)), false, nil
			}
			if err := m.Apply(t.Context(), order(m.sg.Release("v0.8.1", map[string][]byte{platform: []byte(data)})), fetch, nil); err != nil {
				t.Fatal(err)
			}
			if get(t, m.p.Binary) != data || !slices.Equal(offs, []int64{0, 0, 30000, 50000}) {
				t.Fatalf("offsets %v", offs)
			}
			if !slices.Equal(m.waits, []time.Duration{time.Second, time.Second, time.Second}) {
				t.Fatalf("waits %v", m.waits)
			}
		})
	}
}

// The update was cancelled, or the agent is stopping: at any moment before
// the swap nothing stays.
func TestUPD_ApplyCancelled(t *testing.T) {
	for _, when := range []string{"refused", "downloading", "applying"} {
		m := newMachine(t, "v0.8.0")
		ctx, cancel := context.WithCancel(t.Context())
		fetch := func(_ context.Context, off int64) (io.ReadCloser, bool, error) {
			switch when {
			case "refused":
				return nil, false, &cc.Error{Status: 409, Code: "update_not_available"}
			case "downloading":
				cancel()
				return nil, false, ctx.Err()
			}
			return io.NopCloser(strings.NewReader(newBin[off:])), true, nil
		}
		err := m.Apply(ctx, order(m.sg.Release("v0.8.1", map[string][]byte{platform: []byte(newBin)})), fetch, func(string) { cancel() })
		if err == nil || (when != "refused" && !errors.Is(err, context.Canceled)) || len(m.waits) > 0 {
			t.Errorf("%s: %v, waits %v", when, err, m.waits)
		}
		m.untouched(t)
		cancel()
	}
}

// A swap that fails leaves nothing pending.
func TestUPD_SwapFails(t *testing.T) {
	m := newMachine(t, "v0.8.0")
	if err := os.RemoveAll(m.p.State); err != nil {
		t.Fatal(err)
	}
	calls := 0
	if err := m.Apply(t.Context(), order(m.sg.Release("v0.8.1", map[string][]byte{platform: []byte(newBin)})), serve(newBin, &calls), nil); err == nil {
		t.Fatal("applied without a state directory")
	}
	m.untouched(t)
}

// launch runs the launcher until what it starts exits, and returns what that
// printed.
func launch(t *testing.T, p Paths) string {
	t.Helper()
	c := exec.Command("/bin/sh", p.Launcher)
	for _, e := range launcherEnv(p) {
		c.Env = append(c.Env, e[0]+"="+e[1])
	}
	c.Env = append(c.Env, "PATH=/usr/bin:/bin")
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var out bytes.Buffer
	c.Stdout = &out // not stderr: the guard keeps it open
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c.Stderr = f
	c.WaitDelay = 100 * time.Millisecond
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	err = c.Wait()
	// The supervisor's part: the guard goes with the agent.
	_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		t.Logf("launcher: %v\n%s", err, get(t, f.Name()))
	}
	return strings.TrimSpace(out.String())
}

// kill -9 after each step of Apply, in a real process: the launcher always
// finds a whole binary, and the next order works.
func TestUPD_KilledAtEachStep(t *testing.T) {
	bins := map[string][]byte{platform: []byte(newBin)}
	if at := os.Getenv("RELNET_TEST_KILL_AT"); at != "" {
		// The child: dies inside Apply.
		die := func() { _ = syscall.Kill(os.Getpid(), syscall.SIGKILL); select {} }
		d := os.Getenv("RELNET_TEST_DIR")
		p := Paths{Binary: d + "/libexec/relnet/relnet", Launcher: d + "/libexec/relnet/launch", Args: d + "/etc/relnet/up.args", State: d + "/Application Support/relnet"}
		m := machineAt(p, sigfake.NewSigner(), "v0.8.0")
		m.step = func(s string) {
			if s == at {
				die()
			}
		}
		calls := 0
		fetch := serve(newBin, &calls)
		if at == "half" {
			fetch = func(context.Context, int64) (io.ReadCloser, bool, error) {
				return io.NopCloser(io.MultiReader(strings.NewReader(newBin[:12]), readFunc(func([]byte) (int, error) { die(); return 0, nil }))), false, nil
			}
		}
		t.Fatalf("survived: %v", m.Apply(t.Context(), order(m.sg.Release("v0.8.1", bins)), fetch, nil))
	}
	for _, c := range []struct{ at, starts, result string }{
		{"half", "old", ""},
		{"new.tmp", "old", ""},
		{"new", "old", ""},
		{"old", "old", ""},
		{"pending", "old", "no_swap"},
		{"swap", "new", ""},
	} {
		t.Run(c.at, func(t *testing.T) {
			m := newMachine(t, "v0.8.0")
			cmd := exec.Command(os.Args[0], "-test.run=^TestUPD_KilledAtEachStep$")
			cmd.Env = append(os.Environ(), "RELNET_TEST_KILL_AT="+c.at, "RELNET_TEST_DIR="+filepath.Dir(filepath.Dir(filepath.Dir(m.p.Binary))))
			out, _ := cmd.CombinedOutput()
			if ws := cmd.ProcessState.Sys().(syscall.WaitStatus); ws.Signal() != syscall.SIGKILL {
				t.Fatalf("the child was not killed: %v\n%s", cmd.ProcessState, out)
			}
			if got := launch(t, m.p); got != c.starts+" up -control https://c" {
				t.Fatalf("started %q, want the %s binary", got, c.starts)
			}
			reason := ""
			if o, err := m.Outcome(); err != nil {
				t.Fatal(err)
			} else if o != nil {
				reason = o.Reason
			}
			if reason != c.result {
				t.Fatalf("outcome %q, want %q", reason, c.result)
			}
			if c.starts == "new" {
				return
			}
			calls := 0
			if err := m.Apply(t.Context(), order(m.sg.Release("v0.8.1", bins)), serve(newBin, &calls), nil); err != nil {
				t.Fatalf("next order: %v", err)
			}
			if got := launch(t, m.p); !strings.HasPrefix(got, "new") {
				t.Fatalf("after the next order it started %q", got)
			}
		})
	}
}

type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }
