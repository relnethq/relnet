package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx"
	execfake "relnet/internal/execx/fake"
)

func testPaths(t *testing.T) Paths {
	d := t.TempDir()
	p := Paths{
		Binary: d + "/libexec/relnet/relnet", Link: d + "/bin/relnet", Launcher: d + "/libexec/relnet/launch",
		Args: d + "/etc/relnet/up.args", AuthKey: d + "/etc/relnet/authkey",
		State: d + "/Application Support/relnet", Unit: d + "/units/relnet.service", Log: d + "/relnet & co.log",
	}
	for _, f := range []string{p.Binary, p.State + "/x"} {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// me lets the tests' own temporary directories pass for root's.
func me() *uint32 {
	u := uint32(os.Getuid())
	return &u
}

func put(t *testing.T, path, data string, mode fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wantMode(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != mode {
		t.Errorf("%s is %o, want %o", filepath.Base(path), fi.Mode().Perm(), mode)
	}
}

// launchctlFake answers like launchd: print fails unless loaded.
func launchctlFake() (*execfake.Runner, *bool) {
	loaded := new(bool)
	r := &execfake.Runner{}
	r.Func = func(c execfake.Call) ([]byte, error) {
		if c.Name != "launchctl" {
			return nil, nil
		}
		switch c.Args[0] {
		case "print":
			if !*loaded {
				return nil, errors.New("Could not find service")
			}
			return []byte("system/com.relnet.agent = {\n\tstate = running\n\tpid = 4242\n}\n"), nil
		case "bootstrap":
			*loaded = true
		case "bootout":
			*loaded = false
		}
		return nil, nil
	}
	return r, loaded
}

// both runs f with the service of each supervisor.
func both(t *testing.T, f func(t *testing.T, s *service, x *execfake.Runner, p Paths)) {
	t.Run("systemd", func(t *testing.T) {
		p, x := testPaths(t), &execfake.Runner{}
		x.Responses = map[string]execfake.Response{"systemctl show -p MainPID --value relnet.service": {Out: []byte("4242\n")}}
		f(t, &service{x: x, p: p, m: systemd{x: x, p: p}, owner: me()}, x, p)
	})
	t.Run("launchd", func(t *testing.T) {
		p := testPaths(t)
		x, _ := launchctlFake()
		f(t, &service{x: x, p: p, m: launchd{x: x, p: p}, owner: me()}, x, p)
	})
}

func TestUPD_InstallUninstall(t *testing.T) {
	both(t, func(t *testing.T, s *service, x *execfake.Runner, p Paths) {
		ctx := context.Background()
		src := filepath.Join(t.TempDir(), "relnet")
		put(t, src, "binary 1", 0o700)
		up := []string{"-control", "https://c", "-name", "a b"}
		if err := s.Install(ctx, ServiceConfig{UpArgs: up, AuthKey: "rla_secret", Binary: src}); err != nil {
			t.Fatal(err)
		}
		if get(t, p.Binary) != "binary 1" || get(t, p.Launcher) != string(Launcher) || get(t, p.AuthKey) != "rla_secret\n" {
			t.Fatal("installed files differ")
		}
		if got := get(t, p.Args); got != "-control\nhttps://c\n-name\na b\n-authkey-file\n"+p.AuthKey+"\n" {
			t.Fatalf("up.args %q", got)
		}
		wantMode(t, p.Binary, 0o755)
		wantMode(t, p.Launcher, 0o755)
		wantMode(t, p.Args, 0o600)
		wantMode(t, p.AuthKey, 0o600)
		for _, c := range x.Argvs() {
			if strings.Contains(c, "rla_") {
				t.Fatalf("auth key in argv: %s", c)
			}
		}

		// Again, with an update in flight: what the admin installs is final.
		put(t, p.State+"/"+PendingFile, "99999999999 1\n", 0o600)
		put(t, p.State+"/"+PendingFile+".claim", "1 1\n", 0o600)
		put(t, src, "binary 2", 0o700)
		x.Reset()
		if err := s.Install(ctx, ServiceConfig{UpArgs: up[:2], Binary: src}); err != nil {
			t.Fatal(err)
		}
		if get(t, p.Binary) != "binary 2" || get(t, p.Args) != "-control\nhttps://c\n" || exists(p.AuthKey) {
			t.Fatal("install again did not replace everything")
		}
		for _, f := range updateFiles(p) {
			if exists(f) {
				t.Errorf("%s still there", f)
			}
		}
		if !slices.ContainsFunc(x.Argvs(), func(c string) bool {
			return c == "systemctl restart relnet.service" || c == "launchctl bootstrap system "+p.Unit
		}) {
			t.Fatalf("not restarted: %q", x.Argvs())
		}
		// Installing from the installed binary itself.
		if err := s.Install(ctx, ServiceConfig{UpArgs: up[:2], Binary: p.Binary}); err != nil || get(t, p.Binary) != "binary 2" {
			t.Fatal("reinstall in place:", err)
		}

		node := p.State + "/relnet0/state.json"
		put(t, node, "{}", 0o600)
		put(t, p.Binary+".old", "old", 0o755)
		if err := s.Uninstall(ctx, false); err != nil {
			t.Fatal(err)
		}
		// The launcher's directory stays: the binary is there too.
		for _, f := range []string{p.Unit, p.Launcher, p.Args, p.AuthKey, filepath.Dir(p.Args), p.Binary + ".old"} {
			if exists(f) {
				t.Errorf("%s left behind", f)
			}
		}
		if !exists(p.Binary) || !exists(node) {
			t.Fatal("uninstall without -purge took the binary or the node's state")
		}
		if err := s.Uninstall(ctx, true); err != nil { // and again is fine
			t.Fatal(err)
		}
		if exists(p.Binary) || exists(p.State) {
			t.Fatal("-purge left the binary or the node's state")
		}
	})
}

// -purge removes the node of the service and nothing else in those
// directories.
func TestUPD_PurgeOnlyItsNode(t *testing.T) {
	both(t, func(t *testing.T, s *service, x *execfake.Runner, p Paths) {
		dir := t.TempDir()
		put(t, p.Unit, "", 0o644)
		put(t, p.Args, "-control\nhttps://c\n-state-dir="+dir+"\n", 0o600)
		put(t, dir+"/state.json", "{}", 0o600)
		put(t, dir+"/photos", "", 0o600)
		put(t, p.State+"/other/state.json", "{}", 0o600)
		if err := s.Uninstall(context.Background(), true); err != nil {
			t.Fatal(err)
		}
		if exists(dir+"/state.json") || !exists(dir+"/photos") || !exists(p.State+"/other/state.json") {
			t.Fatal("wrong files purged")
		}
	})
}

func TestUPD_InstallRefusesBadArgs(t *testing.T) {
	for name, c := range map[string]ServiceConfig{
		"no control":     {UpArgs: []string{"-name", "x"}},
		"empty argument": {UpArgs: []string{"-control", "https://c", "-name", ""}},
		"line break":     {UpArgs: []string{"-control", "https://c", "-name", "a\nb"}},
		"key in argv":    {UpArgs: []string{"-control", "https://c", "rla_abc"}},
		"authkey-file":   {UpArgs: []string{"-control", "https://c", "--authkey-file=/x"}},
		"relative state": {UpArgs: []string{"-control", "https://c", "-state-dir", "here"}},
	} {
		both(t, func(t *testing.T, s *service, x *execfake.Runner, p Paths) {
			if err := s.Install(context.Background(), c); err == nil || exists(p.Unit) || len(x.Calls()) != 0 {
				t.Errorf("%s: err %v, calls %q", name, err, x.Argvs())
			}
		})
	}
	// What relnet up's own parser refuses: nothing is written.
	both(t, func(t *testing.T, s *service, x *execfake.Runner, p Paths) {
		x.Responses = map[string]execfake.Response{"/src up -control https://c -nope -h -h": {Out: []byte("flag provided but not defined: -nope\nUsage"), Err: errors.New("exit 2")}}
		err := s.Install(context.Background(), ServiceConfig{UpArgs: []string{"-control", "https://c", "-nope"}, Binary: "/src"})
		if err == nil || !strings.Contains(err.Error(), "-nope") || exists(p.Unit) {
			t.Fatalf("err %v", err)
		}
	})
}

// A service that does not stop keeps its files.
func TestUPD_UninstallStopFails(t *testing.T) {
	p, x := testPaths(t), &execfake.Runner{}
	x.Responses = map[string]execfake.Response{"systemctl disable --now relnet.service": {Err: errors.New("no")}}
	put(t, p.Unit, "", 0o644)
	put(t, p.Launcher, "", 0o755)
	s := &service{x: x, p: p, m: systemd{x: x, p: p}, owner: me()}
	if err := s.Uninstall(context.Background(), true); err == nil || !exists(p.Unit) || !exists(p.Launcher) {
		t.Fatalf("err %v", err)
	}
}

func TestUPD_Status(t *testing.T) {
	both(t, func(t *testing.T, s *service, x *execfake.Runner, p Paths) {
		ctx := context.Background()
		st, err := s.Status(ctx)
		if err != nil || st.Installed || st.Running || st.Error != "" {
			t.Fatalf("before: %+v, %v", st, err)
		}
		src := filepath.Join(t.TempDir(), "relnet")
		put(t, src, "b", 0o755)
		if x.Responses == nil {
			x.Responses = map[string]execfake.Response{}
		}
		x.Responses[p.Binary+" version"] = execfake.Response{Out: []byte("v0.8.0\n")}
		if err := s.Install(ctx, ServiceConfig{UpArgs: []string{"-control", "https://c"}, Binary: src}); err != nil {
			t.Fatal(err)
		}
		put(t, p.State+"/"+InfoFile, `{"from":"v0.8.0","to":"v0.8.1"}`, 0o600)
		put(t, p.State+"/"+PendingFile, "1800000000 1\n", 0o600)
		st, err = s.Status(ctx)
		if err != nil || !st.Installed || !st.Running || st.PID != 4242 || st.Version != "v0.8.0" || st.Error != "" ||
			!slices.Equal(st.Args, []string{"-control", "https://c"}) || st.Pending == nil || st.Pending.To != "v0.8.1" || st.Pending.Deadline.Unix() != 1800000000 {
			t.Fatalf("running: %+v, %v", st, err)
		}
		_ = os.Remove(p.State + "/" + PendingFile)
		put(t, p.State+"/"+ResultFile, "rolled_back crash_loop 1\n", 0o600)
		if st, _ = s.Status(ctx); st.Pending != nil || !strings.Contains(st.Error, "crash_loop") {
			t.Fatalf("after a rollback: %+v", st)
		}
	})
}

// The contract of PROTOCOL-M8 §5.3.
func TestUPD_Units(t *testing.T) {
	p := testPaths(t)
	u := string(systemd{}.unit(p))
	head, svc, _ := strings.Cut(u, "[Service]")
	if !strings.Contains(head, "\nStartLimitIntervalSec=0\n") {
		t.Error("StartLimitIntervalSec=0 must be in [Unit]")
	}
	for _, l := range []string{"ExecStart=" + p.Launcher, "Restart=always", "RestartSec=1", "RestartForceExitStatus=75", "SuccessExitStatus=75",
		"RestartPreventExitStatus=3 4", `Environment="RELNET_SVC_STATE=` + p.State + `"`} {
		if !strings.Contains(svc, "\n"+l+"\n") {
			t.Errorf("unit without %q", l)
		}
	}
	plist := string(launchd{}.unit(p))
	for _, l := range []string{"<string>com.relnet.agent</string>", "<key>RunAtLoad</key><true/>", "<key>KeepAlive</key><true/>",
		"<key>ThrottleInterval</key><integer>1</integer>", "<key>ExitTimeOut</key><integer>15</integer>",
		"<key>RELNET_SVC_STATE</key><string>" + p.State + "</string>", "relnet &amp; co.log"} {
		if !strings.Contains(plist, l) {
			t.Errorf("plist without %q", l)
		}
	}
	if lint, err := exec.LookPath("plutil"); err == nil {
		if _, err := execx.New().RunInput(context.Background(), []byte(plist), lint, "-lint", "-"); err != nil {
			t.Error(err)
		}
	}
}

func TestSetArgs(t *testing.T) {
	defer func(a, b time.Duration) { setArgsTimeout, setArgsStable = a, b }(setArgsTimeout, setArgsStable)
	setArgsTimeout, setArgsStable = time.Second, 300*time.Millisecond
	both(t, func(t *testing.T, s *service, x *execfake.Runner, p Paths) {
		ctx := context.Background()
		next := []string{"-control", "https://c", "-accept-routes", "-authkey-file", p.AuthKey}
		if err := s.SetArgs(ctx, next, nil); !errors.Is(err, ErrNotInstalled) {
			t.Fatalf("not installed: %v", err)
		}
		put(t, p.Binary, "b", 0o755)
		if err := s.Install(ctx, ServiceConfig{UpArgs: []string{"-control", "https://c"}, AuthKey: "rla_x", Binary: p.Binary}); err != nil {
			t.Fatal(err)
		}
		old := get(t, p.Args)
		restarts := func() (n int) {
			for _, c := range x.Argvs() {
				if c == "systemctl restart relnet.service" || c == "launchctl bootstrap system "+p.Unit {
					n++
				}
			}
			return n
		}

		x.Reset()
		if err := s.SetArgs(ctx, next, func(pid int) bool { return pid == 4242 }); err != nil {
			t.Fatal(err)
		}
		if get(t, p.Args) != strings.Join(next, "\n")+"\n" || get(t, p.AuthKey) != "rla_x\n" || restarts() != 1 {
			t.Fatalf("args %q, %d restarts", get(t, p.Args), restarts())
		}
		wantMode(t, p.Args, 0o600)
		// An agent that never says it works (no control server) but lasts.
		if err := s.SetArgs(ctx, next[:2], func(int) bool { return false }); err != nil {
			t.Fatal(err)
		}

		// Refused before anything is written or restarted.
		put(t, p.Args, old, 0o600)
		x.Reset()
		for _, bad := range [][]string{{"-name", "x"}, {"-control", "https://c", "-name", "a\nb"}, {"-control", "https://c", "-authkey-file", "/other"}} {
			if err := s.SetArgs(ctx, bad, nil); err == nil {
				t.Errorf("%q accepted", bad)
			}
		}
		put(t, p.State+"/"+PendingFile, "99999999999 1\n", 0o600)
		if err := s.SetArgs(ctx, next, nil); !errors.Is(err, ErrPending) {
			t.Errorf("during an update: %v", err)
		}
		_ = os.Remove(p.State + "/" + PendingFile)
		if get(t, p.Args) != old || restarts() != 0 {
			t.Fatal("a refused change was applied")
		}

		// An agent that keeps exiting: another pid every time.
		inner, resp, pid := x.Func, x.Responses, 100
		x.Responses = nil
		x.Func = func(c execfake.Call) ([]byte, error) {
			if c.Name == "systemctl" && c.Args[0] == "show" && c.Args[2] == "MainPID" {
				pid++
				return fmt.Appendf(nil, "%d\n", pid), nil
			}
			if inner == nil {
				return nil, nil
			}
			out, err := inner(c)
			if strings.Contains(string(out), "pid = ") {
				pid++
				out = fmt.Appendf(nil, "\tpid = %d\n", pid)
			}
			return out, err
		}
		err := s.SetArgs(ctx, next, func(int) bool { return false })
		if err == nil || !strings.Contains(err.Error(), "previous options are back") || get(t, p.Args) != old || restarts() != 2 {
			t.Fatalf("err %v, args %q, %d restarts", err, get(t, p.Args), restarts())
		}
		x.Func, x.Responses = inner, resp
	})
}

// 1.8 (C-09): the service, which runs as root, is never installed in a
// directory (or under one) that somebody else can write.
func TestUPD_InstallRefusesWritableDirs(t *testing.T) {
	for name, break_ := range map[string]func(s *service, p Paths){
		"binary directory":   func(s *service, p Paths) { _ = os.Chmod(filepath.Dir(p.Binary), 0o777) },
		"directory above it": func(s *service, p Paths) { _ = os.Chmod(filepath.Dir(filepath.Dir(p.Binary)), 0o775) },
		"launcher directory": func(s *service, p Paths) {
			put(t, p.Launcher, "", 0o755)
			_ = os.Chmod(filepath.Dir(p.Launcher), 0o757)
		},
		"not root's": func(s *service, p Paths) {
			if os.Getuid() == 0 { // root's own directories are always fine: give it away
				if err := os.Chown(filepath.Dir(p.Binary), 1, -1); err != nil {
					t.Fatal(err)
				}
				return
			}
			u := *s.owner + 1
			s.owner = &u
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, x := testPaths(t), &execfake.Runner{}
			s := &service{x: x, p: p, m: systemd{x: x, p: p}, owner: me()}
			src := filepath.Join(t.TempDir(), "relnet")
			put(t, src, "binary", 0o755)
			if err := os.MkdirAll(filepath.Dir(p.Binary), 0o755); err != nil {
				t.Fatal(err)
			}
			break_(s, p)
			err := s.Install(context.Background(), ServiceConfig{UpArgs: []string{"-control", "https://c"}, Binary: src})
			if err == nil || !strings.Contains(err.Error(), "not installed") {
				t.Fatalf("err %v", err)
			}
			if exists(p.Binary) || exists(p.Unit) {
				t.Fatal("installed anyway")
			}
		})
	}
	// A sticky directory writable by all (/tmp) is fine.
	d := filepath.Join(t.TempDir(), "sticky")
	if err := os.MkdirAll(d+"/relnet", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := onlyRootWrites(d+"/relnet", me()); err != nil {
		t.Errorf("sticky: %v", err)
	}
	if err := onlyRootWrites("/", nil); err != nil {
		t.Errorf("/: %v", err)
	}
}

// 1.8 (C-09): the CLI in PATH is a link to the binary the service runs; an
// old binary there is replaced, and -purge removes the link.
func TestUPD_InstallLinksTheCLI(t *testing.T) {
	both(t, func(t *testing.T, s *service, x *execfake.Runner, p Paths) {
		put(t, p.Link, "old relnet", 0o755)
		src := filepath.Join(t.TempDir(), "relnet")
		put(t, src, "binary", 0o755)
		if err := s.Install(context.Background(), ServiceConfig{UpArgs: []string{"-control", "https://c"}, Binary: src}); err != nil {
			t.Fatal(err)
		}
		if l, err := os.Readlink(p.Link); err != nil || l != p.Binary {
			t.Fatalf("link %q, %v", l, err)
		}
		if get(t, p.Link) != "binary" {
			t.Fatal("the link does not lead to the binary")
		}
		if err := s.Uninstall(context.Background(), true); err != nil {
			t.Fatal(err)
		}
		if exists(p.Link) || exists(p.Binary) {
			t.Fatal("purge left the link or the binary")
		}
	})
}
