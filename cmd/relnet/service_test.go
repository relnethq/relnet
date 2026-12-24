package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"relnet/internal/selfupdate"
)

type fakeService struct {
	installed *selfupdate.ServiceConfig
	purged    *bool
	st        selfupdate.ServiceStatus
	set       []string // SetArgs
	setErr    error
}

func (f *fakeService) SetArgs(_ context.Context, args []string, _ func(int) bool) error {
	f.set = args
	return f.setErr
}

func (f *fakeService) Install(_ context.Context, c selfupdate.ServiceConfig) error {
	f.installed = &c
	return nil
}
func (f *fakeService) Uninstall(_ context.Context, purge bool) error { f.purged = &purge; return nil }
func (f *fakeService) Status(context.Context) (*selfupdate.ServiceStatus, error) {
	return &f.st, nil
}

func TestUPD_ServiceCmd(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, []byte("rla_x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RELNET_AUTH_KEY", "")
	run := func(f *fakeService, root bool, args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := serviceCmd(context.Background(), f, selfupdate.DefaultPaths(), root, args, &out, &errb)
		return code, out.String(), errb.String()
	}
	f := &fakeService{}
	if code, _, e := run(f, true, "install", "-authkey-file", key, "--", "-control", "https://c", "-name", "x"); code != 0 {
		t.Fatal(e)
	}
	if f.installed.AuthKey != "rla_x" || !slices.Equal(f.installed.UpArgs, []string{"-control", "https://c", "-name", "x"}) {
		t.Fatalf("%+v", f.installed)
	}
	f = &fakeService{}
	if code, _, e := run(f, false, "install", "--", "-control", "https://c"); code != 1 || !strings.Contains(e, "sudo") || f.installed != nil {
		t.Fatalf("without root: %d %q", code, e)
	}
	if code, _, _ := run(f, true, "uninstall", "-purge"); code != 0 || !*f.purged {
		t.Fatal("purge")
	}
	f.st = selfupdate.ServiceStatus{Installed: true, Running: true, PID: 7, Version: "v0.8.0"}
	if code, out, _ := run(f, false, "status"); code != 0 || !strings.Contains(out, "running (pid 7)") {
		t.Fatalf("status %q", out)
	}
	if _, out, _ := run(f, false, "status", "-json"); !strings.Contains(out, `"pid": 7`) {
		t.Fatalf("json %q", out)
	}
	for _, bad := range [][]string{nil, {"nope"}, {"status", "x"}, {"install", "-nope"}} {
		if code, _, _ := run(f, true, bad...); code != 2 {
			t.Errorf("%q: exit %d", bad, code)
		}
	}
}

// What Install relies on to check flags: the real `relnet up ... -h -h`
// never starts an agent, and fails for what its parser refuses.
func TestUPD_UpFlagCheck(t *testing.T) {
	if os.Getenv("RELNET_TEST_UP") != "" {
		runUp(strings.Split(os.Getenv("RELNET_TEST_UP"), " "))
		os.Exit(9) // up returned: it must not
	}
	for args, want := range map[string]int{
		"-control https://c -name x":         0,
		"-control https://c -nope":           2,
		"-control https://c -listen-port":    2,
		"-control https://c positional":      2,
		"-control https://127.0.0.1:1 -name": 0, // value missing: not seen, but nothing starts
	} {
		c := exec.Command(os.Args[0], "-test.run=^TestUPD_UpFlagCheck$")
		c.Env = append(os.Environ(), "RELNET_TEST_UP="+args+" -h -h")
		out, _ := c.CombinedOutput()
		if got := c.ProcessState.ExitCode(); got != want {
			t.Errorf("%s: exit %d, want %d\n%s", args, got, want, out)
		}
	}
}
