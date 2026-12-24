//go:build privileged

package selfupdate

// SP2 as a test: Service and Applier on the real paths under a real systemd.
// Run by scripts/spike-selfupdate.sh docker-test (systemd as PID 1). The
// "relnet" it installs is this test binary with a version at its end: the
// Applier runs inside the process it replaces, as in relnet up.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relnet/internal/execx"
	"relnet/internal/releasesig"
	sigfake "relnet/internal/releasesig/fake"
)

const privDir = "/run/relnet-selfupdate-test"

// Versions by what they do.
const (
	vOld   = "v0.8.0"
	vGood  = "v0.8.1"
	vCrash = "v0.8.2" // exits 1
	vHang  = "v0.8.3" // never confirms nor exits
)

type privOrder struct {
	Order
	File string
}

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && (os.Args[1] == "up" || os.Args[1] == "version") {
		os.Exit(privAgent(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func privAgent(args []string) int {
	b, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		panic(err)
	}
	version := string(b[bytes.LastIndexByte(b, '@')+1:])
	switch {
	case args[0] == "version":
		fmt.Println(version)
		return 0
	case args[len(args)-1] == "-h":
		return 0
	case version == vCrash:
		return 1
	case version == vHang:
		select {}
	}
	pub, err := os.ReadFile(privDir + "/pub")
	if err != nil {
		panic(err)
	}
	a := NewApplier(DefaultPaths(), releasesig.NewVerifier(releasesig.Keyring{Release: []ed25519.PublicKey{pub}}, version), version)
	say := func(err error) {
		put := fmt.Sprintf("%s %d %v", version, os.Getpid(), err)
		_ = os.WriteFile(privDir+"/said.tmp", []byte(put), 0o600)
		_ = os.Rename(privDir+"/said.tmp", privDir+"/said")
	}
	if err := a.Supervised(); err != nil {
		say(err)
		select {}
	}
	if p, _ := a.Pending(); p != nil {
		if ok, err := a.Confirm(); !ok || err != nil {
			panic(fmt.Sprint("confirm: ", ok, err))
		}
	}
	say(nil)
	for {
		time.Sleep(50 * time.Millisecond)
		b, err := os.ReadFile(privDir + "/order")
		if err != nil {
			continue
		}
		_ = os.Remove(privDir + "/order")
		var o privOrder
		if err := json.Unmarshal(b, &o); err != nil {
			panic(err)
		}
		err = a.Apply(context.Background(), o.Order, func(_ context.Context, off int64) (io.ReadCloser, bool, error) {
			f, err := os.Open(o.File)
			if err == nil {
				_, err = f.Seek(off, io.SeekStart)
			}
			return f, true, err
		}, nil)
		if err == nil {
			return ExitRestart
		}
		say(err)
	}
}

func TestPrivilegedSystemd(t *testing.T) {
	if b, _ := os.ReadFile("/proc/1/comm"); strings.TrimSpace(string(b)) != "systemd" || os.Getuid() != 0 {
		t.Skip("needs root and systemd as PID 1 (scripts/spike-selfupdate.sh docker-test)")
	}
	ctx, p := t.Context(), DefaultPaths()
	if exists(p.Unit) || exists(p.Binary) {
		t.Fatal("relnet is already installed here")
	}
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	s := NewService(execx.New(), p)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("journalctl", "-u", SystemdUnit, "--no-pager", "-n", "60").CombinedOutput()
			t.Logf("%s", out)
		}
		if err := s.Uninstall(context.Background(), true); err != nil {
			t.Error(err)
		}
		_ = os.RemoveAll(privDir)
	})
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	bin := func(v string) []byte { return append(self[:len(self):len(self)], "@"+v...) }
	sg := sigfake.NewSigner()
	put(t, privDir+"/pub", string(sg.Pub), 0o600)
	src := filepath.Join(t.TempDir(), "relnet") // /run may be noexec
	put(t, src, string(bin(vOld)), 0o755)

	said := func() string { b, _ := os.ReadFile(privDir + "/said"); return string(b) }
	until := func(limit time.Duration, what string, f func() bool) time.Duration {
		t.Helper()
		start := time.Now()
		for !f() {
			if time.Since(start) > limit {
				t.Fatalf("not within %s: %s (said %q)", limit, what, said())
			}
			time.Sleep(20 * time.Millisecond)
		}
		return time.Since(start)
	}
	running := func(v string) func() bool {
		return func() bool {
			st, err := s.Status(ctx)
			return err == nil && st.Running && st.Version == v && st.Pending == nil && said() == fmt.Sprintf("%s %d <nil>", v, st.PID)
		}
	}
	send := func(sg *sigfake.Signer, v string) {
		t.Helper()
		r := sg.Release(v, map[string][]byte{platform: bin(v)})
		file := filepath.Join(privDir, v)
		put(t, file, string(bin(v)), 0o600)
		b, err := json.Marshal(privOrder{order(r), file})
		if err != nil {
			t.Fatal(err)
		}
		put(t, privDir+"/order.tmp", string(b), 0o600)
		if err := os.Rename(privDir+"/order.tmp", privDir+"/order"); err != nil {
			t.Fatal(err)
		}
	}
	outcome := func() string {
		o, err := readOutcome(p)
		if err != nil || o == nil {
			return fmt.Sprint(err)
		}
		_ = os.Remove(filepath.Join(p.State, ResultFile))
		return o.To + " " + o.Reason
	}

	if err := s.Install(ctx, ServiceConfig{UpArgs: []string{"-control", "https://c"}, AuthKey: "rla_x", Binary: src}); err != nil {
		t.Fatal(err)
	}
	until(10*time.Second, "installed and supervised", running(vOld))

	// By hand, next to the service: not supervised.
	c := exec.Command(p.Binary, "up")
	c.Env = append(os.Environ(), "INVOCATION_ID=inherited")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	until(5*time.Second, "by hand", func() bool { return strings.Contains(said(), ErrNotSupervised.Error()) })
	_ = c.Process.Kill()
	_ = c.Wait()

	send(sigfake.NewSigner(), vGood)
	until(5*time.Second, "signed by somebody else", func() bool { return strings.Contains(said(), releasesig.ErrUnknownKey.Error()) })

	send(sg, vGood)
	t.Logf("%s → %s, confirmed: %s", vOld, vGood, until(30*time.Second, "updated", running(vGood)))
	if o := outcome(); o != "<nil>" {
		t.Fatalf("outcome %s", o)
	}
	for _, b := range []struct{ v, why string }{{vCrash, "crash_loop"}, {vHang, "deadline"}} {
		send(sg, b.v)
		until(10*time.Second, "swapped", func() bool { i, _ := readPending(p); return i != nil })
		d := until(90*time.Second, "rolled back", running(vGood))
		if o := outcome(); o != b.v+" "+b.why {
			t.Fatalf("outcome %q, want %s %s", o, b.v, b.why)
		}
		t.Logf("%s taken back (%s): %s", b.v, b.why, d)
	}

	// kill -9 of the running agent, and uninstall.
	st, err := s.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("kill", "-9", fmt.Sprint(st.PID)).CombinedOutput(); err != nil {
		t.Fatal(errors.New(string(out)))
	}
	until(10*time.Second, "back after kill -9", func() bool {
		n, _ := s.Status(ctx)
		return n != nil && n.PID != st.PID && running(vGood)()
	})
	if err := s.Uninstall(ctx, false); err != nil {
		t.Fatal(err)
	}
	if !exists(p.Binary) || exists(p.Unit) || exists(p.Launcher) || exists(p.AuthKey) || exists(p.Args) {
		t.Fatal("uninstall left the wrong files")
	}
}
