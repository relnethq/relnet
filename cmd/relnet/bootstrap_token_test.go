package main

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestControlSubprocess is not a test: TestControl_BootstrapTokenNotLogged
// runs `relnet control` in a child process through it.
func TestControlSubprocess(t *testing.T) {
	args := os.Getenv("RELNET_TEST_CONTROL_ARGS")
	if args == "" {
		t.Skip("child process of TestControl_BootstrapTokenNotLogged")
	}
	runControl(strings.Split(args, "\x1f"))
}

// 1.3 (S3): the server-wide admin token (it does not expire) went to the
// log, so to journald, and before the port was open. Now it goes to a 0600
// file next to the master key, once the port is open, and the log only says
// where.
func TestControl_BootstrapTokenNotLogged(t *testing.T) {
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	key := filepath.Join(dir, "relnet.key")
	args := []string{"-listen", addr, "-db", filepath.Join(dir, "relnet.db"), "-secret-key-file", key, "-stun-listen", ""}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestControlSubprocess$")
	cmd.Env = append(os.Environ(), "RELNET_TEST_CONTROL_ARGS="+strings.Join(args, "\x1f"))
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()

	var logged []string
	listening := -1
	sc := bufio.NewScanner(stderr)
	for sc.Scan() {
		line := sc.Text()
		logged = append(logged, line)
		if strings.Contains(line, "control API on") {
			listening = len(logged)
		}
		if strings.Contains(line, "/setup#code=") {
			break // the last thing announced
		}
	}
	all := strings.Join(logged, "\n")
	if strings.Contains(all, "rlt_") {
		t.Fatalf("the admin token is in the log:\n%s", all)
	}
	path := filepath.Join(dir, "relnet.admin-token")
	at := -1
	for i, l := range logged {
		if strings.Contains(l, path) {
			at = i
		}
	}
	if at < 0 || listening < 0 || at < listening {
		t.Fatalf("want the token file %s named after the port opens:\n%s", path, all)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode %v, want 0600", fi.Mode().Perm())
	}
	tok, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(tok), "rlt_") {
		t.Fatalf("token file holds %q", tok)
	}
}

func TestWriteSecretFile_ReplacesWiderFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.admin-token")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeSecretFile(path, "new\n"); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	b, _ := os.ReadFile(path)
	if fi.Mode().Perm() != 0o600 || string(b) != "new\n" {
		t.Fatalf("mode %v content %q", fi.Mode().Perm(), b)
	}
	if got := adminTokenPath("/var/lib/relnet-control/relnet.key"); got != "/var/lib/relnet-control/relnet.admin-token" {
		t.Fatalf("adminTokenPath = %s", got)
	}
}
