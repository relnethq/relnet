package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startControl runs `relnet control` on the database of dir in a child
// process (file locks do not work inside one) until stop.
func startControl(t *testing.T, dir string) (url string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	args := []string{"-listen", addr, "-db", filepath.Join(dir, "relnet.db"), "-secret-key-file", filepath.Join(dir, "relnet.key"), "-stun-listen", ""}
	cmd := exec.Command(os.Args[0], "-test.run=^TestControlSubprocess$")
	cmd.Env = append(os.Environ(), "RELNET_TEST_CONTROL_ARGS="+strings.Join(args, "\x1f"))
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			_ = cmd.Process.Kill() // a crash: the -wal and -shm stay
			_ = cmd.Wait()
		}
	}
	t.Cleanup(stop)
	timeout := time.AfterFunc(60*time.Second, func() { _ = cmd.Process.Kill() })
	defer timeout.Stop()
	sc := bufio.NewScanner(stderr)
	for sc.Scan() {
		if strings.Contains(sc.Text(), "/setup#code=") { // the last thing announced
			go func() { _, _ = io.Copy(io.Discard, stderr) }()
			return "http://" + addr, stop
		}
	}
	t.Fatal("the control did not start")
	return "", nil
}

// A backup of a running control, restored over it once stopped: it starts
// again with its tokens and opens what it had sealed.
func TestControlBackupRestore(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	url, stop := startControl(t, dir)
	token, err := os.ReadFile(filepath.Join(dir, "relnet.admin-token"))
	if err != nil {
		t.Fatal(err)
	}
	// The answer to an Idempotency-Key is stored sealed: the same request
	// gives the same secret only if the control opens it.
	createToken := func(url, key string) (int, string) {
		t.Helper()
		r, _ := http.NewRequest("POST", url+"/v1/api-tokens", strings.NewReader(`{"description":"ci"}`))
		r.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	code, first := createToken(url, "one")
	if code != http.StatusCreated || !strings.Contains(first, "rlt_") {
		t.Fatalf("create token: %d %s", code, first)
	}

	pass := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(pass, []byte("a passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "relnet.backup")
	o := backupOpts{db: filepath.Join(dir, "relnet.db"), passphraseFile: pass, out: file, envFile: filepath.Join(dir, "none")}
	var out, errOut bytes.Buffer
	if err := controlBackup(ctx, o, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if errOut.Len() != 0 || !strings.Contains(out.String(), file) {
		t.Errorf("stdout %q stderr %q", out.String(), errOut.String())
	}
	_, later := createToken(url, "two") // not in the backup

	if err := controlRestore(ctx, file, o, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "stop the control server first") {
		t.Fatalf("restore with the control running: %v", err)
	}
	if _, again := createToken(url, "two"); again != later {
		t.Fatal("the refused restore disturbed the control")
	}
	stop()
	out.Reset()
	if err := controlRestore(ctx, file, o, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), ".before-restore-"); n != 4 { // database, -wal, -shm, key
		t.Errorf("%d files moved aside, want 4:\n%s", n, out.String())
	}
	url, stop = startControl(t, dir)
	defer stop()
	if _, again := createToken(url, "one"); again != first {
		t.Errorf("after the restore: %s\nwant the sealed answer %s", again, first)
	}
	if _, again := createToken(url, "two"); again == later {
		t.Error("the database still has what came after the backup")
	}
}

func TestControlBackup_Plain(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	_, stop := startControl(t, dir)
	stop()
	o := backupOpts{db: filepath.Join(dir, "relnet.db"), out: filepath.Join(dir, "b.tar"), envFile: filepath.Join(dir, "none")}
	var errOut bytes.Buffer
	if err := controlBackup(ctx, o, io.Discard, &errOut); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut.String(), "WARNING") || !strings.Contains(errOut.String(), "master key") {
		t.Errorf("no warning about the master key: %q", errOut.String())
	}
	o.db = "postgres://relnet@db/relnet"
	for name, err := range map[string]error{
		"backup":  controlBackup(ctx, o, io.Discard, io.Discard),
		"restore": controlRestore(ctx, o.out, o, io.Discard, io.Discard),
	} {
		if err == nil || !strings.Contains(fmt.Sprint(err), "pg_dump") {
			t.Errorf("%s with PostgreSQL: %v", name, err)
		}
	}
}
