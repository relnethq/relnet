package main

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// U14: relnet up refuses to start without the privileges to create the
// interface, before it registers (and spends a single-use auth key).
func TestUpPrivileges(t *testing.T) {
	none := func() (uint64, error) { return 0, nil }
	netAdmin := func() (uint64, error) { return 1 << capNetAdmin, nil }
	broken := func() (uint64, error) { return 0, errors.New("no /proc") }
	for _, tc := range []struct {
		goos string
		euid int
		cap  func() (uint64, error)
		ok   bool
	}{
		{"linux", 0, broken, true},
		{"linux", 1000, netAdmin, true},
		{"linux", 1000, none, false},
		{"linux", 1000, broken, false},
		{"darwin", 0, none, true},
		{"darwin", 501, netAdmin, false},
		{"windows", 1000, none, true},
	} {
		err := checkUpPrivileges(tc.goos, tc.euid, tc.cap)
		if (err == nil) != tc.ok || (err != nil && !strings.Contains(err.Error(), "nothing was registered")) {
			t.Errorf("%s euid %d: %v", tc.goos, tc.euid, err)
		}
	}
	c, err := parseCapEff("Name:\trelnet\nCapInh:\t0000000000000000\nCapEff:\t0000000000001000\n")
	if err != nil || c != 1<<capNetAdmin {
		t.Fatalf("CapEff %x %v", c, err)
	}
	if _, err := parseCapEff("Name:\tx\n"); err == nil {
		t.Fatal("no CapEff accepted")
	}
}

// The real relnet up, unprivileged: it stops before contacting the
// control server (an unreachable URL here; a request would hang or fail
// with another error).
func TestUpUnprivilegedStopsBeforeRegistering(t *testing.T) {
	if checkUpPrivileges(runtime.GOOS, os.Geteuid(), procCapEff) == nil {
		t.Skip("privileged (root or CAP_NET_ADMIN), or an OS relnet up does not check")
	}
	if os.Getenv("RELNET_TEST_UP_PRIV") != "" {
		runUp([]string{"-control", "http://127.0.0.1:1", "-state-dir", t.TempDir()})
		os.Exit(9)
	}
	c := exec.Command(os.Args[0], "-test.run=^TestUpUnprivilegedStopsBeforeRegistering$")
	c.Env = append(os.Environ(), "RELNET_TEST_UP_PRIV=1", "RELNET_AUTH_KEY=rla_test")
	out, _ := c.CombinedOutput()
	if c.ProcessState.ExitCode() != 1 || !strings.Contains(string(out), "nothing was registered") {
		t.Fatalf("exit %d\n%s", c.ProcessState.ExitCode(), out)
	}
}
