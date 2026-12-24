package selfupdate

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// pendingMachine has an update swapped in and not confirmed: deadline in d,
// starts already counted.
func pendingMachine(t *testing.T, d time.Duration, starts int) *machine {
	m := newMachine(t, "v0.8.1") // the new process
	put(t, m.p.Binary+".old", oldBin, 0o755)
	put(t, m.p.Binary, newBin, 0o755)
	if err := writePending(m.p, Info{From: "v0.8.0", To: "v0.8.1", At: time.Now(), Deadline: time.Now().Add(d)}); err != nil {
		t.Fatal(err)
	}
	put(t, m.p.State+"/"+PendingFile, fmt.Sprintf("%d %d\n", time.Now().Add(d).Unix(), starts), 0o600)
	return m
}

func (m *machine) rolledBack(t *testing.T, reason string) {
	t.Helper()
	o, err := m.Outcome()
	if err != nil || o == nil || o.Reason != reason || o.To != "v0.8.1" || o.From != "v0.8.0" {
		t.Fatalf("outcome %+v, %v; want %s", o, err, reason)
	}
	if get(t, m.p.Binary) != oldBin {
		t.Fatal("the new binary is still there")
	}
	if exists(m.p.State+"/"+PendingFile) || exists(m.p.State+"/"+PendingFile+".claim") {
		t.Fatal("still pending")
	}
	if err := m.Forget(); err != nil {
		t.Fatal(err)
	}
	if o, _ := m.Outcome(); o != nil {
		t.Fatal("not forgotten")
	}
}

func TestUPD_LauncherCountsStarts(t *testing.T) {
	m := pendingMachine(t, HealthyWithin, 0)
	for i := range MaxStarts {
		if got := launch(t, m.p); !strings.HasPrefix(got, "new") {
			t.Fatalf("start %d: %q", i+1, got)
		}
	}
	if got := launch(t, m.p); !strings.HasPrefix(got, "old") {
		t.Fatalf("start %d: %q", MaxStarts+1, got)
	}
	m.rolledBack(t, "crash_loop")
}

func TestUPD_LauncherDeadline(t *testing.T) {
	m := pendingMachine(t, -time.Second, 0)
	if got := launch(t, m.p); !strings.HasPrefix(got, "old") {
		t.Fatalf("past the deadline: %q", got)
	}
	m.rolledBack(t, "deadline")

	// A binary that hangs: the guard takes it back and ends it.
	m = pendingMachine(t, 2*time.Second, 0)
	put(t, m.p.Binary, "#!/bin/sh\nexec sleep 30\n", 0o755)
	start := time.Now()
	launch(t, m.p)
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("the guard took %s", d)
	}
	m.rolledBack(t, "deadline")
}

func TestUPD_Confirm(t *testing.T) {
	m := pendingMachine(t, HealthyWithin, 1)
	if ok, err := m.Confirm(); !ok || err != nil {
		t.Fatalf("confirm: %v, %v", ok, err)
	}
	if got := launch(t, m.p); !strings.HasPrefix(got, "new") {
		t.Fatalf("after confirming: %q", got)
	}
	if o, _ := m.Outcome(); o != nil {
		t.Fatalf("outcome %+v", o)
	}
	if ok, err := m.Confirm(); ok || err != nil {
		t.Fatalf("nothing to confirm: %v, %v", ok, err)
	}
	// The launcher was first.
	m = pendingMachine(t, HealthyWithin, 1)
	if err := os.Rename(m.p.State+"/"+PendingFile, m.p.State+"/"+PendingFile+".claim"); err != nil {
		t.Fatal(err)
	}
	if ok, err := m.Confirm(); ok || err != nil {
		t.Fatalf("too late: %v, %v", ok, err)
	}
	// A release whose binary says another version is not what was ordered.
	m = pendingMachine(t, HealthyWithin, 1)
	m.current = "v0.8.0"
	if ok, err := m.Confirm(); ok || err == nil {
		t.Fatal("confirmed another version")
	}
}

// The launcher killed in the middle of a rollback (the agent's own watchdog
// ends it at the same deadline, and the supervisor then kills the guard; or
// a power cut): the next start finishes it.
func TestUPD_InterruptedRollback(t *testing.T) {
	for _, c := range []struct {
		name, reason string
		d            time.Duration
		starts       int
		restored     bool
	}{
		{"deadline, before the rename", "deadline", -time.Second, 1, false},
		{"deadline, after the rename", "deadline", -time.Second, 1, true},
		{"crash loop, before the rename", "crash_loop", HealthyWithin, MaxStarts, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := pendingMachine(t, c.d, c.starts)
			if err := os.Rename(m.p.State+"/"+PendingFile, m.p.State+"/"+PendingFile+".claim"); err != nil {
				t.Fatal(err)
			}
			if c.restored {
				if err := os.Rename(m.p.Binary+".old", m.p.Binary); err != nil {
					t.Fatal(err)
				}
			}
			if got := launch(t, m.p); !strings.HasPrefix(got, "old") {
				t.Fatalf("started %q", got)
			}
			m.rolledBack(t, c.reason)
		})
	}
}

// A clock that went back cannot leave a hung binary in place: the guard
// never waits more than HealthyWithin.
func TestUPD_GuardIsBounded(t *testing.T) {
	m := pendingMachine(t, 1000*time.Hour, 0)
	put(t, m.p.Binary, "#!/bin/sh\nexec sleep 30\n", 0o755)
	c := exec.Command("/bin/sh", m.p.Launcher)
	for _, e := range launcherEnv(m.p) {
		c.Env = append(c.Env, e[0]+"="+e[1])
	}
	c.Env = append(c.Env, "PATH=/usr/bin:/bin")
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL); _ = c.Wait() }()
	for range 100 {
		out, _ := exec.Command("ps", "-A", "-o", "pgid=,args=").Output()
		for l := range strings.Lines(string(out)) {
			if f := strings.Fields(l); len(f) == 3 && f[0] == fmt.Sprint(c.Process.Pid) && f[1] == "sleep" && f[2] != "30" {
				if f[2] != "60" {
					t.Fatalf("the guard sleeps %s s", f[2])
				}
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no guard")
}
