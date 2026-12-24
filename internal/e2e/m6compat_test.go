package e2e

// Compat:
//
//   - TestM6CompatM51Agent: an M5.1 agent (capabilities ["routes"], the
//     caps51 proxy) against the M6 control gets a map without anything of
//     M6 and talks IPv4 with M6 agents;
//   - TestM6CompatM6AgentM51Control: M6 agents against the `relnet
//     control` binary of tag m5.1 (built from `git archive m5.1`) work
//     without the new things. Opt-in (RELNET_E2E_M51=1): building takes
//     too long for the 90 s budget of -run M6;
//   - the mixed cluster (an instance without the relay mesh → leader
//     mode) is TestM6bMixedMode.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// m6MapKeys are the M6 keys of a network map (PROTOCOL-M6 §1).
var m6MapKeys = []string{"ip6", "src_lan", "exit_node_v6", "dns_forwarder", "forward", "serve", "ipv6"}

// jsonKeys collects every object key of a JSON document.
func jsonKeys(v any, out map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			out[k] = true
			jsonKeys(e, out)
		}
	case []any:
		for _, e := range x {
			jsonKeys(e, out)
		}
	}
}

// TestM6CompatM51Agent: in a network with every M6 feature that needs no
// other stream (none yet: the map must stay M5.1's byte for byte anyway),
// an M5.1 agent's map has no M6 key and it talks to an M6 agent.
func TestM6CompatM51Agent(t *testing.T) {
	t.Parallel()
	m := newM6(t)
	m.network("lab", "grants")
	m.putACL("lab", ciDBTagged())
	runner := m.up6("runner", m.authKey("lab", "ci"), m6Opts{})
	old := m.up6("old", m.authKey("lab", "db"), m6Opts{caps51: true})
	runner.waitRunning()
	old.waitRunning()
	old.listen(5432)
	runner.connect(old.node, 5432)

	var raw any
	if _, err := m.client(old.state().NodeKey).Do(context.Background(), "GET", "/v1/self/netmap", nil, &raw, nil); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	jsonKeys(raw, keys)
	for _, k := range m6MapKeys {
		if keys[k] {
			t.Errorf("the M5.1 agent's map has the M6 key %q", k)
		}
	}
}

// buildM51 builds the relnet binary of tag m5.1 (once per test binary).
func buildM51(t *testing.T) string {
	t.Helper()
	m51Once.Do(func() {
		dir, err := os.MkdirTemp("", "relnet-m51-")
		if err != nil {
			m51Err = err
			return
		}
		src := filepath.Join(dir, "src")
		if err := os.MkdirAll(src, 0o755); err != nil {
			m51Err = err
			return
		}
		root, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
		if err != nil {
			m51Err = fmt.Errorf("git rev-parse: %v", err)
			return
		}
		arch := exec.Command("sh", "-c", "git -C \"$1\" archive m5.1 | tar -x -C \"$2\"", "sh", strings.TrimSpace(string(root)), src)
		if out, err := arch.CombinedOutput(); err != nil {
			m51Err = fmt.Errorf("git archive m5.1: %v: %s", err, out)
			return
		}
		m51Bin = filepath.Join(dir, "relnet")
		b := exec.Command("go", "build", "-o", m51Bin, "./cmd/relnet")
		b.Dir = src
		if out, err := b.CombinedOutput(); err != nil {
			m51Err = fmt.Errorf("go build (m5.1): %v: %s", err, out)
		}
	})
	if m51Err != nil {
		t.Fatal(m51Err)
	}
	return m51Bin
}

var (
	m51Once sync.Once
	m51Bin  string
	m51Err  error
)

// TestM6CompatM6AgentM51Control: the M5.1 control binary, two M6 agents:
// they register (the control ignores the unknown capabilities), get their
// maps and talk.
func TestM6CompatM6AgentM51Control(t *testing.T) {
	if os.Getenv("RELNET_E2E_M51") == "" {
		t.Skip("RELNET_E2E_M51 not set: builds the m5.1 binary (CI job compat)")
	}
	t.Parallel()
	bin := buildM51(t)
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "control", "-listen", addr, "-db", filepath.Join(dir, "relnet.db"),
		"-secret-key-file", filepath.Join(dir, "relnet.key"), "-stun-listen", "", "-inactivity", "1h")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	tokRE := regexp.MustCompile(`rlt_[a-z0-9]+`)
	tokc := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if tk := tokRE.FindString(sc.Text()); tk != "" {
				select {
				case tokc <- tk:
				default:
				}
			}
		}
	}()
	var token string
	select {
	case token = <-tokc:
	case <-time.After(30 * time.Second):
		t.Fatal("the m5.1 control printed no admin token")
	}
	waitListening(t, addr)
	url := "http://" + addr
	admin := &cc.Client{BaseURL: url, Token: token}
	if _, err := admin.CreateNetwork(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	k, err := admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	m := newM6(t)
	a := m.up6("a", k.Key, m6Opts{controlURL: url})
	b := m.up6("b", k.Key, m6Opts{controlURL: url})
	a.waitRunning()
	b.waitRunning()
	b.listen(5432)
	a.connect(b.node, 5432)
	var raw any
	if _, err := (&cc.Client{BaseURL: url, Token: a.state().NodeKey}).Do(ctx, "GET", "/v1/self/netmap", nil, &raw, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(raw); strings.Contains(string(b), `"ip6"`) {
		t.Fatalf("an M5.1 control sent ip6: %s", b)
	}
}

// waitListening waits for an old control to listen on addr: it prints its
// token before it opens the port.
func waitListening(t *testing.T, addr string) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the control never listened on %s: %v", addr, err)
		}
	}
}
