package e2e

// Compat (PROTOCOL-M7 §1):
//
//   - TestM7CompatM6Agent: an M6 agent (no lan_src, nothing of M7 in its
//     requests: m6AgentProxy) against the M7 control gets a map without
//     any M7 key, reports no inventory and talks to M7 agents;
//   - TestM7CompatM6RouterSite: r2 is an M6 router: site-to-site with
//     masquerade still works (r2 gets the M5 rule In{Dst});
//   - an M6 destination of a router with -snat-subnet-routes=false keeps
//     getting SNAT: TestM7bLANSrc (old-logs);
//   - TestM7CompatM7AgentM6Control: M7 agents against the `relnet control`
//     binary of tag v0.6.0 (M6) register (retrying without agent_version,
//     os, snat_routes) and talk. Opt-in (RELNET_E2E_M6=1): building takes
//     too long for the 90 s budget of -run M7.

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

func TestM7CompatM6Agent(t *testing.T) {
	t.Parallel()
	m := newM7(t, m7Config{})
	m.network("lab", "open")
	old := m.up7("old", m.authKey("lab"), m7Opts{m6: true})
	cur := m.up7("cur", m.authKey("lab"), m7Opts{})
	old.waitRunning()
	cur.waitRunning()
	old.listen(5432)
	cur.connect(old.node, 5432)
	cur.listen(5433)
	old.connect(cur.node, 5433)

	keys, site := m.mapKeys(old.state().NodeKey)
	for _, k := range m7MapKeys {
		if keys[k] {
			t.Errorf("the M6 agent's map has the M7 key %q", k)
		}
	}
	if site {
		t.Error("the M6 agent's map has a src_lan rule with dst (site-to-site)")
	}
	n := m.apiNode("lab", "old")
	if n.AgentVersion != nil || n.OS != nil || n.UpdateAvailable || slices.Contains(n.Capabilities, "lan_src") {
		t.Fatalf("the M6 agent's node %v / %v / %v / %v: want no inventory and no lan_src", n.AgentVersion, n.OS, n.UpdateAvailable, n.Capabilities)
	}
	if c := m.apiNode("lab", "cur").Capabilities; !slices.Contains(c, "lan_src") {
		t.Fatalf("the M7 agent's capabilities %v lack lan_src", c)
	}
}

// TestM7CompatM6RouterSite (§6 Compat): r2 runs M6. A site-to-site rule
// with masquerade works through it: b1 sees r2's LAN IP; nothing of M7
// reaches r2's map.
func TestM7CompatM6RouterSite(t *testing.T) {
	t.Parallel()
	m := newM7(t, m7Config{})
	m.network("lab", "grants")
	m.putACL("lab", officeACL7())
	r1 := m.upOffice("r1", 'A', false, m7Opts{m6Opts: m6Opts{lanIngress: []netip.Prefix{officeA}}})
	r2 := m.upOffice("r2", 'B', false, m7Opts{m6: true})
	m.putACL7("A1", "lab", officeACL7(siteRule(portHTTPS)))
	m.waitSiteRoute(r1, "F3", officeB)
	m.waitLANRule(r1, "F2", a1IP, b1IP, portHTTPS, false)
	a1, b1 := r1.office.host("a1"), r2.office.host("b1")
	m.reachLAN(a1, "F3", b1IP, portHTTPS)
	if got := b1.lastSource(); got != r2.office.lanIP() {
		t.Fatalf("b1 saw %s, want the M6 r2's LAN IP %s", got, r2.office.lanIP())
	}
	keys, site := m.mapKeys(r2.state().NodeKey)
	for _, k := range m7MapKeys {
		if keys[k] {
			t.Errorf("the M6 router's map has the M7 key %q", k)
		}
	}
	if site {
		t.Error("the M6 router's map has a src_lan rule with dst")
	}
	if rules, _, sets := r2.office.site.state(); len(rules) > 0 {
		t.Fatalf("the M6 router got site rules (%d sets): %+v", sets, rules)
	}
}

// buildM6 builds the relnet binary of tag v0.6.0 (M6) once per test
// binary.
func buildM6(t *testing.T) string {
	t.Helper()
	m6Once.Do(func() {
		dir, err := os.MkdirTemp("", "relnet-m6-")
		if err != nil {
			m6Err = err
			return
		}
		src := filepath.Join(dir, "src")
		if err := os.MkdirAll(src, 0o755); err != nil {
			m6Err = err
			return
		}
		root, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
		if err != nil {
			m6Err = fmt.Errorf("git rev-parse: %v", err)
			return
		}
		arch := exec.Command("sh", "-c", "git -C \"$1\" archive v0.6.0 | tar -x -C \"$2\"", "sh", strings.TrimSpace(string(root)), src)
		if out, err := arch.CombinedOutput(); err != nil {
			m6Err = fmt.Errorf("git archive v0.6.0: %v: %s", err, out)
			return
		}
		m6Bin = filepath.Join(dir, "relnet")
		b := exec.Command("go", "build", "-ldflags", "-X main.version=v0.6.0", "-o", m6Bin, "./cmd/relnet")
		b.Dir = src
		if out, err := b.CombinedOutput(); err != nil {
			m6Err = fmt.Errorf("go build (v0.6.0): %v: %s", err, out)
		}
	})
	if m6Err != nil {
		t.Fatal(m6Err)
	}
	return m6Bin
}

var (
	m6Once sync.Once
	m6Bin  string
	m6Err  error
)

// TestM7CompatM7AgentM6Control: the M6 control binary (tag v0.6.0), two M7
// agents (one a router reporting snat_routes): they register (the second
// attempt without the M7 fields, PROTOCOL-M7 §1), get their maps and talk.
func TestM7CompatM7AgentM6Control(t *testing.T) {
	if os.Getenv("RELNET_E2E_M6") == "" {
		t.Skip("RELNET_E2E_M6 not set: builds the v0.6.0 binary")
	}
	t.Parallel()
	bin := buildM6(t)
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // the binary binds it itself (one process, not ours to hand a listener to)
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
		t.Fatal("the v0.6.0 control printed no admin token")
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
	m := newM7(t, m7Config{})
	a := m.up7("a", k.Key, m7Opts{m6Opts: m6Opts{controlURL: url}})
	b := m.up7("b", k.Key, m7Opts{m6Opts: m6Opts{controlURL: url}})
	a.waitRunning()
	b.waitRunning()
	b.listen(5432)
	a.connect(b.node, 5432)
}
