package e2e

// Compat (PROTOCOL-M8 §1):
//
//   - TestM8CompatM7Agent: M7 agents (m7AgentProxy) against the M8 control,
//     in a network that uses everything of M8, get maps with nothing of it
//     and keep working as in M7;
//   - TestM8CompatM8AgentM7Control: M8 agents against the `relnet control`
//     binary of tag v0.7.0. Opt-in (RELNET_E2E_M7=1): it builds that tag.

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// m8MapKeys are the keys of a network map that only M8 has.
var m8MapKeys = []string{"update", "via", "via_routes", "auto_update"}

// m7Map checks that n, an M7 agent, gets nothing of M8 in its map.
func (m *m8env) m7Map(n *m8node) {
	m.t.Helper()
	keys, _ := m.mapKeys(n.state().NodeKey)
	for _, k := range m8MapKeys {
		if keys[k] {
			m.t.Errorf("the map of %s, an M7 agent, has the M8 key %q", n.name, k)
		}
	}
	nm := m.netmap(n.m5node)
	for _, p := range nm.Peers {
		lists := [][]string{p.ReturnRoutes, p.SiteRoutes}
		for _, r := range append(slices.Clone(p.AllowedIn), p.AllowedOut...) {
			lists = append(lists, r.SrcLAN)
		}
		for _, l := range lists {
			for _, x := range l {
				if strings.Contains(x, ":") {
					m.t.Errorf("the map of %s, an M7 agent, has the IPv6 LAN %s through %s", n.name, x, p.Name)
				}
			}
		}
	}
}

func TestM8CompatM7Agent(t *testing.T) {
	t.Parallel()
	src := newReleaseSource(t)
	src.publish("v0.8.1")
	m := newM8(t, m8Config{src: src})
	m.network("lab", "grants")
	m.ipv6("lab", true)
	m.putACL("lab", officeACL8(
		aclRule{ID: "db", Src: []string{"tag:laptop"}, Dst: []string{"tag:db"}, Ports: []int{5432}},
		aclRule{ID: "office", Src: []string{"tag:laptop"}, Dst: []string{"host:oficina-b"}, Ports: []int{portHTTPS}}))
	o := m8Opts{m7: true, serves: []uint16{5432}}
	db := m.up8("db", m.authKey("lab", "db"), o)
	o.acceptRoutes = true
	lap := m.up8("laptop", m.authKey("lab", "laptop"), o)
	cur := m.up8("cur", m.authKey("lab", "laptop"), m8Opts{})
	db.waitRunning()
	lap.waitRunning()
	cur.waitRunning()
	r2 := m.upRouter8("r2", dualOffice(t, 'B'), m8Opts{m7: true})

	for _, a := range []netip.Addr{db.IP(), db.IP6()} {
		lap.reach(a, 5432)
		cur.reach(a, 5432)
	}
	m.waitAllowed(lap.m5node, officeB)
	lap.reach(b1IP, portHTTPS)
	for _, n := range []*m8node{db, lap, r2} {
		m.m7Map(n)
		if c := m.apiNode("lab", n.name).Capabilities; slices.ContainsFunc(c, func(x string) bool { return slices.Contains(m8Caps, x) }) {
			t.Errorf("%s, an M7 agent, has the capabilities %v", n.name, c)
		}
	}

	// M8 in use around them: a release, sites and IPv6 offices.
	m.waitStored("v0.8.1")
	n := m.waitNode8("db", "update_blocked", func(n cc.Node) bool { return n.UpdateBlocked != nil })
	if *n.UpdateBlocked != "no_capability" || !n.UpdateAvailable {
		t.Errorf("db: %s, available %v", updateText(n), n.UpdateAvailable)
	}
	_, err := m.admin.RequestUpdate(context.Background(), "lab", n.ID, cc.NodeUpdateRequest{})
	if ce := apiErr(err); ce == nil || ce.Status != http.StatusConflict || ce.Code != "update_not_available" {
		t.Errorf("updating an M7 agent: %v, want 409 update_not_available", err)
	}
	r1 := m.upRouter8("r1", branchOffice(t), m8Opts{})
	m.needCap("lab", "r1", "lan_src6", "F4")
	m.setSite("lab", "r1", 7)
	var a m8Opts
	a.lanIngress = []netip.Prefix{officeA6}
	m.upRouter8("ra", dualOffice(t, 'A'), a)
	m.putACL8("lab", officeACL8(
		aclRule{ID: "db", Src: []string{"tag:laptop"}, Dst: []string{"tag:db"}, Ports: []int{5432}},
		aclRule{ID: "office", Src: []string{"tag:laptop"}, Dst: []string{"host:oficina-b", "host:nas"}, Ports: []int{portHTTPS}},
		nasRule("nas7", "@site:7", portHTTPS),
		site6Rule(portHTTPS)))
	m.waitAllowed(lap.m5node, netip.PrefixFrom(branchNAS, 32)) // one office, one site: its plain address still works
	lap.reach(branchNAS, portHTTPS)
	if visits(r1) == 0 {
		t.Error("the NAS of r1 was not the one that answered")
	}
	lap.reach(b1IP, portHTTPS)
	lap.reach(db.IP6(), 5432)
	for _, n := range []*m8node{db, lap, r2} {
		m.m7Map(n)
	}
}

// startM7Control runs the control of tag v0.7.0 and returns its URL and
// admin token, once it answers.
func startM7Control(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	root, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("git rev-parse: %v", err)
	}
	src, bin := filepath.Join(dir, "src"), filepath.Join(dir, "relnet")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-c", `git -C "$1" archive v0.7.0 | tar -x -C "$2"`, "sh", strings.TrimSpace(string(root)), src).CombinedOutput(); err != nil {
		t.Fatalf("git archive v0.7.0: %v: %s", err, out)
	}
	build := exec.Command("go", "build", "-ldflags", "-X main.version=v0.7.0", "-o", bin, "./cmd/relnet")
	build.Dir = src
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build (v0.7.0): %v: %s", err, out)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "control", "-listen", addr, "-db", filepath.Join(dir, "relnet.db"),
		"-secret-key-file", filepath.Join(dir, "relnet.key"), "-stun-listen", "", "-update-check=false", "-inactivity", "1h")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	tokc, read := make(chan string, 1), make(chan struct{})
	go func() {
		defer close(read)
		re := regexp.MustCompile(`rlt_[a-z0-9]+`)
		for sc := bufio.NewScanner(stderr); sc.Scan(); {
			if tk := re.FindString(sc.Text()); tk != "" {
				select {
				case tokc <- tk:
				default:
				}
			}
		}
	}()
	t.Cleanup(func() { cancel(); <-read; _ = cmd.Wait() })
	var token string
	select {
	case token = <-tokc:
	case <-time.After(30 * time.Second):
		t.Fatal("the v0.7.0 control printed no admin token")
	}
	waitListening(t, addr)
	return "http://" + addr, token
}

// TestM8CompatM8AgentM7Control: the new capabilities are ignored there, an
// agent run as a service never sees an order, and IPv6 between nodes and an
// office over IPv4 work as in M7.
func TestM8CompatM8AgentM7Control(t *testing.T) {
	if os.Getenv("RELNET_E2E_M7") == "" {
		t.Skip("RELNET_E2E_M7 not set: builds the v0.7.0 binary")
	}
	t.Parallel()
	ctx := context.Background()
	u, token := startM7Control(t)
	m := newM8(t, m8Config{}) // only its clock and its log
	admin := &cc.Client{BaseURL: u, Token: token}
	if _, err := admin.CreateNetwork(ctx, "lab"); err != nil {
		t.Fatal(err)
	}
	on := true
	if _, err := admin.UpdateNetwork(ctx, "lab", cc.NetworkUpdate{IPv6: &on}); err != nil {
		t.Fatal(err)
	}
	// An open network only routes to an office with a rule that says so.
	if _, err := admin.PutACL(ctx, "lab", aclJSON2(t, officeACL8(
		aclRule{ID: "office", Src: []string{"tag:laptop"}, Dst: []string{"host:oficina-b"}, Ports: []int{portHTTPS}})), 0); err != nil {
		t.Fatal(err)
	}
	key := func(tag string) string {
		t.Helper()
		k, err := admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Tags: []string{tag}})
		if err != nil {
			t.Fatal(err)
		}
		return k.Key
	}
	b := newBox(m, newReleaseSource(t).signer.Verifier(), "v0.8.0")
	// The box reported a rollback that this control does not understand.
	b.app.Rollback("deadline")
	o := m8Opts{box: b, serves: []uint16{5432}}
	o.controlURL = u
	db := m.up8("db", key("db"), o)
	var c m8Opts
	c.controlURL, c.acceptRoutes = u, true
	lap := m.up8("laptop", key("laptop"), c)
	db.waitRunning()
	lap.waitRunning()
	lap.reach(db.IP(), 5432)
	lap.reach(db.IP6(), 5432)

	s := dualOffice(t, 'B')
	var r m8Opts
	r.controlURL, r.office, r.advertise = u, s, s.prefixes
	r2 := m.up8("r2", key("router"), r)
	r2.waitRunning()
	m.waitAllowed(lap.m5node, officeB)
	lap.reach(b1IP, portHTTPS)
	if len(b.boots()) != 1 {
		t.Fatalf("binaries started %v", b.boots())
	}
}
