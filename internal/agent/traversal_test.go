package agent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	"relnet/internal/pathbind"
	"relnet/internal/pathbind/pathbindtest"
	"relnet/internal/pathsel"
	"relnet/internal/probe"
	"relnet/internal/wg"
)

// fakeProbeKey makes the agent use a probe key with a random public half
// (the Bind is a pathbindtest.Fake: the private half is never used).
func fakeProbeKey(t *testing.T) [32]byte {
	var pub [32]byte
	_, _ = rand.Read(pub[:])
	old := newProbeKey
	newProbeKey = func() (*probe.Key, [32]byte, error) { return &probe.Key{}, pub, nil }
	t.Cleanup(func() { newProbeKey = old })
	return pub
}

var defaultRelays = []cc.Relay{{ID: "default", URL: "/v1/relay", STUN: []string{":3478"}}}

// travMap is a map with the default relay.
func travMap(version int64, peers ...cc.NetMapPeer) *cc.NetMap {
	return &cc.NetMap{Version: version, Policy: "open", Peers: peers, Relays: defaultRelays}
}

// withProbe gives p a random probe key.
func withProbe(p cc.NetMapPeer) cc.NetMapPeer {
	var k [32]byte
	_, _ = rand.Read(k[:])
	s := base64.StdEncoding.EncodeToString(k[:])
	p.ProbeKey = &s
	return p
}

func (n *node) dataplaneConfig() *DataplaneConfig { return n.dpCfg.Load() }

func probePatches(s *stub) []map[string]any {
	var out []map[string]any
	for _, p := range s.selfPatches() {
		if _, ok := p["probe_key"]; ok {
			out = append(out, p)
		}
	}
	return out
}

func TestVirtualEndpointsInConfig(t *testing.T) {
	pub := fakeProbeKey(t)
	s := newStub(t)
	b, bk := mkPeer("b", "100.64.0.2", "192.0.2.2:51820", "198.51.100.2:51820")
	b = withProbe(b)
	b.DirectFirst = true
	c, ck := mkPeer("c", "100.64.0.3", "192.0.2.3:51820") // legacy
	s.setMap(travMap(1, b, c))
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x", NoLANEndpoints: true, ForcePath: "relay"}).start(fake.New(epoch))

	eventually(t, 2*time.Second, "peers applied", func() bool { return n.hasPeer(bk) && n.hasPeer(ck) })
	cfg := n.dataplaneConfig()
	tr := cfg.Traversal
	if tr == nil || tr.Relay == nil || tr.Probe == nil || !tr.NoLAN || !tr.Path.DirectFirst || tr.Path.Force != pathsel.Relay ||
		!slices.Equal(tr.STUN, []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:3478")}) || tr.Clock == nil {
		t.Fatalf("traversal config %+v", tr)
	}
	// Probe peers at their virtual endpoint, legacy ones at a real one.
	if p, _ := n.lastPeer(bk); p.Endpoint != pathbindtest.Virtual(1) {
		t.Fatalf("b endpoint %s", p.Endpoint)
	}
	if p, _ := n.lastPeer(ck); p.Endpoint.String() != "192.0.2.3:51820" {
		t.Fatalf("c endpoint %s", p.Endpoint)
	}
	sets := n.paths.PeerSets()
	if len(sets) != 1 || len(sets[0]) != 2 {
		t.Fatalf("SetPeers calls %+v", sets)
	}
	got := map[[32]byte]pathbind.PeerInfo{}
	for _, p := range sets[0] {
		got[p.Key] = p
	}
	if p := got[bk]; p.Probe == nil || base64.StdEncoding.EncodeToString(p.Probe[:]) != *b.ProbeKey || p.Advertised != 1 ||
		!slices.Equal(p.Candidates, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:51820"), netip.MustParseAddrPort("198.51.100.2:51820")}) {
		t.Fatalf("b PeerInfo %+v", p)
	}
	if p := got[ck]; p.Probe != nil || p.Advertised != 0 || len(p.Candidates) != 1 {
		t.Fatalf("c PeerInfo %+v", p)
	}

	// The probe key is published by PATCH after the dataplane is up, never
	// at registration.
	eventually(t, 2*time.Second, "probe key published", func() bool { return len(probePatches(s)) == 1 })
	if p := probePatches(s)[0]; p["probe_key"] != base64.StdEncoding.EncodeToString(pub[:]) {
		t.Fatalf("PATCH %v", p)
	}
	if strings.Contains(strings.Join(s.registers, ""), "probe_key") {
		t.Fatalf("register sent a probe key: %v", s.registers)
	}

	// Only candidates change: SetPeers, but WireGuard is not touched.
	applies := len(n.dev.Configs())
	b.Endpoints = []string{"192.0.2.2:51820", "203.0.113.2:41641"}
	s.setMap(travMap(2, b, c))
	eventually(t, 2*time.Second, "new candidates", func() bool { return len(n.paths.PeerSets()) == 2 })
	time.Sleep(50 * time.Millisecond)
	if len(n.dev.Configs()) != applies {
		t.Fatal("a candidate change re-applied WireGuard")
	}
	// Same map again (new version): no SetPeers.
	s.setMap(travMap(3, b, c))
	time.Sleep(100 * time.Millisecond)
	if len(n.paths.PeerSets()) != 2 {
		t.Fatal("SetPeers without a change")
	}

	_ = n.stop()
	if n.paths.Shutdowns() != 1 {
		t.Fatalf("Bind shut down %d times", n.paths.Shutdowns())
	}
}

// Without probe key, a peer keeps the M2 rotation next to managed ones.
func TestLegacyPeerKeepsRotation(t *testing.T) {
	fakeProbeKey(t)
	s := newStub(t)
	b, bk := mkPeer("b", "100.64.0.2", "192.0.2.2:51820", "198.51.100.2:51820")
	b = withProbe(b)
	c, ck := mkPeer("c", "100.64.0.3", "192.0.2.3:51820", "198.51.100.3:51820")
	s.setMap(travMap(1, b, c))
	clk := fake.New(epoch)
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(clk)
	ep := func(k [32]byte) string { p, _ := n.lastPeer(k); return p.Endpoint.String() }
	eventually(t, 2*time.Second, "peers applied", func() bool { return ep(ck) == "192.0.2.3:51820" })
	clk.Advance(EndpointRotation + tickEvery)
	eventually(t, 2*time.Second, "legacy peer rotated", func() bool { return ep(ck) == "198.51.100.3:51820" })
	if ep(bk) != pathbindtest.Virtual(1).String() {
		t.Fatalf("managed peer moved to %s", ep(bk))
	}
	if strings.Contains(n.logs.String(), "trying endpoint 192.0.2.2") || strings.Contains(n.logs.String(), "trying endpoint 198.51.100.2") {
		t.Fatalf("managed peer rotated:\n%s", n.logs)
	}
}

// A dataplane without a Bind (kernel WireGuard) never publishes a probe key
// and treats every peer as legacy.
func TestKernelDoesNotPublishProbeKey(t *testing.T) {
	fakeProbeKey(t)
	s := newStub(t)
	b, bk := mkPeer("b", "100.64.0.2", "192.0.2.2:51820")
	s.setMap(travMap(1, withProbe(b)))
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"})
	n.kernel = true
	n.start(fake.New(epoch))
	eventually(t, 2*time.Second, "peer applied", func() bool { return n.hasPeer(bk) })
	if p, _ := n.lastPeer(bk); p.Endpoint.String() != "192.0.2.2:51820" {
		t.Fatalf("endpoint %s", p.Endpoint)
	}
	time.Sleep(100 * time.Millisecond)
	if len(probePatches(s)) != 0 || len(n.paths.PeerSets()) != 0 {
		t.Fatalf("kernel published a probe key %v or set Bind peers", probePatches(s))
	}

	// Backend kernel: no traversal config at all.
	s2 := newStub(t)
	s2.setMap(travMap(1))
	n2 := newNode(t, Options{ControlURL: s2.hs.URL, AuthKey: "rla_x", Backend: "kernel"}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "dataplane", func() bool { return n2.dataplaneConfig() != nil })
	if n2.dataplaneConfig().Traversal != nil {
		t.Fatal("kernel backend got a traversal config")
	}
}

// No relays in the map: no traversal (M2 behaviour).
func TestNoRelaysNoTraversal(t *testing.T) {
	fakeProbeKey(t)
	s := newStub(t)
	b, bk := mkPeer("b", "100.64.0.2", "192.0.2.2:51820")
	s.set(1, withProbe(b))
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "peer applied", func() bool { return n.hasPeer(bk) })
	if n.dataplaneConfig().Traversal != nil {
		t.Fatal("traversal without relays")
	}
	if p, _ := n.lastPeer(bk); p.Endpoint.String() != "192.0.2.2:51820" {
		t.Fatalf("endpoint %s", p.Endpoint)
	}
}

func TestRelayURLResolvedAndChecked(t *testing.T) {
	cases := []struct {
		control, ref string
		insecure     bool
		want         string // "" = rejected
	}{
		{"https://ctl.example.com", "/v1/relay", false, "https://ctl.example.com/v1/relay"},
		{"https://ctl.example.com:8443", "/v1/relay", false, "https://ctl.example.com:8443/v1/relay"},
		{"https://ctl.example.com", "https://CTL.example.com:443/v1/relay", false, "https://CTL.example.com:443/v1/relay"},
		{"https://ctl.example.com", "https://evil.example.com/v1/relay", false, ""},
		{"https://ctl.example.com", "https://ctl.example.com:8443/v1/relay", false, ""},
		{"https://ctl.example.com", "//evil.example.com/v1/relay", false, ""},
		{"https://ctl.example.com", "https://user:pw@ctl.example.com/v1/relay", false, ""},
		{"https://ctl.example.com", "ws://ctl.example.com/v1/relay", false, ""},
		{"https://ctl.example.com", "http://ctl.example.com:443/v1/relay", false, ""},
		{"http://ctl.example.com:7070", "/v1/relay", false, ""},
		{"http://ctl.example.com:7070", "/v1/relay", true, "http://ctl.example.com:7070/v1/relay"},
		{"http://127.0.0.1:7070", "/v1/relay", false, "http://127.0.0.1:7070/v1/relay"},
		{"http://[::1]:7070", "http://[::1]:7070/v1/relay", false, "http://[::1]:7070/v1/relay"},
	}
	for _, tc := range cases {
		got, err := relayURL(tc.control, tc.ref, tc.insecure)
		if (err == nil) != (tc.want != "") || got != tc.want {
			t.Errorf("relayURL(%s, %s, %v) = %q, %v; want %q", tc.control, tc.ref, tc.insecure, got, err, tc.want)
		}
	}

	// A map whose only relay is elsewhere: no traversal, and it is logged.
	fakeProbeKey(t)
	s := newStub(t)
	m := travMap(1)
	m.Relays = []cc.Relay{{ID: "far", URL: "https://relay.example.net/v1/relay", STUN: []string{}}}
	s.setMap(m)
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "dataplane", func() bool { return n.dataplaneConfig() != nil })
	if n.dataplaneConfig().Traversal != nil || !strings.Contains(n.logs.String(), `ignoring relay "far"`) {
		t.Fatalf("foreign relay used; logs:\n%s", n.logs)
	}
}

// The probe key lives in memory only: never in state.json or status.json.
func TestProbeKeyNotPersisted(t *testing.T) {
	pub := fakeProbeKey(t)
	s := newStub(t)
	b, bk := mkPeer("b", "100.64.0.2", "192.0.2.2:51820")
	s.setMap(travMap(1, withProbe(b)))
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "probe key published", func() bool { return len(probePatches(s)) == 1 && n.hasPeer(bk) })
	pubB64 := base64.StdEncoding.EncodeToString(pub[:])
	for _, f := range []string{stateFile, statusFile} {
		data, err := os.ReadFile(filepath.Join(n.opts.StateDir, f))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), pubB64) || strings.Contains(strings.ToLower(string(data)), "probe") {
			t.Fatalf("%s holds probe key material:\n%s", f, data)
		}
	}
}

// Secrets never reach the log with NAT traversal on either (node key, WG
// private key, probe key).
func TestTravSecretsNeverLogged(t *testing.T) {
	pub := fakeProbeKey(t)
	s := newStub(t)
	b, bk := mkPeer("b", "100.64.0.2", "192.0.2.2:51820")
	s.setMap(travMap(1, withProbe(b)))
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "probe key published", func() bool { return len(probePatches(s)) == 1 && n.hasPeer(bk) })
	st := n.state()
	s.hs.CloseClientConnections()
	s.hs.Close()
	eventually(t, 5*time.Second, "an error logged", func() bool { return strings.Contains(n.logs.String(), "retrying") })
	_ = n.stop()
	logs := n.logs.String()
	for _, secret := range []string{st.PrivateKey, st.NodeKey, "rln_", "rla_", base64.StdEncoding.EncodeToString(pub[:])} {
		if strings.Contains(logs, secret) {
			t.Fatalf("secret %q.. in logs:\n%s", secret[:4], logs)
		}
	}
}

// A probe key left by a previous run is cleared at login (it died with that
// run); kernel WireGuard then never publishes a new one.
func TestStaleProbeKeyCleared(t *testing.T) {
	c := newControl(t)
	c.network("lab")
	key := c.authKey("lab", cc.AuthKeyCreate{})
	dir := filepath.Join(t.TempDir(), "state")
	n := newNode(t, Options{ControlURL: c.url, AuthKey: key, StateDir: dir}).start(c.clk)
	eventually(t, 2*time.Second, "registered", func() bool { s, _ := LoadState(dir); return s != nil })
	_ = n.stop()
	st := n.state()
	nc := &cc.Client{BaseURL: c.url, Token: st.NodeKey}
	var k [32]byte
	_, _ = rand.Read(k[:])
	pk := base64.StdEncoding.EncodeToString(k[:])
	if _, err := nc.PatchSelf(context.Background(), cc.SelfUpdate{ProbeKey: &pk, DiscoveredEndpoints: []string{"192.168.1.9:51820"}}); err != nil {
		t.Fatal(err)
	}
	n2 := newNode(t, Options{ControlURL: c.url, StateDir: dir}).start(c.clk)
	<-n2.built
	self, err := nc.Self(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if self.ProbeKey != nil || len(self.DiscoveredEndpoints) != 0 {
		t.Fatalf("stale traversal data kept: %+v", self)
	}
}

// ---- C2 ----

// discoveredPatches are the PATCHes that only publish discovered endpoints,
// with when they arrived.
func discoveredPatches(s *stub) ([][]string, []time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var lists [][]string
	var times []time.Time
	for i, p := range s.patches {
		if _, probe := p["probe_key"]; probe {
			continue
		}
		raw, ok := p["discovered_endpoints"].([]any)
		if !ok {
			continue
		}
		l := []string{}
		for _, e := range raw {
			l = append(l, e.(string))
		}
		lists, times = append(lists, l), append(times, s.patchTimes[i])
	}
	return lists, times
}

func aps(ss ...string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range ss {
		out = append(out, netip.MustParseAddrPort(s))
	}
	return out
}

func TestDiscoveredDebounce(t *testing.T) {
	fakeProbeKey(t)
	oldGap := discoveredGap
	discoveredGap = 1500 * time.Millisecond
	t.Cleanup(func() { discoveredGap = oldGap })
	s := newStub(t)
	s.setMap(travMap(1))
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "probe key published", func() bool { return len(probePatches(s)) == 1 })

	// 5 changes in 200 ms → one PATCH, with the last list, ~1 s later.
	for i := range 5 {
		n.paths.SetCandidates(aps("192.168.1.10:51820", "198.51.100.7:"+strconv.Itoa(40000+i)))
		time.Sleep(40 * time.Millisecond)
	}
	start := time.Now()
	eventually(t, 3*time.Second, "discovered published", func() bool { l, _ := discoveredPatches(s); return len(l) == 1 })
	if d := time.Since(start); d < 800*time.Millisecond {
		t.Fatalf("published after %s: not debounced", d)
	}
	time.Sleep(500 * time.Millisecond)
	lists, times := discoveredPatches(s)
	if len(lists) != 1 || !slices.Equal(lists[0], []string{"192.168.1.10:51820", "198.51.100.7:40004"}) {
		t.Fatalf("discovered PATCHes %v", lists)
	}

	// The same list again: nothing. A new one: not before the gap.
	n.paths.SetCandidates(aps("192.168.1.10:51820", "198.51.100.7:40004"))
	n.paths.SetCandidates(aps("198.51.100.7:40009"))
	eventually(t, 4*time.Second, "second PATCH", func() bool { l, _ := discoveredPatches(s); return len(l) == 2 })
	lists, times = discoveredPatches(s)
	if gap := times[1].Sub(times[0]); gap < discoveredGap-50*time.Millisecond {
		t.Fatalf("PATCHes %s apart", gap)
	}
	if !slices.Equal(lists[1], []string{"198.51.100.7:40009"}) {
		t.Fatalf("second PATCH %v", lists[1])
	}

	// At most 8, never zoned.
	var many []netip.AddrPort
	many = append(many, netip.AddrPortFrom(netip.MustParseAddr("fe80::1%en0"), 51820))
	for i := range 10 {
		many = append(many, netip.MustParseAddrPort("192.168.1."+strconv.Itoa(i+1)+":51820"))
	}
	n.paths.SetCandidates(many)
	eventually(t, 4*time.Second, "third PATCH", func() bool { l, _ := discoveredPatches(s); return len(l) == 3 })
	lists, _ = discoveredPatches(s)
	if len(lists[2]) != 8 || strings.Contains(strings.Join(lists[2], ","), "%") {
		t.Fatalf("third PATCH %v", lists[2])
	}
}

func TestSetSTUNFromRelays(t *testing.T) {
	fakeProbeKey(t)
	s := newStub(t)
	s.setMap(travMap(1))
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "dataplane", func() bool { return n.dataplaneConfig() != nil })

	m := travMap(2)
	m.Relays = []cc.Relay{{ID: "default", URL: "/v1/relay", STUN: []string{"127.0.0.2:3478", "[::1]:3479", "bad"}}}
	s.setMap(m)
	eventually(t, 2*time.Second, "SetSTUN", func() bool { return len(n.paths.STUNSets()) == 1 })
	if got := n.paths.STUNSets()[0]; !slices.Equal(got, aps("127.0.0.2:3478", "[::1]:3479")) {
		t.Fatalf("STUN %v", got)
	}
	// Same relays in a new version: no call. No relays: STUN off.
	s.setMap(travMap(3))
	eventually(t, 2*time.Second, "default STUN back", func() bool { return len(n.paths.STUNSets()) == 2 })
	s.setMap(travMap(4))
	time.Sleep(100 * time.Millisecond)
	m = travMap(5)
	m.Relays = []cc.Relay{}
	s.setMap(m)
	eventually(t, 2*time.Second, "STUN off", func() bool {
		sets := n.paths.STUNSets()
		return len(sets) == 3 && len(sets[2]) == 0
	})
	if !strings.Contains(n.logs.String(), "no usable relay") {
		t.Fatalf("logs:\n%s", n.logs)
	}
}

// status.json reports each peer's path: the Bind's route for probe peers
// (none until it has one), legacy for the rest.
func TestStatusPath(t *testing.T) {
	fakeProbeKey(t)
	s := newStub(t)
	b, bk := mkPeer("b", "100.64.0.2", "192.0.2.2:51820")
	d, dk := mkPeer("d", "100.64.0.4", "192.0.2.4:51820")
	c, _ := mkPeer("c", "100.64.0.3", "192.0.2.3:51820")
	s.setMap(travMap(1, withProbe(b), withProbe(d), c))
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "peers applied", func() bool { return n.hasPeer(bk) && n.hasPeer(dk) })

	n.paths.SetPath(bk, pathsel.Route{Candidate: pathsel.Candidate{Kind: pathsel.Direct, Addr: netip.MustParseAddrPort("192.0.2.2:51820")}, RTT: 12500 * time.Microsecond})
	paths := func() map[string]StatusPeer {
		st, _, _ := ReadStatus(n.opts.StateDir)
		out := map[string]StatusPeer{}
		if st != nil {
			for _, p := range st.Peers {
				out[p.Name] = p
			}
		}
		return out
	}
	eventually(t, 2*time.Second, "direct path in status", func() bool { return paths()["b"].Path == "direct" })
	got := paths()
	if r := got["b"].RTTMs; r == nil || *r != 12.5 {
		t.Fatalf("b rtt %v", r)
	}
	if got["d"].Path != "none" || got["d"].RTTMs != nil || got["c"].Path != "legacy" {
		t.Fatalf("status %+v", got)
	}
	n.paths.SetPath(bk, pathsel.Route{Candidate: pathsel.Candidate{Kind: pathsel.Relay}})
	eventually(t, 2*time.Second, "relay path in status", func() bool { p := paths()["b"]; return p.Path == "relay" && p.RTTMs == nil })
}

// If wireguard-go ever moves a managed peer off its virtual endpoint, the
// agent puts it back.
func TestReaffirmVirtualEndpoint(t *testing.T) {
	fakeProbeKey(t)
	s := newStub(t)
	b, bk := mkPeer("b", "100.64.0.2", "192.0.2.2:51820")
	c, ck := mkPeer("c", "100.64.0.3", "192.0.2.3:51820")
	s.setMap(travMap(1, withProbe(b), c))
	clk := fake.New(epoch)
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(clk)
	eventually(t, 2*time.Second, "peers applied", func() bool { return n.hasPeer(bk) && n.hasPeer(ck) })
	virt := pathbindtest.Virtual(1)
	applies := len(n.dev.Configs())

	// A legacy peer roaming is normal: left alone.
	n.dev.SetRoamedEndpoint(ck, netip.MustParseAddrPort("203.0.113.3:4444"))
	n.dev.SetRoamedEndpoint(bk, netip.MustParseAddrPort("203.0.113.2:4444"))
	clk.Advance(tickEvery)
	eventually(t, 2*time.Second, "virtual endpoint reaffirmed", func() bool { return len(n.dev.Configs()) >= applies+2 })
	cfgs := n.dev.Configs()
	ep := func(c wg.Config, k [32]byte) netip.AddrPort {
		for _, p := range c.Peers {
			if p.PublicKey == k {
				return p.Endpoint
			}
		}
		return netip.AddrPort{}
	}
	cleared, back := cfgs[applies], cfgs[applies+1]
	if ep(cleared, bk).IsValid() || ep(back, bk) != virt || ep(cleared, ck).String() != "192.0.2.3:51820" || ep(back, ck).String() != "192.0.2.3:51820" {
		t.Fatalf("reaffirm applies:\n%+v\n%+v", cleared, back)
	}
	if !strings.Contains(n.logs.String(), "restoring its virtual endpoint") {
		t.Fatalf("logs:\n%s", n.logs)
	}
}

// Kernel WireGuard with a relay in the network: a startup warning, and one
// per peer that stays unreachable after its endpoints were tried (P3).
func TestKernelNoNATWarns(t *testing.T) {
	fakeProbeKey(t)
	s := newStub(t)
	b, bk := mkPeer("b", "100.64.0.2", "192.0.2.2:51820", "198.51.100.2:51820")
	c, ck := mkPeer("c", "100.64.0.3", "192.0.2.3:51820")
	s.setMap(travMap(1, withProbe(b), c))
	clk := fake.New(epoch)
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"})
	n.kernel = true
	n.start(clk)
	eventually(t, 2*time.Second, "peers applied", func() bool { return n.hasPeer(bk) && n.hasPeer(ck) })
	if !strings.Contains(n.logs.String(), "no NAT traversal on this dataplane") {
		t.Fatalf("no startup warning:\n%s", n.logs)
	}
	n.dev.SetHandshake(ck, clk.Now()) // c answers directly
	for range 8 {                     // 40 s: b tried both endpoints (2 × 15 s)
		clk.Advance(tickEvery)
		n.dev.SetHandshake(ck, clk.Now())
		time.Sleep(20 * time.Millisecond)
	}
	eventually(t, 2*time.Second, "unreachable warning", func() bool {
		return strings.Contains(n.logs.String(), "peer b is not reachable directly")
	})
	logs := n.logs.String()
	if strings.Count(logs, "peer b is not reachable directly") != 1 || strings.Contains(logs, "peer c is not reachable") {
		t.Fatalf("warnings:\n%s", logs)
	}
	st, _, _ := ReadStatus(n.opts.StateDir)
	for _, p := range st.Peers {
		if p.Path != "legacy" {
			t.Fatalf("kernel peer path %+v", p)
		}
	}
}
