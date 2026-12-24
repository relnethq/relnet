package e2e

// Self-tests of the M8 harness (E1). None needs a block of another stream:
// the release source and the box without agents, the offices wired router to
// router by a fake tunnel, and up8 doing what M6 and M7 already do.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"

	"relnet/internal/filter"
	"relnet/internal/fwd"
	"relnet/internal/releasesig"
	sigfake "relnet/internal/releasesig/fake"
	"relnet/internal/selfupdate"
	"relnet/internal/via"
)

func TestM8HarnessReleaseSource(t *testing.T) {
	t.Parallel()
	src := newReleaseSource(t)
	r := src.publish("v0.8.1")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(src.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	manifest, sig := read(releasesig.ManifestName), read(releasesig.SigName)
	m, err := src.signer.Verifier().Verify(manifest, sig)
	if err != nil || m.Version != "v0.8.1" {
		t.Fatalf("the published release does not verify: %+v %v", m, err)
	}
	f, ok := m.For(runtime.GOOS, runtime.GOARCH)
	if !ok || releasesig.CopyVerified(io.Discard, bytes.NewReader(read(f.Name)), f) != nil {
		t.Fatalf("the binary %+v does not match its manifest", f)
	}
	bad := bytes.Replace(r.Manifest, []byte("v0.8.1"), []byte("v0.8.2"), 1)
	if _, err := src.signer.Verifier().Verify(bad, sig); !errors.Is(err, releasesig.ErrBadSignature) {
		t.Fatalf("a changed manifest: %v", err)
	}
	if _, err := sigfake.NewSigner().Verifier().Verify(manifest, sig); !errors.Is(err, releasesig.ErrUnknownKey) {
		t.Fatalf("another key: %v", err)
	}
}

// The box follows launch.sh: swap, confirm, crash loop and deadline.
func TestM8HarnessBox(t *testing.T) {
	t.Parallel()
	m := newM8(t, m8Config{})
	k := sigfake.NewSigner()
	apply := func(b *box, v string) {
		t.Helper()
		r := k.Release(v, map[string][]byte{e2ePlatform: fakeBinary(v)})
		err := b.app.Apply(context.Background(), selfupdate.Order{Version: v, Manifest: r.Manifest, Sig: r.Sig},
			func(context.Context, int64) (io.ReadCloser, bool, error) {
				return io.NopCloser(bytes.NewReader(fakeBinary(v))), false, nil
			}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	boots := func(b *box, n int) []string {
		for range n {
			b.boot()
		}
		return b.boots()
	}

	b := newBox(m, k.Verifier(), "v0.8.0")
	boots(b, 1)
	apply(b, "v0.8.1")
	boots(b, 1)
	if p, _ := b.app.Pending(); p == nil || !p.Deadline.Equal(m.clk.Now().Add(selfupdate.HealthyWithin)) {
		t.Fatalf("pending %+v, want its deadline on the scenario's clock", p)
	}
	if ok, _ := b.app.Confirm(); !ok {
		t.Fatal("Confirm: false")
	}
	if got := boots(b, 1); !slices.Equal(got, []string{"v0.8.0", "v0.8.1", "v0.8.1"}) {
		t.Fatalf("confirmed: %v", got)
	}

	apply(b, "v0.8.2")
	if got := boots(b, selfupdate.MaxStarts+1)[3:]; !slices.Equal(got, []string{"v0.8.2", "v0.8.2", "v0.8.2", "v0.8.1"}) {
		t.Fatalf("crash loop: %v", got)
	}
	if o, _ := b.app.Outcome(); o == nil || o.Reason != "crash_loop" || o.To != "v0.8.2" {
		t.Fatalf("crash loop: outcome %+v", o)
	}

	apply(b, "v0.8.3")
	boots(b, 1)
	m.clk.Advance(selfupdate.HealthyWithin)
	if got := boots(b, 1); got[len(got)-1] != "v0.8.1" {
		t.Fatalf("deadline: %v", got)
	}
	if o, _ := b.app.Outcome(); o == nil || o.Reason != "deadline" || o.To != "v0.8.3" {
		t.Fatalf("deadline: outcome %+v", o)
	}
}

// boxProxy: the version in progress, a deaf version and a corrupted binary.
func TestM8HarnessBoxProxy(t *testing.T) {
	t.Parallel()
	var got struct {
		Version string `json:"agent_version"`
	}
	ctl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PATCH" {
			_ = json.NewDecoder(r.Body).Decode(&got)
			return
		}
		_, _ = w.Write(fakeBinary("v0.8.1"))
	}))
	t.Cleanup(ctl.Close)
	m := newM8(t, m8Config{})
	b := newBox(m, sigfake.NewSigner().Verifier(), "v0.8.0").makes("v0.8.9", deaf)
	u := boxProxy(t, ctl.URL, b)
	do := func(method, path, body string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, u+path, bytes.NewReader([]byte(body)))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}
	if st, _ := do("PATCH", "/v1/self", `{"agent_version":"dev"}`); st != 200 || got.Version != "v0.8.0" {
		t.Fatalf("PATCH: %d, the control saw %q", st, got.Version)
	}
	want := fakeBinary("v0.8.1")
	if _, body := do("GET", binaryPath, ""); !bytes.Equal(body, want) {
		t.Fatal("the binary changed on its way")
	}
	b.corrupt.Store(true)
	if _, body := do("GET", binaryPath, ""); len(body) != len(want) || bytes.Equal(body, want) {
		t.Fatalf("corrupt: %d bytes, equal %v", len(body), bytes.Equal(body, want))
	}
	if b.fetches.Load() != 2 {
		t.Fatalf("%d fetches, want 2", b.fetches.Load())
	}
	b.mu.Lock()
	b.running = "v0.8.9"
	b.mu.Unlock()
	if st, _ := do("GET", "/v1/self", ""); st != http.StatusServiceUnavailable {
		t.Fatalf("a deaf version got %d", st)
	}
}

func TestM8HarnessClampMSS6(t *testing.T) {
	t.Parallel()
	b := make([]byte, header.IPv6MinimumSize+24)
	ip := header.IPv6(b)
	src, dst := sp8Addr(a1IP6), sp8Addr(b1IP6)
	ip.Encode(&header.IPv6Fields{PayloadLength: 24, TransportProtocol: header.TCPProtocolNumber, HopLimit: 64, SrcAddr: src, DstAddr: dst})
	tc := header.TCP(b[header.IPv6MinimumSize:])
	tc.Encode(&header.TCPFields{SrcPort: 40000, DstPort: portHTTPS, SeqNum: 1, DataOffset: 24, Flags: header.TCPFlagSyn, WindowSize: 65535})
	copy(tc[20:], []byte{2, 4, 1440 >> 8, 1440 & 0xff})
	sum := func() uint16 {
		return checksumAdd(header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(len(tc))), tc)
	}
	tc.SetChecksum(^sum())
	clampMSS8(b)
	if got := int(tc[22])<<8 | int(tc[23]); got != meshMSS6 || sum() != 0xffff {
		t.Fatalf("MSS %d, checksum %#x; want %d and a valid one", got, sum(), meshMSS6)
	}
	ptb := make([]byte, 48)
	ptb[0], ptb[6], ptb[40] = 0x60, 58, 2
	if !isTooBig(ptb) || isTooBig(b) {
		t.Fatal("isTooBig")
	}
}

// Addresses of the routers and of a client in the offices without agents.
var (
	selfMesh6  = netip.MustParsePrefix("fd7a:115c:a1e0:1::/64")
	selfVia64  = netip.MustParsePrefix("fd7a:115c:a1e0:ffff::/64")
	selfR1     = netip.MustParseAddr("100.64.0.1")
	selfR2     = netip.MustParseAddr("100.64.0.2")
	selfClient = netip.MustParseAddr("100.64.0.9")
)

// mesh6Of is a node's mesh IPv6: the /64 + its IPv4.
func mesh6Of(a netip.Addr) netip.Addr {
	b, v4 := selfMesh6.Addr().As16(), a.As4()
	copy(b[12:], v4[:])
	return netip.AddrFrom16(b)
}

// tunnel carries what leaves from to the first of ends whose prefixes hold
// the destination: WireGuard's AllowedIPs.
type tunnelEnd struct {
	ep   *channel.Endpoint
	dsts []netip.Prefix
}

func tunnel(ctx context.Context, read func() []byte, ends ...tunnelEnd) {
	for {
		b := read()
		if b == nil {
			return
		}
		p, ok := parsePkt(b)
		if !ok {
			continue
		}
		for _, e := range ends {
			if slices.ContainsFunc(e.dsts, func(d netip.Prefix) bool { return d.Contains(p.dst) }) {
				inject(e.ep, b)
				break
			}
		}
	}
}

// tunReader reads what the router of s sends to the mesh, as its WireGuard
// would: through chanTun8 (the translator takes its answers there).
func tunReader(t *testing.T, s *m8site, ep *channel.Endpoint) func() []byte {
	ct := newChanTun8(s, ep, "mesh")
	t.Cleanup(func() { ct.Close() })
	return func() []byte { return <-ct.in }
}

func single(as ...netip.Addr) (out []netip.Prefix) {
	for _, a := range as {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

// Two dual-stack offices without agents: site-to-site over IPv6, with the
// masquerade, with the real source and with the clamp.
func TestM8HarnessOffices6(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	a, b := dualOffice(t, 'A'), dualOffice(t, 'B')
	epA, epB := channel.New(512, sp8MTU, ""), channel.New(512, sp8MTU, "")
	r1, r2 := mesh6Of(selfR1), mesh6Of(selfR2)
	a.build(t, selfR1, r1, epA)
	b.build(t, selfR2, r2, epB)
	go tunnel(ctx, tunReader(t, a, epA), tunnelEnd{epB, append(single(selfR2, r2), officeB, officeB6)})
	go tunnel(ctx, tunReader(t, b, epB), tunnelEnd{epA, append(single(selfR1, r1), officeA, officeA6)})
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(a.net.SetRoutes(ctx, "mesh", []netip.Prefix{officeB, officeB6}))
	must(b.net.SetRoutes(ctx, "mesh", []netip.Prefix{officeA, officeA6}))
	a1, b1 := a.host("a1"), b.host("b1")
	rule6 := filter.Rule{FromLAN: true, Src: r2, SrcPrefix: officeA6, DstPrefix: officeB6, Ports: []uint16{portHTTPS, portDiscard}}
	rule4 := filter.Rule{FromLAN: true, Src: selfR2, SrcPrefix: officeA, DstPrefix: officeB, Ports: []uint16{portHTTPS}}
	conf := func(p ...netip.Prefix) fwd.Config {
		return fwd.Config{Ifname: "mesh", SNAT: true, SNATRoutes: true, Routes: p}
	}

	// Without Forward6 only IPv4 is forwarded.
	must(a.lan.Set([]filter.Rule{rule4, rule6}))
	must(a.fwd.UpWith(ctx, conf(officeA, officeA6)))
	must(b.fwd.UpWith(ctx, conf(officeB, officeB6)))
	hostReach(t, a1, b1IP, portHTTPS)
	if got := b1.lastSource(); got != b.router[0] {
		t.Fatalf("IPv4: b1 saw %s, want r2's LAN IP %s", got, b.router[0])
	}
	blockedLAN(t, a1, b1IP6, portHTTPS)

	for _, s := range []*m8site{a, b} {
		c := conf(s.prefixes...)
		c.Forward6 = true
		must(s.fwd.UpWith(ctx, c))
	}
	hostReach(t, a1, b1IP6, portHTTPS)
	if got := b1.lastSource(); got != b.router[1] {
		t.Fatalf("b1 saw %s, want r2's LAN IP %s (NAT66)", got, b.router[1])
	}
	blockedLAN(t, a1, b1IP6, portSSH)
	blockedLAN(t, b1, a1IP6, portSSH)

	// Both routers keep the source: it needs the site rule of r2.
	rule6.KeepSrc = true
	must(a.lan.Set([]filter.Rule{rule6}))
	keep := conf(officeB, officeB6)
	keep.Forward6, keep.SNATRoutes = true, false
	must(b.fwd.UpWith(ctx, keep))
	blockedLAN(t, a1, b1IP6, portHTTPS)
	siteRules := []filter.Rule{{Src: r1, SrcPrefix: officeA6, Dst: officeB6, Ports: []uint16{portHTTPS, portDiscard}}}
	clamp := func(on bool) {
		t.Helper()
		a.site.mu.Lock()
		a.site.clamp = on
		a.site.mu.Unlock()
		must(b.site.Set(siteRules, on))
	}
	clamp(true)
	hostReach(t, a1, b1IP6, portHTTPS)
	if got := b1.lastSource(); got != a1IP6 {
		t.Fatalf("b1 saw %s, want a1's real %s", got, a1IP6)
	}
	const bulk = 256 << 10
	if ok, err := bulk6(a1, b1, b1IP6, bulk, convergeTimeout); !ok || err != nil {
		t.Fatalf("bulk over IPv6 with the clamp: %v %v", ok, err)
	}
	clamp(false)
	if ok, err := bulk6(a1, b1, b1IP6, bulk, 3*time.Second); ok || err != nil {
		t.Fatalf("bulk over IPv6 without the clamp went through (%v, %v): the LAN no longer filters \"packet too big\"", ok, err)
	}
}

// Two branches with the same 192.168.1.0/24 and a client of the mesh: the
// production translator on each router.
func TestM8HarnessVia(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ends := []tunnelEnd{}
	client := &m7host{m6host: &m6host{name: "client", addrs: []netip.Addr{selfClient, mesh6Of(selfClient)}}}
	client.s, client.ep = m6Stack(t), channel.New(512, sp8MTU, "")
	m6NIC(t, client.s, 1, "mesh", client.ep, client.addrs, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
	sites := map[uint32]*m8site{}
	for i, self := range []netip.Addr{selfR1, selfR2} {
		site := uint32(7 + i)
		s := branchOffice(t)
		ep := channel.New(512, sp8MTU, "")
		s.build(t, self, mesh6Of(self), ep)
		// keepSrc: the translator masquerades all the same (Q12). Site 8
		// forwards IPv6 by itself; in site 7 it is SetVia who turns it on.
		if err := s.fwd.UpWith(ctx, fwd.Config{Ifname: "mesh", Routes: s.prefixes, Forward6: site == 8}); err != nil {
			t.Fatal(err)
		}
		go tunnel(ctx, tunReader(t, s, ep), tunnelEnd{client.ep, single(client.addrs...)})
		ends = append(ends, tunnelEnd{ep, append(single(self, mesh6Of(self)), via.SitePrefix(selfVia64, site))})
		sites[site] = s
	}
	go tunnel(ctx, func() []byte { return readPkt(ctx, client.ep) }, ends...)
	nas := func(site uint32) netip.Addr { return via.Addr(selfVia64, site, branchNAS) }
	open := func(site uint32) {
		t.Helper()
		if _, err := sites[site].via.open(ctx, nil, via.DeviceConfig{
			Config: via.Config{Via64: selfVia64, Mesh64: selfMesh6, Site: site, MSS: via.MSS}, Mesh4: meshV4}); err != nil {
			t.Fatal(err)
		}
	}
	open(7)
	open(8)
	blockedLAN(t, client, nas(8), portHTTPS) // before SetVia nothing leaves to the LAN
	if sites[8].via.dropped() == 0 {
		t.Fatal("nothing reached the translator of site 8")
	}
	for _, s := range sites {
		if err := s.fwd.SetVia(ctx, via.Ifname); err != nil {
			t.Fatal(err)
		}
	}
	for _, site := range []uint32{7, 8} {
		hostReach(t, client, nas(site), portHTTPS)
		if err := client.udpEcho(nas(site), portSyslog, convergeTimeout); err != nil {
			t.Fatalf("UDP to site %d: %v", site, err)
		}
		h := sites[site].host("nas")
		if got := h.lastSource(); got != sites[site].router[0] {
			t.Fatalf("the NAS of site %d saw %s, want its router's LAN IP", site, got)
		}
	}
	if n, m := len(sites[7].host("nas").sources()), len(sites[8].host("nas").sources()); n == 0 || m == 0 {
		t.Fatalf("sources %d and %d: both branches must have been visited", n, m)
	}
	// Without clamp on the LAN: the translator's is enough (SP7).
	if ok, err := bulk6(client, sites[8].host("nas"), nas(8), 256<<10, convergeTimeout); !ok || err != nil {
		t.Fatalf("bulk through the translator: %v %v", ok, err)
	}
	// A router never translates for another site.
	before := len(sites[7].host("nas").sources())
	sites[7].via.translate(synTo6(nas(8)))
	if c := sites[7].via.Counts()["not_our_site"]; c != 1 || len(sites[7].host("nas").sources()) != before {
		t.Fatalf("a packet for site 8 in site 7: %v", sites[7].via.Counts())
	}
	if err := sites[8].via.Close(ctx); err != nil {
		t.Fatal(err)
	}
	blockedLAN(t, client, nas(8), portHTTPS)
	hostReach(t, client, nas(7), portHTTPS)
}

// synTo6 is a TCP SYN from the client to to:443.
func synTo6(to netip.Addr) []byte {
	b := make([]byte, header.IPv6MinimumSize+header.TCPMinimumSize)
	src, dst := sp8Addr(mesh6Of(selfClient)), sp8Addr(to)
	header.IPv6(b).Encode(&header.IPv6Fields{PayloadLength: header.TCPMinimumSize, TransportProtocol: header.TCPProtocolNumber,
		HopLimit: 64, SrcAddr: src, DstAddr: dst})
	tc := header.TCP(b[header.IPv6MinimumSize:])
	tc.Encode(&header.TCPFields{SrcPort: 40000, DstPort: portHTTPS, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagSyn, WindowSize: 65535})
	tc.SetChecksum(^checksumAdd(header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, header.TCPMinimumSize), tc))
	return b
}

// up8 with the blocks of M7: dual-stack nodes talk over both families, a
// dual-stack office behaves as M7's, and an agent in a box survives a
// restart with the servers it had.
func TestM8HarnessAgents(t *testing.T) {
	t.Parallel()
	m := newM8(t, m8Config{})
	m.network("lab", "grants")
	m.ipv6("lab", true)
	m.putACL("lab", officeACL8(
		aclRule{ID: "db", Src: []string{"tag:laptop"}, Dst: []string{"tag:db"}, Ports: []int{5432}},
		aclRule{ID: "office", Src: []string{"tag:laptop"}, Dst: []string{"host:oficina-b"}, Ports: []int{portHTTPS}}))
	k := sigfake.NewSigner()
	b := newBox(m, k.Verifier(), "v0.8.0")
	db := m.up8("db", m.authKey("lab", "db"), m8Opts{box: b, serves: []uint16{5432}})
	var o m8Opts
	o.acceptRoutes = true
	lap := m.up8("laptop", m.authKey("lab", "laptop"), o)
	db.waitRunning()
	lap.waitRunning()
	r2 := m.upRouter8("r2", dualOffice(t, 'B'), m8Opts{})

	lap.reach(db.IP(), 5432)
	lap.reach(db.IP6(), 5432)
	if got := db.seen.all(); !slices.Contains(got, lap.IP()) || !slices.Contains(got, lap.IP6()) {
		t.Fatalf("db saw %v, want the laptop's %s and %s", got, lap.IP(), lap.IP6())
	}
	m.waitAllowed(lap.m5node, officeB)
	lap.reach(b1IP, portHTTPS)
	if got := r2.office.host("b1").lastSource(); got != r2.office.router[0] {
		t.Fatalf("b1 saw %s, want r2's LAN IP", got)
	}
	if n := m.apiNode("lab", "db"); n.AgentVersion == nil || *n.AgentVersion != "v0.8.0" || n.OS == nil || (*n.OS)[:len(e2ePlatform)] != e2ePlatform {
		t.Fatalf("db reports %v on %v", n.AgentVersion, n.OS)
	}

	id := m.apiNode("lab", "db").ID
	if err := db.stop(); err != nil {
		t.Fatal(err)
	}
	var again m8Opts
	again.box, again.serves, again.stateDir, again.port = b, []uint16{5432}, db.stateDir, db.port
	db = m.up8("db", "", again)
	db.waitRunning()
	lap.reach(db.IP(), 5432)
	if n := m.apiNode("lab", "db"); n.ID != id {
		t.Fatalf("db came back as %s, want %s", n.ID, id)
	}
	m.waitBoots(b, "v0.8.0", "v0.8.0")
}
