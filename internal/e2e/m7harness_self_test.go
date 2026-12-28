package e2e

// Self-tests of the M7 harness (E1): the fake GitHub, the MSS clamp and
// the two offices with what stands for F's nft (gates, split masquerade,
// @lan_keep), wired router to router by a fake tunnel (no agents, no
// control: none of I, A or F is needed).

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"relnet/internal/filter"
	"relnet/internal/fwd"
)

func TestE7_HarnessFakeGitHub(t *testing.T) {
	t.Parallel()
	g := newFakeGitHub(t, "v0.7.0")
	get := func(ua, inm string) (*http.Response, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest("GET", g.URL(), nil)
		req.Header.Set("User-Agent", ua) // "" = none (Go sends no User-Agent then)
		if inm != "" {
			req.Header.Set("If-None-Match", inm)
		}
		resp, err := g.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var doc map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&doc)
		return resp, doc
	}
	if resp, _ := get("", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("without User-Agent: %d, want 403 (GitHub's)", resp.StatusCode)
	}
	resp, doc := get("relnet/v0.6.0", "")
	etag := resp.Header.Get("ETag")
	if resp.StatusCode != 200 || doc["tag_name"] != "v0.7.0" || doc["prerelease"] != false || doc["draft"] != false ||
		etag == "" || etag[:2] != `W/` {
		t.Fatalf("latest: %d %v ETag %q", resp.StatusCode, doc, etag)
	}
	if resp, _ := get("relnet/v0.6.0", etag); resp.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match of the current ETag: %d, want 304", resp.StatusCode)
	}
	g.setTag("v0.8.0-rc1", true)
	if resp, doc := get("relnet/v0.6.0", etag); resp.StatusCode != 200 || doc["prerelease"] != true {
		t.Fatalf("after a new (pre)release: %d %v", resp.StatusCode, doc)
	}
	g.setTag("", false)
	if resp, _ := get("relnet/v0.6.0", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("no release: %d, want 404", resp.StatusCode)
	}
	g.setTag("v0.7.0", false)
	g.fail(http.StatusBadGateway)
	if resp, _ := get("relnet/v0.6.0", ""); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("fail(502): %d", resp.StatusCode)
	}
	if g.requests() != 6 {
		t.Fatalf("%d requests counted, want 6", g.requests())
	}
	if ua, inm := g.seen(); ua[1] != "relnet/v0.6.0" || inm[2] != etag {
		t.Fatalf("seen %q %q", ua, inm)
	}
}

// synWithMSS is an IPv4 TCP SYN from a1 to b1:443 with MSS mss (and the
// options gVisor sends: MSS, window scale, SACK permitted, timestamps).
func synWithMSS(mss uint16) []byte {
	opts := []byte{2, 4, byte(mss >> 8), byte(mss), 1, 3, 3, 7, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	tcpLen := header.TCPMinimumSize + len(opts)
	b := make([]byte, header.IPv4MinimumSize+tcpLen)
	ip := header.IPv4(b)
	src, dst := sp8Addr(a1IP), sp8Addr(b1IP)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), TTL: 64, Protocol: uint8(header.TCPProtocolNumber),
		SrcAddr: src, DstAddr: dst})
	ip.SetChecksum(^ip.CalculateChecksum())
	tc := header.TCP(b[header.IPv4MinimumSize:])
	tc.Encode(&header.TCPFields{SrcPort: 40000, DstPort: portHTTPS, SeqNum: 1, DataOffset: uint8(tcpLen),
		Flags: header.TCPFlagSyn, WindowSize: 65535})
	copy(tc[header.TCPMinimumSize:], opts)
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(tcpLen))
	tc.SetChecksum(^checksumAdd(xsum, tc))
	return b
}

func tcpChecksumOK(b []byte) bool {
	ip := header.IPv4(b)
	tc := header.TCP(ip.Payload())
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(tc)))
	return checksumAdd(xsum, tc) == 0xffff
}

func synMSS(b []byte) uint16 {
	o := header.TCP(b[header.IPv4MinimumSize:]).Options()
	return binary.BigEndian.Uint16(o[2:4])
}

func TestE7_HarnessClampMSS(t *testing.T) {
	t.Parallel()
	b := synWithMSS(1460)
	if !tcpChecksumOK(b) {
		t.Fatal("the test SYN has a bad checksum")
	}
	if !clampMSS(b, meshMSS) || synMSS(b) != meshMSS || !tcpChecksumOK(b) {
		t.Fatalf("clamp 1460 → %d: mss %d, checksum ok %v", meshMSS, synMSS(b), tcpChecksumOK(b))
	}
	small := synWithMSS(1200)
	if clampMSS(small, meshMSS) || synMSS(small) != 1200 {
		t.Fatalf("an MSS below the clamp changed: %d", synMSS(small))
	}
	ack := synWithMSS(1460)
	ack[header.IPv4MinimumSize+13] = byte(header.TCPFlagAck) // not a SYN
	if clampMSS(ack, meshMSS) {
		t.Fatal("clamped a segment that is not a SYN")
	}
	frag := []byte{0x45, 0, 0, 56, 0, 0, 0, 0, 64, 1, 0, 0, 10, 2, 0, 1, 10, 1, 0, 7, 3, 4, 0, 0}
	if !isFragNeeded(frag) || isFragNeeded(synWithMSS(1460)) {
		t.Fatal("isFragNeeded")
	}
}

// selfOffices are offices A and B whose routers' stacks (mesh IPs
// 100.64.0.1 and 100.64.0.2) are wired by a fake tunnel of MTU sp8MTU that
// delivers to the other router what WireGuard's AllowedIPs would: its mesh
// IP and its office's prefix.
func selfOffices(t *testing.T) (a, b *m7site) {
	a, b = officeSite('A', false), officeSite('B', false)
	ra, rb := netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2")
	epA, epB := channel.New(512, sp8MTU, ""), channel.New(512, sp8MTU, "")
	a.build(t, ra, epA)
	b.build(t, rb, epB)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	pipe := func(self *m7site, from, to *channel.Endpoint, peerIP netip.Addr, peerLAN netip.Prefix, into *m7site) {
		for {
			p := self.readPkt(ctx, from)
			if p == nil {
				return
			}
			k, ok := parsePkt(p)
			if !ok || (k.dst != peerIP && !peerLAN.Contains(k.dst)) {
				continue
			}
			into.injMu.Lock()
			inject(to, p)
			into.injMu.Unlock()
		}
	}
	go pipe(a, epA, epB, rb, officeB, b)
	go pipe(b, epB, epA, ra, officeA, a)
	ctxb := context.Background()
	// Site routes as the agents would install them (routeSync).
	if err := a.net.SetRoutes(ctxb, "mesh", []netip.Prefix{officeB}); err != nil {
		t.Fatal(err)
	}
	if err := b.net.SetRoutes(ctxb, "mesh", []netip.Prefix{officeA}); err != nil {
		t.Fatal(err)
	}
	return a, b
}

func TestE7_HarnessOffices(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	a, b := selfOffices(t)
	ra := netip.MustParseAddr("100.64.0.1")
	a1, b1 := a.host("a1"), b.host("b1")
	if err := a.fwd.UpWith(ctx, fwd.Config{Ifname: "mesh", SNAT: true}); err != nil {
		t.Fatal(err)
	}
	if err := b.fwd.UpWith(ctx, fwd.Config{Ifname: "mesh", SNAT: true, SNATRoutes: true, Routes: []netip.Prefix{officeB}}); err != nil {
		t.Fatal(err)
	}

	// No rule on r1: a1 cannot leave its LAN.
	if c, err := a1.dialTCP(b1IP, portHTTPS, blockedDial); err == nil {
		c.Close()
		t.Fatal("a1 → b1:443 without a site rule on r1")
	}
	// Site-to-site with masquerade (§0.3): rule a1's LAN → office B :443.
	site := filter.Rule{FromLAN: true, Src: netip.MustParseAddr("100.64.0.2"), SrcPrefix: officeA, DstPrefix: officeB, Ports: []uint16{portHTTPS}}
	if err := a.lan.Set([]filter.Rule{site}); err != nil {
		t.Fatal(err)
	}
	c := a1.reach(t, b1IP, portHTTPS)
	c.Close()
	if got := b1.lastSource(); got != b.lanIP() {
		t.Fatalf("b1 saw %s, want r2's LAN IP %s (masquerade)", got, b.lanIP())
	}
	if c, err := a1.dialTCP(b1IP, portSSH, blockedDial); err == nil {
		c.Close()
		t.Fatal("a1 → b1:22 got through r1 with a :443 rule")
	}
	if c, err := b1.dialTCP(a1IP, portSSH, blockedDial); err == nil {
		c.Close()
		t.Fatal("b1 → a1:22 got through without any rule on r2")
	}

	// Real source (§0.4): r1 keeps the source (@lan_keep), r2 does not
	// masquerade its routes and lets office A's LAN in with a site rule.
	site.KeepSrc = true
	if err := a.lan.Set([]filter.Rule{site}); err != nil {
		t.Fatal(err)
	}
	if err := b.fwd.SetRoutes(ctx, []netip.Prefix{officeB}); err != nil {
		t.Fatal(err)
	}
	if err := b.fwd.UpWith(ctx, fwd.Config{Ifname: "mesh", SNAT: true, SNATRoutes: false, Routes: []netip.Prefix{officeB}}); err != nil {
		t.Fatal(err)
	}
	if c, err := a1.dialTCP(b1IP, portHTTPS, blockedDial); err == nil {
		c.Close()
		t.Fatalf("a1 → b1:443 with its real source reached b1 without a site rule on r2 (b1 saw %v)", b1.sources())
	}
	if err := b.site.Set([]filter.Rule{{Src: ra, SrcPrefix: officeA, Dst: officeB, Ports: []uint16{portHTTPS}}}, true); err != nil {
		t.Fatal(err)
	}
	c = a1.reach(t, b1IP, portHTTPS)
	c.Close()
	if got := b1.lastSource(); got != a1IP {
		t.Fatalf("b1 saw %s, want a1's real %s", got, a1IP)
	}
	if c, err := a1.dialTCP(b1IP, portSSH, blockedDial); err == nil {
		c.Close()
		t.Fatal("a1 → b1:22 got through r2's site rule for :443")
	}
	a.lan.mu.Lock()
	lanDenied := a.lan.denied
	a.lan.mu.Unlock()
	b.site.mu.Lock()
	siteDenied := b.site.denied
	b.site.mu.Unlock()
	if lanDenied == 0 || siteDenied == 0 {
		t.Fatalf("gates denied nothing: lan %d site %d", lanDenied, siteDenied)
	}

	// MSS (§0.7): a bulk transfer across 1500 → 1280 → 1500 with ICMP
	// "fragmentation needed" filtered. With the clamp it goes through.
	if err := b.site.Set([]filter.Rule{{Src: ra, SrcPrefix: officeA, Dst: officeB, Ports: []uint16{portHTTPS, portDiscard}}}, true); err != nil {
		t.Fatal(err)
	}
	site.Ports = []uint16{portHTTPS, portDiscard}
	if err := a.lan.Set([]filter.Rule{site}); err != nil {
		t.Fatal(err)
	}
	a.site.mu.Lock()
	a.site.clamp = true
	a.site.mu.Unlock()
	const bulk = 256 << 10
	if ok, err := a1.bulkTo(b1, bulk, convergeTimeout); !ok || err != nil {
		t.Fatalf("bulk a1 → b1 with the MSS clamp: done %v, %v (b1 got %d)", ok, err, b1.discarded.Load())
	}
	// Without it the same transfer stalls: gVisor sets DF and the router
	// answers "fragmentation needed", which the LAN drops (SP3).
	_ = b.site.Set([]filter.Rule{{Src: ra, SrcPrefix: officeA, Dst: officeB, Ports: []uint16{portHTTPS, portDiscard}}}, false)
	a.site.mu.Lock()
	a.site.clamp = false
	a.site.mu.Unlock()
	if ok, err := a1.bulkTo(b1, bulk, 3*time.Second); err != nil || ok {
		t.Fatalf("without the MSS clamp the bulk transfer went through (%v, %v): the harness no longer reproduces SP3", ok, err)
	}
}

// The NAT table: split masquerade and @lan_keep in nft's order, by
// destination (gVisor ignores the output interface in POSTROUTING).
func TestE7_HarnessNATTable(t *testing.T) {
	t.Parallel()
	self := netip.MustParseAddr("100.64.0.1")
	keep := [][2]netip.Prefix{{officeA, netip.MustParsePrefix("100.64.0.9/32")}}
	mesh := []netip.Prefix{meshV4, officeB}
	head := []string{"accept 10.1.0.0/24>100.64.0.9/32", "masq !100.64.0.1/32>100.64.0.0/10", "accept >100.64.0.0/10",
		"masq !100.64.0.1/32>10.2.0.0/24", "accept >10.2.0.0/24"}
	cases := []struct {
		name string
		cfg  fwd.Config
		wan  bool
		want []string
	}{
		{"m6", fwd.Config{SNAT: true}, false, append(slices.Clone(head), "masq >10.1.0.0/24")},
		{"snat routes", fwd.Config{SNAT: true, SNATRoutes: true, Routes: []netip.Prefix{officeA}}, false, append(slices.Clone(head), "masq >10.1.0.0/24")},
		{"real source", fwd.Config{SNAT: false, SNATRoutes: false, Routes: []netip.Prefix{officeA}}, false, head},
		{"real source, exit", fwd.Config{SNAT: true, SNATRoutes: false, Routes: []netip.Prefix{officeA}}, true,
			append(slices.Clone(head), "accept >10.1.0.0/24", "masq >10.1.0.0/24", "masq ")},
	}
	pfx := func(a, m tcpip.Address) string {
		if m.Unspecified() {
			return ""
		}
		ones, _ := net.IPMask(m.AsSlice()).Size()
		return netip.PrefixFrom(netip.AddrFrom4(a.As4()), ones).String()
	}
	for _, c := range cases {
		tb := natTable7(true, c.cfg, []netip.Prefix{officeA}, c.wan, mesh, self, keep)
		var got []string
		for _, r := range tb.Rules[tb.BuiltinChains[stack.Postrouting]:tb.Underflows[stack.Postrouting]] {
			f := r.Filter
			kind := "accept "
			if _, ok := r.Target.(*stack.MasqueradeTarget); ok {
				kind = "masq "
			}
			src := pfx(f.Src, f.SrcMask)
			if f.SrcInvert {
				src = "!" + src
			}
			if d := pfx(f.Dst, f.DstMask); d != "" || src != "" {
				kind += src + ">" + d
			}
			got = append(got, kind)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: postrouting\n%q\nwant\n%q", c.name, got, c.want)
		}
	}
}

// TestE7_HarnessAgents: up7 with an office router and a mesh node doing
// what M6 already does (LAN → mesh with SNAT, a printer) through the M7 hub, gates and NAT: the harness works with the
// agents before any M7 stream is in.
func TestE7_HarnessAgents(t *testing.T) {
	t.Parallel()
	m := newM7(t, m7Config{})
	m.network("lab", "grants")
	m.putACL("lab", officeACL7())
	r1 := m.upOffice("r1", 'A', false, m7Opts{m6Opts: m6Opts{lanIngress: []netip.Prefix{netip.MustParsePrefix("10.1.0.8/32")}}})
	logs := m.up7("logs", m.authKey("lab", "syslog"), m7Opts{})
	logs.waitRunning()
	seen := logs.udpListen(portSyslog)
	m.putACL("lab", officeACL7(aclRule{ID: "printer", Src: []string{"host:printer"}, Dst: []string{"tag:syslog"}, Ports: []int{portSyslog}}))
	m.waitLANRule(r1, "F2", printerAIP, logs.IP(), portSyslog, false)
	printer := r1.office.host("printer")
	printer.udpReach(t, logs.IP(), portSyslog)
	if src := seen.all(); !slices.Contains(src, r1.IP()) || slices.Contains(src, printerAIP) {
		t.Fatalf("logs saw %v, want r1's mesh IP %s (SNAT, M6)", src, r1.IP())
	}
	if err := r1.office.host("a1").udpEcho(logs.IP(), portSyslog, blockedDial); err == nil {
		t.Fatal("a1 (not offered by -lan-ingress) → logs:514 got through")
	}
	if st := r1.status7(); st == nil || st.AgentVersion == "" {
		t.Fatalf("r1's status has no agent_version: %+v", st)
	}
	// restartOffice: the same node from its state directory, a fresh office.
	id := m.apiNode("lab", "r1").ID
	r1 = m.restartOffice(r1, 'A', false, false, []netip.Prefix{netip.MustParsePrefix("10.1.0.8/32")})
	if got := m.apiNode("lab", "r1").ID; got != id {
		t.Fatalf("r1 came back as %s, want %s", got, id)
	}
	m.waitLANRule(r1, "F2", printerAIP, logs.IP(), portSyslog, false)
	r1.office.host("printer").udpReach(t, logs.IP(), portSyslog)
}
