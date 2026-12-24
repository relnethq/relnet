package agent

// M6 F2: LAN ingress of a subnet router (router_glue.go).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	"relnet/internal/execx"
	"relnet/internal/filter"
	filterfake "relnet/internal/filter/fake"
)

func withLANIngress(l *filterfake.LANIngress) startOpt {
	return func(d *Deps) { d.LANIngress = l.New() }
}

func lanOpts(url string) Options {
	o := routerOpts(url)
	o.LANIngress = []netip.Prefix{netip.MustParsePrefix("10.20.0.7/32")}
	return o
}

func ruleEq(a, b filter.Rule) bool {
	return a.FromLAN == b.FromLAN && a.SrcPrefix == b.SrcPrefix && a.Src == b.Src && a.All == b.All &&
		slices.Equal(a.Ports, b.Ports) && a.Expires.Equal(b.Expires) && a.Dst == b.Dst && a.Internet == b.Internet &&
		a.DstPrefix == b.DstPrefix && a.KeepSrc == b.KeepSrc
}

// The router announces -lan-ingress, loads the map's src_lan rules for its
// own prefixes only, follows revocations and removes everything at stop.
func TestFW6_LANIngressAgent(t *testing.T) {
	s := newStub(t)
	ev := &events{}
	lan := &filterfake.LANIngress{}
	n := newNode(t, lanOpts(s.hs.URL)).start(fake.New(epoch), withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: ev}),
		withForwarder(newLoggingForwarder(ev)), withLANIngress(lan))
	d, _ := mkPeer("node_db", "100.64.0.2")
	d.AllowedIn = []cc.Rule{}
	d.AllowedOut = []cc.Rule{
		{Ports: []int{514}, Source: "acl", SrcLAN: []string{"10.20.0.7/32"}},
		{All: true, Source: "acl", SrcLAN: []string{"10.20.0.0/24"}}, // wider than offered: ignored
		{All: true, Source: "acl", SrcLAN: []string{"10.99.0.0/16"}}, // not offered: ignored
	}
	s.set(1, d)
	eventually(t, 2*time.Second, "lan_ingress announced", func() bool {
		return slices.ContainsFunc(s.selfPatches(), func(p map[string]any) bool { _, ok := p["lan_ingress"]; return ok })
	})
	for _, p := range s.selfPatches() {
		if v, ok := p["lan_ingress"]; ok {
			if b, _ := json.Marshal(v); string(b) != `["10.20.0.0/24"]` { // the advertised route that holds 10.20.0.7/32
				t.Fatalf("announced %s", b)
			}
		}
	}
	eventually(t, 2*time.Second, "LAN rules loaded", func() bool { return len(lan.Sets()) >= 1 })
	want := []filter.Rule{{FromLAN: true, SrcPrefix: netip.MustParsePrefix("10.20.0.7/32"), Src: netip.MustParseAddr("100.64.0.2"), Ports: []uint16{514}}}
	if got := lan.Sets()[0]; !slices.EqualFunc(got, want, ruleEq) {
		t.Fatalf("LAN rules %+v", got)
	}
	if !strings.Contains(n.logs.String(), "ignored 2 LAN ingress grants") {
		t.Fatalf("logs:\n%s", n.logs)
	}
	// Same rules: not reloaded. Revoked: emptied.
	s.set(2, d)
	d.AllowedOut = []cc.Rule{{Ports: []int{22}, Source: "acl"}}
	s.set(3, d)
	eventually(t, 2*time.Second, "LAN rules revoked", func() bool { return len(lan.Sets()) >= 2 })
	if sets := lan.Sets(); len(sets) != 2 || len(sets[1]) != 0 {
		t.Fatalf("sets %+v", sets)
	}
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	if !lan.Removed() {
		t.Fatal("LAN ingress left behind")
	}
}

// Without -lan-ingress, src_lan rules in the map open nothing and nothing
// is announced (double opt-in).
func TestFW6_LANIngressNeedsFlag(t *testing.T) {
	s := newStub(t)
	ev := &events{}
	lan := &filterfake.LANIngress{}
	n := newNode(t, routerOpts(s.hs.URL)).start(fake.New(epoch), withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: ev}),
		withForwarder(newLoggingForwarder(ev)), withLANIngress(lan))
	d, _ := mkPeer("node_db", "100.64.0.2")
	d.AllowedOut = []cc.Rule{{All: true, Source: "acl", SrcLAN: []string{"10.20.0.7/32"}}}
	s.set(1, d)
	eventually(t, 2*time.Second, "forwarding on", func() bool { return slices.Contains(ev.get(), "forwarder up") })
	if err := n.stop(); err != nil {
		t.Fatal(err)
	}
	if len(lan.Sets()) != 0 || lan.Removed() {
		t.Fatal("LAN ingress used without -lan-ingress")
	}
	for _, p := range s.selfPatches() {
		if _, ok := p["lan_ingress"]; ok {
			t.Fatalf("announced lan_ingress without the flag: %v", p)
		}
	}
}

// The LAN ingress filter cannot start: the router does not start either.
func TestFW6_LANIngressStartFailure(t *testing.T) {
	s := newStub(t)
	ev := &events{}
	fail := func(context.Context, execx.Runner, string, func() time.Time) (filter.LANIngress, func() error, error) {
		return nil, nil, errors.New("nft: boom")
	}
	n := newNode(t, lanOpts(s.hs.URL)).start(fake.New(epoch), withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: ev}),
		withForwarder(newLoggingForwarder(ev)), func(d *Deps) { d.LANIngress = fail })
	s.set(1)
	if err := n.wait(5 * time.Second); err == nil || !strings.Contains(err.Error(), "LAN ingress") {
		t.Fatalf("Run: %v", err)
	}
	if slices.Contains(ev.get(), "forwarder up") {
		t.Fatal("forwarding on")
	}
}

// A failed Set is logged once and retried with the next map.
func TestFW6_LANIngressSetFailure(t *testing.T) {
	s := newStub(t)
	ev := &events{}
	lan := &filterfake.LANIngress{Err: errors.New("nft: boom")}
	n := newNode(t, lanOpts(s.hs.URL)).start(fake.New(epoch), withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: ev}),
		withForwarder(newLoggingForwarder(ev)), withLANIngress(lan))
	d, _ := mkPeer("node_db", "100.64.0.2")
	d.AllowedOut = []cc.Rule{{Ports: []int{514}, Source: "acl", SrcLAN: []string{"10.20.0.7/32"}}}
	s.set(1, d)
	eventually(t, 2*time.Second, "tried", func() bool { return len(lan.Sets()) >= 1 })
	s.set(2, d)
	eventually(t, 2*time.Second, "retried", func() bool { return len(lan.Sets()) >= 2 })
	if c := strings.Count(n.logs.String(), "LAN ingress rules not applied"); c != 1 {
		t.Fatalf("logged %d times:\n%s", c, n.logs)
	}
	_ = n.stop()
}

func TestFW6_LANRulesOf(t *testing.T) {
	now := epoch
	later, past := now.Add(time.Hour), now.Add(-time.Second)
	ip6 := "fd8a:1b2c:3d4e:7::6440:2"
	m := &cc.NetMap{Peers: []cc.NetMapPeer{
		{Peer: cc.Peer{ID: "d", IP: "100.64.0.2", IP6: &ip6}, AllowedOut: []cc.Rule{
			{Ports: []int{514}, SrcLAN: []string{"10.20.0.7/32", "fd00:20::7/128"}, ExpiresAt: &later},
			{All: true, SrcLAN: []string{"10.20.0.8/32"}, ExpiresAt: &past}, // expired
			{Ports: []int{70000}, SrcLAN: []string{"10.20.0.7/32"}},         // bad port
			{Ports: []int{22}, SrcLAN: []string{"10.20.0.7/24"}},            // not canonical
			{Ports: []int{80}}, // not LAN
		}},
		{Peer: cc.Peer{ID: "self", IP: "100.64.0.1"}, AllowedOut: []cc.Rule{{All: true, SrcLAN: []string{"10.20.0.7/32"}}}},
	}}
	offered := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("fd00:20::/64")}
	rules, skipped := lanRulesOf(m, offered, netip.MustParseAddr("100.64.0.1"), now, false)
	want := []filter.Rule{
		{FromLAN: true, SrcPrefix: netip.MustParsePrefix("10.20.0.7/32"), Src: netip.MustParseAddr("100.64.0.2"), Ports: []uint16{514}, Expires: later},
		{FromLAN: true, SrcPrefix: netip.MustParsePrefix("fd00:20::7/128"), Src: netip.MustParseAddr(ip6), Ports: []uint16{514}, Expires: later},
	}
	if !slices.EqualFunc(rules, want, ruleEq) || skipped != 2 {
		t.Fatalf("rules %+v skipped %d", rules, skipped)
	}
}

// The announcement: accepted once; refused (501, 422, older control)
// gives up with one log line; transient errors are retried.
func TestFW6_LANIngressAnnounce(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		done   bool
		log    string
	}{
		{200, `{}`, true, "LAN ingress offered for 10.20.0.7/32"},
		{501, `{"status":501,"code":"not_implemented","detail":"x"}`, true, "refused LAN ingress"},
		{422, `{"status":422,"code":"lan_ingress_not_advertised","detail":"x"}`, true, "refused LAN ingress"},
		{400, `{"status":400,"code":"invalid_request","detail":"unknown field \"lan_ingress\""}`, true, "does not know LAN ingress"},
		{503, `{"status":503,"code":"db_unavailable","detail":"x"}`, false, ""},
		{429, `{"status":429,"code":"rate_limited","detail":"x"}`, false, ""},
	} {
		hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		var logs strings.Builder
		a := &agent{o: lanOpts(hs.URL), client: &cc.Client{BaseURL: hs.URL}, logf: func(f string, args ...any) { fmt.Fprintf(&logs, f+"\n", args...) }}
		a.router.lan = &filterfake.LANIngress{}
		a.lanIngressAnnounce(context.Background())
		hs.Close()
		if a.router.lanDone != tc.done || !strings.Contains(logs.String(), tc.log) {
			t.Errorf("%d: done %v logs %q", tc.status, a.router.lanDone, logs.String())
		}
	}
}

// An announcement that fails for a passing reason is repeated without
// waiting for the heartbeat, and says so once.
func TestLANIngressRetry(t *testing.T) {
	var calls atomic.Int32
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(503)
			_, _ = w.Write([]byte(`{"status":503,"code":"db_busy","detail":"x"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer hs.Close()
	var logs strings.Builder
	a := &agent{o: lanOpts(hs.URL), client: &cc.Client{BaseURL: hs.URL}, logf: func(f string, args ...any) { fmt.Fprintf(&logs, f+"\n", args...) }}
	a.router.lan = &filterfake.LANIngress{}
	a.lanIngressAnnounce(context.Background())
	a.lanIngressRetry(context.Background())
	if !a.router.lanDone || calls.Load() != 3 {
		t.Fatalf("done %v after %d calls", a.router.lanDone, calls.Load())
	}
	if l := logs.String(); strings.Count(l, "trying again") != 1 || !strings.Contains(l, "LAN ingress offered") {
		t.Fatalf("logs %q", l)
	}
}
