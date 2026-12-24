package agent

// M8 agent contract tests written at F0; red until each stream landed, green
// since the integration (build tag m8red dropped).
// Filter by stream: go test ./internal/agent -run 'TestM8Red_<U|F|T>_'.

import (
	"errors"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
	filterfake "relnet/internal/filter/fake"
	fwdfake "relnet/internal/fwd/fake"
	sigfake "relnet/internal/releasesig/fake"
	"relnet/internal/selfupdate"
	updfake "relnet/internal/selfupdate/fake"
	"relnet/internal/via"
	viafake "relnet/internal/via/fake"
)

// newBin is the binary of the release under test.
var newBin = []byte("relnet v0.8.1")

// updateStub serves r's binary and returns the map update that orders it.
func updateStub(s *stub, r *sigfake.Release) *cc.NetMapUpdate {
	s.handle("GET /v1/self/update/binary", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(newBin) })
	return &cc.NetMapUpdate{Version: r.Version, Size: int64(len(newBin)), URL: "/v1/self/update/binary?version=" + r.Version,
		Manifest: r.Manifest, Sig: r.Sig}
}

// reported are the update_status states sent to the control, in order.
func (s *stub) reported() (states []string, lastError string) {
	for _, p := range s.selfPatches() {
		if u, ok := p["update_status"].(map[string]any); ok {
			states = append(states, u["state"].(string))
			lastError, _ = u["error"].(string)
		}
	}
	return states, lastError
}

func announces(s *stub, c string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.registers, func(b string) bool { return strings.Contains(b, `"`+c+`"`) })
}

// ---- U: self-update ----

// Supervised: the agent announces self_update, installs what the map
// orders, reports it and ends with ErrUpdated; the node stays.
func TestM8Red_U_Update(t *testing.T) {
	sg := sigfake.NewSigner()
	r := sg.Release("v0.8.1", map[string][]byte{runtime.GOOS + "/" + runtime.GOARCH: newBin})
	s := newStub(t)
	up := updfake.New(sg.Verifier(), "v0.8.0")
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch), withSelfUpdate(up))
	s.setMap(&cc.NetMap{Version: 1, Policy: "open", Update: updateStub(s, r)})
	if err := n.wait(5 * time.Second); !errors.Is(err, ErrUpdated) {
		t.Fatalf("Run returned %v, want ErrUpdated", err)
	}
	if !announces(s, "self_update") {
		t.Error("self_update not announced")
	}
	if st, _ := s.reported(); !slices.Equal(st, []string{"downloading", "applying"}) || up.Fetched() != 1 || string(up.Binary()) != string(newBin) {
		t.Fatalf("reported %q, %d downloads, binary %q", st, up.Fetched(), up.Binary())
	}
	if n.state() == nil {
		t.Fatal("the node's state is gone")
	}
}

// Signed by somebody else: nothing is downloaded, the control hears why and
// the agent goes on.
func TestM8Red_U_BadSignature(t *testing.T) {
	r := sigfake.NewSigner().Release("v0.8.1", map[string][]byte{runtime.GOOS + "/" + runtime.GOARCH: newBin})
	s := newStub(t)
	up := updfake.New(sigfake.NewSigner().Verifier(), "v0.8.0")
	n := newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch), withSelfUpdate(up))
	s.setMap(&cc.NetMap{Version: 1, Policy: "open", Update: updateStub(s, r)})
	eventually(t, 5*time.Second, "failed reported", func() bool { st, _ := s.reported(); return slices.Contains(st, "failed") })
	if _, why := s.reported(); why == "" || up.Fetched() != 0 {
		t.Fatalf("error %q, %d downloads", why, up.Fetched())
	}
	if err := n.stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// The new binary: a map applied and the PATCH accepted confirm it; without
// them Run ends with ErrUpdated at the deadline, so the launcher rolls back.
func TestM8Red_U_ConfirmOrDeadline(t *testing.T) {
	sg := sigfake.NewSigner()
	r := sg.Release("v0.8.1", map[string][]byte{runtime.GOOS + "/" + runtime.GOARCH: newBin})
	pending := func() *updfake.Applier {
		up := updfake.New(sg.Verifier(), "v0.8.0")
		up.SetPending(&selfupdate.Info{From: "v0.8.0", To: r.Version, At: epoch, Deadline: epoch.Add(selfupdate.HealthyWithin)})
		return up
	}
	s := newStub(t)
	up := pending()
	newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch), withSelfUpdate(up))
	s.set(1)
	eventually(t, 5*time.Second, "confirmed", func() bool { return up.Confirms() == 1 })

	// A control that never answers.
	dead := newStub(t)
	dead.hs.CloseClientConnections()
	dead.hs.Close()
	clk := fake.New(epoch)
	up = pending()
	n := newNode(t, Options{ControlURL: dead.hs.URL, AuthKey: "rla_x"}).start(clk, withSelfUpdate(up))
	done := make(chan error, 1)
	go func() { done <- n.wait(5 * time.Second) }()
	for range 100 {
		select {
		case err := <-done:
			if !errors.Is(err, ErrUpdated) || up.Confirms() != 0 {
				t.Fatalf("Run returned %v, %d confirms", err, up.Confirms())
			}
			return
		case <-time.After(20 * time.Millisecond):
			clk.Advance(5 * time.Second)
		}
	}
	t.Fatal("the deadline did not end Run")
}

// Back on the old binary after a rollback: report it once, then forget it.
func TestM8Red_U_ReportsRollback(t *testing.T) {
	s := newStub(t)
	up := updfake.New(sigfake.NewSigner().Verifier(), "v0.8.0")
	up.SetPending(&selfupdate.Info{From: "v0.8.0", To: "v0.8.1", At: epoch})
	up.Rollback("crash_loop")
	newNode(t, Options{ControlURL: s.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch), withSelfUpdate(up))
	s.set(1)
	eventually(t, 5*time.Second, "rollback reported", func() bool {
		st, why := s.reported()
		return slices.Equal(st, []string{"failed"}) && strings.Contains(why, "crash_loop")
	})
	eventually(t, 5*time.Second, "outcome forgotten", func() bool { o, _ := up.Outcome(); return o == nil })
}

// ---- F: IPv6 LANs ----

// IPv6 return and site routes are taken like the IPv4 ones.
func TestM8Red_F_TranslateLAN6(t *testing.T) {
	m := v6Map(peer(2, "100.64.0.2", []cc.Rule{{Ports: []int{443}, Source: "acl", SrcLAN: []string{"fd10:a::/64"}}}, none, withIP6))
	m.Peers[0].ReturnRoutes, m.Peers[0].SiteRoutes = []string{"fd10:a::/64"}, []string{"fd10:b::/64"}
	id := tid
	id.Router = true // site routes are for the source router (audit 1.4)
	d, err := translate(m, id, now, firstEP)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.Return, pfx("fd10:a::/64")) || !slices.Equal(d.Site, pfx("fd10:b::/64")) {
		t.Fatalf("return %v site %v", d.Return, d.Site)
	}
	if !slices.Contains(lan6Capabilities(&Options{}, &Deps{}), "lan_src6") {
		t.Fatal("lan_src6 not announced")
	}
}

// A router of an IPv6 LAN forwards IPv6 without being an IPv6 exit node.
func TestM8Red_F_Forward6(t *testing.T) {
	s := newStub(t)
	fw := &fwdfake.Forwarder{}
	o := routerOpts(s.hs.URL)
	o.AdvertiseRoutes, o.AdvertiseExit = pfx("fd10:a::/64"), false
	newNode(t, o).start(fake.New(epoch), withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: &events{}}), withForwarder(fw))
	s.set(1)
	eventually(t, 3*time.Second, "forwarding on", func() bool { on, _, _ := fw.State(); return on })
	if c := fw.Config(); !c.Forward6 || c.IPv6 || c.SNATRoutes != o.snatRoutes() || !slices.Equal(c.Routes, pfx("fd10:a::/64")) {
		t.Fatalf("forwarder %+v, want Forward6 without the IPv6 exit, and the IPv6 route with its SNAT mode", c)
	}
}

// ---- T: 4via6 ----

// A router with a site opens the translator, tells the forwarder and
// closes it when the site goes.
func TestM8Red_T_RouterOpensTranslator(t *testing.T) {
	if !slices.Contains(viaCapabilities(&Options{}, &Deps{}), "via6") {
		t.Error("via6 not announced")
	}
	s := newStub(t)
	fw, op := &fwdfake.Forwarder{}, &viafake.Opener{}
	o := routerOpts(s.hs.URL)
	o.AdvertiseRoutes, o.AdvertiseExit = pfx("192.168.1.0/24"), false
	newNode(t, o).start(fake.New(epoch), withRouterFilter(&routerFilter{Filter: &filterfake.Filter{}, ev: &events{}}), withForwarder(fw), withVia(op.Open))
	s.setVia(1, &cc.NetMapVia{Prefix: via64.String(), Site: 9, Route: via.SitePrefix(via64, 9).String()})
	eventually(t, 3*time.Second, "translator open", func() bool { return len(op.Devices()) == 1 && fw.Via() == via.Ifname })
	c := op.Devices()[0].Config
	if c.Site != 9 || c.Via64 != via64 || c.Mesh64 != netip.MustParsePrefix(v6net) || c.Mesh4 != netip.MustParsePrefix("100.64.0.0/10") || c.MSS != via.MSS {
		t.Fatalf("device %+v", c)
	}
	s.setVia(2, nil)
	eventually(t, 3*time.Second, "translator closed", func() bool { return op.Devices()[0].Closed() && fw.Via() == "" })
}
