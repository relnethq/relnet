package e2e

// M8 harness. On top of the M7 one it
// adds:
//
//   - a release source (releaseSource): a directory with releases signed by
//     a throwaway key (releasesig/fake), read by the control with
//     -update-source dir:...;
//   - newM8: the control of M7 plus Config.UpdateSource and UpdateVerifier;
//   - up8 (m8agent_test.go): a dual-stack agent that can be supervised: a
//     box does what systemd and launch.sh do around relnet up (start it
//     again, count the starts of an unconfirmed binary, roll back);
//   - offices (m8site_test.go): two dual-stack LANs (site-to-site and real
//     source with IPv6) and two LANs with the same 192.168.1.0/24 (4via6,
//     with the production translator).
//
// Gates as in M7: what another stream has not delivered yet skips the
// scenario, naming the block, while m8GatesHard is false.

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/releasesig"
	sigfake "relnet/internal/releasesig/fake"
)

// m8GatesHard: a missing M8 block fails the scenario instead of skipping
// it. The integrator sets it to true once every M8 stream is in.
const m8GatesHard = true

// m8Blocks are the blocks the scenarios name when they are missing.
var m8Blocks = map[string]string{
	"R2": "the control reads, verifies and stores -update-source",
	"R3": "update orders and the rollout",
	"U2": "the agent announces self_update and installs NetMap.update",
	"U3": "confirmation and rollback",
	"K1": "the relay connection moves to the new key (Rekey)",
	"A1": "ACL with IPv6 LANs and @site:N",
	"A2": "policy.Compute with IPv6 LANs and sites",
	"A3": "site_id, via_routes and access/check",
	"F2": "filter: IPv6 site rules and @lan6_keep",
	"F4": "the agent announces lan_src6 and installs IPv6 LAN rules",
	"T2": "the agent announces via6 and opens the translator",
	"T3": "synthetic DNS names of sites",
}

// need8 is the runtime gate of block: ok false means it has not landed.
func (m *m8env) need8(block string, ok bool, format string, args ...any) {
	m.t.Helper()
	if !ok {
		gate8(m.t, block, fmt.Sprintf(format, args...))
	}
}

func gate8(t *testing.T, block, msg string) {
	t.Helper()
	what, ok := m8Blocks[block]
	if !ok {
		t.Fatalf("gate8: unknown block %q", block)
	}
	msg = fmt.Sprintf("M8 block %s (%s): %s", block, what, msg)
	if m8GatesHard {
		t.Fatal(msg)
	}
	t.Skip(msg)
}

// needCap gates on a capability node name must announce.
func (m *m8env) needCap(network, name, capability, block string) {
	m.t.Helper()
	n := m.apiNode(network, name)
	m.need8(block, slices.Contains(n.Capabilities, capability), "%s announces %v, not %s", name, n.Capabilities, capability)
}

// ---- the release source ----

// e2ePlatform is the platform of every agent of the test binary: what the
// fake Applier looks for in a manifest, so it is also what they report.
const e2ePlatform = runtime.GOOS + "/" + runtime.GOARCH

// releaseSource is the directory a control reads releases from.
type releaseSource struct {
	t      *testing.T
	dir    string
	signer *sigfake.Signer
}

func newReleaseSource(t *testing.T) *releaseSource {
	t.Helper()
	return &releaseSource{t: t, dir: t.TempDir(), signer: sigfake.NewSigner()}
}

// spec is the -update-source of this directory.
func (s *releaseSource) spec() string { return "dir:" + s.dir }

// publish signs version with the source's key and leaves it as the current
// release. Its binary is not one: its bytes name the version, and spread
// over several of the control's 256 KiB chunks.
func (s *releaseSource) publish(version string) *sigfake.Release {
	s.t.Helper()
	return s.publishSignedBy(s.signer, version)
}

// publishSignedBy is publish with another key.
func (s *releaseSource) publishSignedBy(k *sigfake.Signer, version string) *sigfake.Release {
	s.t.Helper()
	r := k.Release(version, map[string][]byte{e2ePlatform: fakeBinary(version)})
	for name, b := range r.Files {
		s.write(name, b)
	}
	s.write(releasesig.SigName, r.Sig)
	s.write(releasesig.ManifestName, r.Manifest)
	return r
}

func (s *releaseSource) write(name string, b []byte) {
	s.t.Helper()
	tmp := filepath.Join(s.dir, "."+name)
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		s.t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, name)); err != nil {
		s.t.Fatal(err)
	}
}

func fakeBinary(version string) []byte {
	b := make([]byte, 600<<10)
	for i := range b {
		b[i] = byte(i * 7)
	}
	copy(b, "relnet "+version)
	return b
}

// ---- the control side ----

type m8env struct {
	*m7env
	src   *releaseSource
	via64 netip.Prefix // of network lab, once a map had it (nasAt)
}

// m8Config is what newM8 sets on the control.
type m8Config struct {
	src   *releaseSource // -update-source (nil = none)
	relay bool
}

// newM8 starts the control side of an M8 scenario: one instance that says it
// runs v0.8.0 and trusts src's key.
func newM8(t *testing.T, c m8Config) *m8env {
	t.Helper()
	m := &m8env{m7env: &m7env{m6env: &m6env{m5env: &m5env{m4env: &m4env{}, tt: t}}}, src: c.src}
	m.env = newControlWith(t, func(e *env, cfg *control.Config) {
		cfg.Relay = control.RelayConfig{Enabled: c.relay}
		cfg.Version = "v0.8.0"
		cfg.UpdateCheck = true
		cfg.UpdateCheckClient = noNetwork(t, &m.netCalls)
		if c.src != nil {
			cfg.UpdateSource, cfg.UpdateVerifier = c.src.spec(), c.src.signer.Verifier()
		}
	})
	m.url = m.hs.URL
	return m
}

// waitRelease8 waits until GET /v1/server/release satisfies ok. It moves no
// clock: the control reads its source when it starts (a later release needs
// nextSourceRead).
func (m *m8env) waitRelease8(what string, ok func(*cc.Release) bool) *cc.Release {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		r, err := m.admin.Release(context.Background())
		if ce := apiErr(err); ce != nil && ce.Status == http.StatusNotImplemented {
			m.need8("R2", false, "GET /v1/server/release: %v", err)
		}
		if err != nil {
			m.t.Fatalf("GET /v1/server/release: %v", err)
		}
		if !r.Enabled { // newM8 always has the check on
			m.need8("R2", false, "GET /v1/server/release with -update-source: %+v", r)
		}
		if ok(r) {
			return r
		}
		if time.Now().After(deadline) {
			m.need8("R2", false, "GET /v1/server/release never showed %s: %+v", what, r)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitStored waits until version is the current release, verified and with
// its binaries stored.
func (m *m8env) waitStored(version string) {
	m.t.Helper()
	m.waitRelease8(version+" verified and stored", func(r *cc.Release) bool {
		return r.Verified && r.Cached && r.Manifest != nil && *r.Manifest == version
	})
}

// nextSourceRead moves the domain clock to the next hourly reading. The
// nodes are seen again before anything counts them as gone.
func (m *m8env) nextSourceRead(network string) {
	m.t.Helper()
	m.clk.Advance(time.Hour + time.Minute)
	m.wake(network)
}

// tick moves the domain clock d in steps of 10 s (the rollout's pace),
// with every connected node seen again after each one.
func (m *m8env) tick(network string, d time.Duration) {
	m.t.Helper()
	for ; d > 0; d -= 10 * time.Second {
		m.clk.Advance(min(d, 10*time.Second))
		m.wake(network)
		time.Sleep(20 * time.Millisecond)
	}
}

// update orders name to update ("" = the newest release).
func (m *m8env) update(network, name, version string) {
	m.t.Helper()
	_, err := m.admin.RequestUpdate(context.Background(), network, m.nodeID(network, name), cc.NodeUpdateRequest{Version: version})
	if ce := apiErr(err); ce != nil && ce.Status == http.StatusNotImplemented {
		m.need8("R3", false, "POST …/update: %v", err)
	}
	if err != nil {
		m.t.Fatalf("update %s to %q: %v", name, version, err)
	}
}

// waitUpdate waits until node name's update is in state (and version, unless
// ""), and returns the node. Nothing here moves the clock.
func (m *m8env) waitUpdate(network, name, version, state string) cc.Node {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		n := m.apiNode(network, name)
		if n.Update.State == state && (version == "" || (n.Update.Target != nil && *n.Update.Target == version)) {
			return n
		}
		if time.Now().After(deadline) {
			m.t.Fatalf("%s: update %s, want %s of %s", name, updateText(n), state, version)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// updateText is a node's update for a message.
func updateText(n cc.Node) string {
	str := func(s *string) string {
		if s == nil {
			return "-"
		}
		return *s
	}
	return fmt.Sprintf("%s → %s (error %s; runs %s; blocked %s)", n.Update.State, str(n.Update.Target), str(n.Update.Error),
		str(n.AgentVersion), str(n.UpdateBlocked))
}

// setSite is `relnet routes site name site` (0 = off).
func (m *m8env) setSite(network, name string, site uint32) *cc.Node {
	m.t.Helper()
	n, err := m.trySite(network, name, site)
	if err != nil {
		m.need8("A3", false, "routes site %s %d: %v", name, site, err)
	}
	return n
}

func (m *m8env) trySite(network, name string, site uint32) (*cc.Node, error) {
	v := cc.Some(site)
	if site == 0 {
		v = cc.Null[uint32]()
	}
	return m.admin.PutNodeRoutes(context.Background(), network, m.nodeID(network, name), cc.NodeRoutesUpdate{SiteID: v})
}

// putACL8 is putACL that turns a refusal into the gate of A1.
func (m *m8env) putACL8(network string, doc any) {
	m.t.Helper()
	if _, err := m.admin.PutACL(context.Background(), network, aclJSON2(m.t, doc), 0); err != nil {
		m.need8("A1", false, "PUT acl: %v", err)
	}
}

// waitMap waits until n's map satisfies ok; if not, block is missing.
func (m *m8env) waitMap(n *m8node, block, what string, ok func(*cc.NetMap) bool) *cc.NetMap {
	m.t.Helper()
	deadline := time.Now().Add(convergeTimeout)
	for {
		nm := m.netmap(n.m5node)
		if ok(nm) {
			return nm
		}
		if time.Now().After(deadline) {
			m.need8(block, false, "%s's map never had %s: %s", n.name, what, aclJSON2(m.t, nm))
		}
		time.Sleep(50 * time.Millisecond)
	}
}
