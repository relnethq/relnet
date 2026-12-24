package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"relnet/internal/buildinfo"
	"relnet/internal/clock"
	cc "relnet/internal/controlclient"
	"relnet/internal/filter"
	"relnet/internal/fwd"
	"relnet/internal/pathbind"
	"relnet/internal/pathsel"
	"relnet/internal/wg"
)

// Frozen signatures of the M4 glue files (streams change
// bodies, never these): dns_glue.go (D), keyrot_glue.go (K), sso_glue.go (S).
var (
	_ func(*agent, context.Context) error                     = (*agent).dnsStart
	_ func(*agent, *cc.NetMap)                                = (*agent).dnsOnMap
	_ func(*agent)                                            = (*agent).dnsStop
	_ func(*agent) *StatusDNS                                 = (*agent).dnsStatus
	_ func(*agent, context.Context, *cc.NetMap)               = (*agent).keyRotOnMap
	_ func(*agent, context.Context) error                     = (*agent).keyRotResume
	_ func(*agent) *StatusKey                                 = (*agent).keyStatus
	_ func(*agent, context.Context) (*State, *cc.Node, error) = (*agent).interactiveLogin
	_ func(*agent, context.Context) error                     = (*agent).reauth
	_ func(*agent, string, string) error                      = (*agent).setNodeKey
)

// Frozen signatures of the M5 glue files: router_glue.go (F:
// this node as subnet router / exit node) and routes_glue.go (C: using the
// routes and exit nodes of others).
var (
	_ func(*agent, context.Context) error = (*agent).routerStart
	_ func(*agent, *cc.NetMap)            = (*agent).routerOnMap
	_ func(*agent)                        = (*agent).routerStop
	_ func(*agent, *cc.NetMap)            = (*agent).routesOnMap
	_ func(*agent) *StatusRoutes          = (*agent).routesStatus
	_ func(*agent) []string               = (*agent).advertisedRoutes
)

// Frozen signatures of the M6 glue files: ipv6_glue.go (V),
// router_glue.go (F: lanIngressOnMap; the OS forwarder in router_linux.go
// F, router_darwin.go X), dns_glue.go (D), rebind_glue.go (X).
var (
	_ func(*agent, *cc.NetMap)                                   = (*agent).ipv6OnMap
	_ func(*agent, *cc.NetMap)                                   = (*agent).lanIngressOnMap
	_ func(*agent, *cc.NetMap)                                   = (*agent).dnsForwardOnMap
	_ func(*agent, context.Context)                              = (*agent).rebindStart
	_ func(*agent, context.Context, *cc.NetMap) *pathbind.Config = (*agent).exitTraversal
	_ func() (fwd.Forwarder, error)                              = osForwarder
)

// Frozen signatures of the M7 glue files: return_glue.go
// (F: return routes of a destination of real-source flows) and
// router_glue.go (F: siteOnMap, site-to-site rules and routes of a router).
var (
	_ func(*agent, *cc.NetMap) = (*agent).returnRoutesOnMap
	_ func(*agent, *cc.NetMap) = (*agent).siteOnMap
)

// Frozen signatures of the M8 glue files (docs/PROTOCOL-M8.md):
// update_glue.go (U: self-update), via_glue.go (T: a router with a site) and
// lan6_glue.go (F: what this machine can do with IPv6 LANs).
var (
	_ func(*agent, context.Context)          = (*agent).updateStart
	_ func(*agent, *cc.NetMap)               = (*agent).updateOnMap
	_ func(*agent) *StatusUpdate             = (*agent).updateStatus
	_ func(*agent, context.Context)          = (*agent).updateStop
	_ func(*agent, *cc.NetMap, netip.Prefix) = (*agent).viaOnMap
	_ func(*agent)                           = (*agent).viaStop
	_ func(*agent) *StatusVia                = (*agent).viaStatus
	_ func(*Options, *Deps) []string         = updateCapabilities
	_ func(*Options, *Deps) []string         = lan6Capabilities
	_ func(*Options, *Deps) []string         = viaCapabilities
)

// ErrUpdated is returned by Run when this process must be started again by
// its supervisor with another binary (M8): an update was swapped in, or one
// that never became healthy has to be taken back. The dataplane is down; the
// node and its state stay, ephemeral or not. `relnet up` exits with
// ExitUpdated.
var ErrUpdated = errors.New("restarting with another relnet binary")

// ErrKicked is returned by Run when the control server no longer knows this
// node (401): the dataplane has been torn down and the local state removed.
// `relnet up` exits with ExitKicked.
var ErrKicked = errors.New("the control server removed this node")

// ErrKeyReused is returned by Run when the control server reports that this
// node's key was retired by a rotation and used again (401 key_reused): the
// key may have been stolen, or this machine may be the victim of a thief
// that rotated first. The dataplane is torn down but the state is kept for
// an admin to look at (PROTOCOL-M4 "Rotation", Q10).
var ErrKeyReused = errors.New("the control server reports this node's key as retired and reused")

const (
	pollWait       = 30 * time.Second // netmap long-poll
	pollSlack      = 15 * time.Second // HTTP deadline beyond pollWait (real time)
	backoffMin     = time.Second
	backoffMax     = 30 * time.Second
	tickEvery      = 5 * time.Second   // endpoint rotation check + retry of failed applies
	handshakeFresh = 180 * time.Second // wireguard-go RejectAfterTime: older = no session
	teardownTime   = 10 * time.Second
)

// CheckControlURL refuses anything but https://, or http:// to a loopback
// host, unless insecure (P18): the node key travels on every request.
func CheckControlURL(raw string, insecure bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return fmt.Errorf("control URL %q must look like https://host[:port]", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if insecure || isLoopback(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("refusing plain http:// to non-loopback %s (node keys would travel in clear); use https:// or -insecure", u.Host)
	default:
		return fmt.Errorf("control URL %q must be https:// (or http:// with -insecure)", raw)
	}
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// Run brings the node up and keeps it converged until ctx is done. On
// cancellation it tears the dataplane down and, if the node is ephemeral
// (decided by its auth key, P16), deletes it and its local state. It
// returns nil after a clean shutdown and ErrKicked if the control server
// removed the node.
func Run(ctx context.Context, o Options, d Deps) (err error) {
	if d.Client == nil || d.NewDataplane == nil {
		return errors.New("agent: Deps.Client and Deps.NewDataplane are required")
	}
	if err := CheckControlURL(o.ControlURL, o.Insecure); err != nil {
		return err
	}
	if o.ListenPort == 0 {
		o.ListenPort = DefaultListenPort
	}
	if o.ListenPort < 1 || o.ListenPort > 65535 {
		return fmt.Errorf("listen port %d out of range", o.ListenPort)
	}
	for _, e := range o.Endpoints {
		if _, err := netip.ParseAddrPort(e); err != nil {
			return fmt.Errorf("endpoint %q must be ip:port", e)
		}
	}
	dir, err := StateDir(o)
	if err != nil {
		return err
	}
	// M8: a.restart(ErrUpdated) ends Run from anywhere, login included.
	ctx, restart := context.WithCancelCause(ctx)
	defer func() {
		if errors.Is(context.Cause(ctx), ErrUpdated) && !errors.Is(err, ErrKicked) && !errors.Is(err, ErrKeyReused) {
			err = ErrUpdated
		}
		restart(nil)
	}()
	a := &agent{
		o:      o,
		d:      d,
		ctx:    ctx,
		dir:    dir,
		client: d.Client,
		clk:    d.Clock,
		logf:   d.Logf,
		eps:    map[[32]byte]*epState{},
		wake:   make(chan struct{}, 1),

		restart: restart,
	}
	if a.clk == nil {
		a.clk = clock.Real()
	}
	if a.logf == nil {
		a.logf = log.Printf
	}
	if a.client.BaseURL == "" {
		a.client.BaseURL = strings.TrimSuffix(o.ControlURL, "/")
	}
	// M5: with an exit node the default route goes through the mesh; the
	// control API and the relay (same client) must not.
	a.ctrl = newCtrlAddrs(o.ControlURL, d.Bypass)
	if d.Bypass != nil {
		a.client.HTTP = bypassHTTP(a.client.HTTP, d.Bypass, a.ctrl)
	}

	// One agent per state directory; status.json carries our pid.
	if st, running, err := ReadStatus(dir); err == nil && running {
		return fmt.Errorf("an agent is already running on %s (pid %d)", dir, st.PID)
	}
	a.status = Status{PID: os.Getpid(), Phase: "starting", Peers: []StatusPeer{}, UpdatedAt: a.clk.Now()}
	if err := writeStatus(dir, &a.status); err != nil {
		return fmt.Errorf("state dir: %w", err)
	}
	defer os.Remove(filepath.Join(dir, statusFile))

	// M8: before anything that may hang, so an update that does not become
	// healthy is noticed even if the control server cannot be reached.
	a.updateStart(ctx)
	defer a.updateStop(context.WithoutCancel(ctx))

	if err := a.login(ctx); err != nil {
		if errors.Is(err, ErrKicked) {
			a.forget()
		}
		if errors.Is(err, ErrKeyReused) {
			a.logf("relnet: %v; the local state is kept for an admin to check (relnet nodes get)", err)
		}
		return err
	}
	// The first map says whether there is a relay: NAT traversal is set up
	// with the dataplane or not at all.
	first, err := a.firstMap(ctx)
	if err != nil {
		if errors.Is(err, ErrKicked) {
			a.forget()
		}
		if errors.Is(err, ErrKeyReused) {
			a.logf("relnet: %v; the local state is kept for an admin to check (relnet nodes get)", err)
		}
		return err
	}
	self := netip.PrefixFrom(a.id.IP, 32)
	trav := a.traversalConfig(ctx, first)
	// M6: the first map's IPv6 too (a netstack has to know it at creation;
	// the OS dataplanes get it from ipv6OnMap through netcfg.SetAddr6).
	dp, err := d.NewDataplane(ctx, DataplaneConfig{Self: self, Self6: firstSelf6(first, a.id.IP), MTU: DefaultMTU, Traversal: trav})
	if err != nil {
		return fmt.Errorf("dataplane: %w", err)
	}
	a.dp = dp
	if dp.Paths == nil {
		a.trav = nil // kernel WireGuard (or no Bind): direct only, probe key never published
		if first != nil && len(first.Relays) > 0 && (trav != nil || o.Backend == wg.BackendKernel) {
			a.logf("relnet: no NAT traversal on this dataplane (kernel WireGuard): the network's relay and STUN are not used and peers behind NAT may be unreachable (use -backend userspace)")
		}
	}
	if err := dp.Net.Up(ctx, dp.Ifname, self, DefaultMTU); err != nil {
		a.teardown()
		return fmt.Errorf("configure %s: %w", dp.Ifname, err)
	}
	a.logf("relnet: node %s (%s) is %s on %s", a.st.NodeID, a.st.Name, a.id.IP, dp.Ifname)
	// M4: the resolver binds the mesh IP, which exists only now. DNS is an
	// extra: if it cannot start the node still runs.
	if err := a.dnsStart(ctx); err != nil {
		a.logf("relnet: internal DNS off: %v", err)
	}
	// M5: subnet router / exit node (F). Its own forward chain goes in
	// before forwarding is turned on; failing here stops the agent (never
	// forward unfiltered).
	if err := a.routerStart(ctx); err != nil {
		a.teardown()
		return fmt.Errorf("subnet router: %w", err)
	}
	a.publish()
	a.rebindStart(ctx) // M6, stream X: network changes → Bind.Rebind

	tctx, stopTrav := context.WithCancel(ctx)
	var travWG sync.WaitGroup
	if a.trav != nil {
		travWG.Go(func() { a.runTraversal(tctx) })
	}
	err = a.loop(ctx, first)
	stopTrav()
	travWG.Wait()
	a.teardown()
	switch {
	case errors.Is(err, ErrKicked):
		a.logf("relnet: the control server removed this node; interface %s is down", dp.Ifname)
		a.forget()
		return ErrKicked
	case errors.Is(err, ErrKeyReused):
		a.logf("relnet: %v; interface %s is down and the local state is kept for an admin to check", err, dp.Ifname)
		return ErrKeyReused
	case err != nil:
		return err
	case errors.Is(context.Cause(ctx), ErrUpdated):
		return ErrUpdated // M8: the node stays, even an ephemeral one
	}
	if a.st.Ephemeral {
		lctx, cancel := context.WithTimeout(context.Background(), teardownTime)
		if err := a.client.Leave(lctx); err != nil && !isStatus(err, http.StatusUnauthorized) {
			a.logf("relnet: leaving the network: %v", err)
		}
		cancel()
		a.forget()
	}
	return nil
}

type agent struct {
	o      Options
	d      Deps
	ctx    context.Context // Run's; for M4 hooks called from the loop (keyRotOnMap)
	dir    string
	human  bool // M4: a person's SSO machine (State.Owner set at login)
	client *cc.Client
	clk    clock.Clock
	logf   func(string, ...any)

	st *State
	id identity
	dp *Dataplane

	m    *cc.NetMap // last valid map
	eps  map[[32]byte]*epState
	wake chan struct{}

	// local expiry timer (B2): fires at the next instant the map changes
	// on its own, so expiries apply even if the control server is gone
	expAt   *time.Time
	expStop func() bool

	status Status // last written status.json

	trav      *traversal          // nil = no NAT traversal (Dataplane.Paths is nil)
	bindPeers []pathbind.PeerInfo // last SetPeers given to Dataplane.Paths
	managed   map[[32]byte]bool   // peers at a virtual endpoint (with probe key)
	unreach   map[[32]byte]*unreachable

	// last state pushed to each layer (nil = never pushed)
	rules  []filter.Rule
	cfg    *wg.Config
	routes []netip.Prefix
	routed bool

	// M4
	dns      atomic.Pointer[dnsRun] // running resolver (dns_glue.go); nil = DNS off
	krs      krState                // key rotation (keyrot_glue.go)
	reauthMu sync.Mutex             // one SSO reauthentication at a time (sso_glue.go)

	// M5
	router routerState // subnet router / exit node (router_glue.go, F)
	rts    routesState // accepted routes and exit node in use (routes_glue.go, C)
	ip6    v6State     // M6: IPv6 address, filter self and exit (ipv6_glue.go, V)
	// M6: whether the exit offers ::/0 automatically (0 = undecided, 1 =
	// yes, 2 = no; router_glue.go autoExit6).
	exit6Auto atomic.Int32
	ctrl      *ctrlAddrs // the control server's addresses (bypass.go)

	// M8
	restart context.CancelCauseFunc // a.restart(ErrUpdated): end Run, exit 75
	upd     updateState             // self-update (update_glue.go, U)
	via     viaState                // this router's translator (via_glue.go, T)
	via6    netip.Prefix            // filter.Self.Via the filter has (reconcile)
}

// capabilities are what this agent announces: Capabilities plus what its
// options and machine allow (M8). Fixed for the life of the process.
func (a *agent) capabilities() []string {
	return slices.Concat(Capabilities, updateCapabilities(&a.o, &a.d), lan6Capabilities(&a.o, &a.d), viaCapabilities(&a.o, &a.d))
}

// epState is the endpoint rotation of one peer.
type epState struct {
	cands []netip.AddrPort
	idx   int
	since time.Time // when cands[idx] was chosen
	seen  bool
}

// login loads the state or registers, and announces listen port and
// endpoints. Network errors are retried with backoff; API errors are not.
func (a *agent) login(ctx context.Context) error {
	st, err := LoadState(a.dir)
	if err != nil {
		return err
	}
	if st != nil && strings.TrimSuffix(st.ControlURL, "/") != strings.TrimSuffix(a.o.ControlURL, "/") {
		return fmt.Errorf("state in %s belongs to control server %s; use another -state-dir", a.dir, st.ControlURL)
	}
	endpoints := slices.Clone(a.o.Endpoints)
	if endpoints == nil {
		endpoints = []string{}
	}
	var node *cc.Node
	if st == nil && a.o.AuthKey == "" && a.o.Login {
		// M4: enroll through SSO (relnet up -login).
		st, node, err = a.interactiveLogin(ctx)
		if err != nil {
			return fmt.Errorf("sign in: %w", err)
		}
		// M5: the interactive register carries no capabilities (its body
		// is M4's): announce them, and the routes, right away, or the
		// control keeps sending this machine M4 maps (no routes, no exit).
		err = a.retry(ctx, "update self", func() (err error) {
			inv := a.inventory()
			n, err := a.client.PatchSelf(ctx, inv.patch(cc.SelfUpdate{Capabilities: a.capabilities(), AdvertisedRoutes: a.advertisedRoutes()}))
			if olderControl(err) { // M7 agent, M6 control: without the inventory
				inv = inventory{}
				n, err = a.client.PatchSelf(ctx, cc.SelfUpdate{Capabilities: a.capabilities(), AdvertisedRoutes: a.advertisedRoutes()})
			}
			if isStatus(err, http.StatusUnprocessableEntity) && a.dropAutoExit6() { // M6 agent, M5.1 control
				n, err = a.client.PatchSelf(ctx, inv.patch(cc.SelfUpdate{Capabilities: a.capabilities(), AdvertisedRoutes: a.advertisedRoutes()}))
			}
			if olderControl(err) { // M5 agent, M4 control (Q31)
				return nil
			}
			if err == nil {
				node = n
			}
			return err
		})
		if err != nil {
			return fmt.Errorf("update self: %w", err)
		}
	} else if st == nil {
		if a.o.AuthKey == "" {
			return fmt.Errorf("no node state in %s: an auth key is needed (RELNET_AUTH_KEY or -authkey-file), or sign in with -login", a.dir)
		}
		priv, err := newPrivateKey()
		if err != nil {
			return err
		}
		a.client.SetToken(a.o.AuthKey)
		var resp *cc.RegisterResponse
		err = a.retry(ctx, "register", func() (err error) {
			req := cc.RegisterRequest{
				PublicKey:        base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
				Name:             a.o.Name,
				ListenPort:       a.o.ListenPort,
				Endpoints:        a.o.Endpoints,
				Capabilities:     a.capabilities(),
				AdvertisedRoutes: a.advertisedRoutes(),
			}
			inv := a.inventory()
			req.AgentVersion, req.OS, req.SNATRoutes = inv.version, inv.os, inv.snatRoutes
			resp, err = a.client.Register(ctx, req)
			if olderControl(err) { // M7 agent, M6 control: without the inventory
				req.AgentVersion, req.OS, req.SNATRoutes = "", "", nil
				resp, err = a.client.Register(ctx, req)
			}
			if isStatus(err, http.StatusUnprocessableEntity) && a.dropAutoExit6() { // M6 agent, M5.1 control
				req.AdvertisedRoutes = a.advertisedRoutes()
				resp, err = a.client.Register(ctx, req)
			}
			if olderControl(err) { // M5 agent, M4 control (Q31)
				req.Capabilities, req.AdvertisedRoutes = nil, nil
				resp, err = a.client.Register(ctx, req)
			}
			return err
		})
		if err != nil {
			return fmt.Errorf("register: %w", err)
		}
		a.client.SetToken(resp.NodeKey)
		node = &resp.Node
		st = &State{
			ControlURL: a.o.ControlURL,
			PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
			NodeKey:    resp.NodeKey,
			NodeID:     node.ID,
		}
		st.update(node)
		if err := SaveState(a.dir, st); err != nil {
			// Without the state the node is unusable: do not leave it behind.
			lctx, cancel := context.WithTimeout(context.Background(), teardownTime)
			_ = a.client.Leave(lctx)
			cancel()
			return fmt.Errorf("save state: %w", err)
		}
		a.logf("relnet: registered as %s (%s)", node.ID, node.Name)
	} else {
		a.client.SetToken(st.NodeKey)
		a.st = st
		// Before any call: a person's machine whose key expired while it
		// was off signs in again (keyExpired) instead of waiting for renew.
		a.human = st.Owner != ""
		// M4: finish a rotation a crash interrupted (NextPrivateKey).
		if st.NextPrivateKey != "" {
			if err := a.keyRotResume(ctx); err != nil {
				return err
			}
		}
		port := a.o.ListenPort
		err := a.retry(ctx, "update self", func() (err error) {
			inv := a.inventory()
			node, err = a.client.PatchSelf(ctx, inv.patch(cc.SelfUpdate{ListenPort: &port, Endpoints: endpoints,
				Capabilities: a.capabilities(), AdvertisedRoutes: a.advertisedRoutes()}))
			if olderControl(err) { // M7 agent, M6 control: without the inventory
				inv = inventory{}
				node, err = a.client.PatchSelf(ctx, cc.SelfUpdate{ListenPort: &port, Endpoints: endpoints,
					Capabilities: a.capabilities(), AdvertisedRoutes: a.advertisedRoutes()})
			}
			if isStatus(err, http.StatusUnprocessableEntity) && a.dropAutoExit6() { // M6 agent, M5.1 control
				node, err = a.client.PatchSelf(ctx, inv.patch(cc.SelfUpdate{ListenPort: &port, Endpoints: endpoints,
					Capabilities: a.capabilities(), AdvertisedRoutes: a.advertisedRoutes()}))
			}
			if olderControl(err) { // M5 agent, M4 control (Q31)
				node, err = a.client.PatchSelf(ctx, cc.SelfUpdate{ListenPort: &port, Endpoints: endpoints})
			}
			return err
		})
		if isCode(err, codeKeyReused) {
			return ErrKeyReused
		}
		if isStatus(err, http.StatusUnauthorized) {
			return ErrKicked
		}
		if err != nil {
			return fmt.Errorf("update self: %w", err)
		}
		if node.ID != st.NodeID {
			return fmt.Errorf("control server answered as node %s, state is %s", node.ID, st.NodeID)
		}
		if node.ProbeKey != nil || len(node.DiscoveredEndpoints) > 0 {
			// Left by a previous run: that probe key died with it. A new
			// one is published once the dataplane runs on a pathbind.Bind.
			err := a.retry(ctx, "update self", func() error {
				_, err := a.client.Do(ctx, "PATCH", "/v1/self",
					map[string]any{"probe_key": nil, "discovered_endpoints": []string{}}, nil, nil)
				return err
			})
			if err != nil && !isStatus(err, http.StatusTooManyRequests) {
				return fmt.Errorf("update self: %w", err)
			}
		}
		if st.update(node) {
			if err := SaveState(a.dir, st); err != nil {
				return fmt.Errorf("save state: %w", err)
			}
		}
	}
	a.st = st
	a.human = st.Owner != ""
	priv, err := st.privateKey()
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(node.IP)
	if err != nil || !ip.Is4() {
		return fmt.Errorf("control server gave an invalid ip %q", node.IP)
	}
	copy(a.id.PrivateKey[:], priv.Bytes())
	copy(a.id.PublicKey[:], priv.PublicKey().Bytes())
	a.id.NodeID, a.id.IP, a.id.ListenPort = st.NodeID, ip, a.o.ListenPort
	a.id.AcceptRoutes = a.o.AcceptRoutes       // M5
	a.id.Router = len(a.o.AdvertiseRoutes) > 0 // audit 1.4: may take site_routes
	return nil
}

// setNodeKey is the one place the agent's credential changes after
// registration (M4 key rotation and reauth, streams K and S): it saves the
// state with the new node key rln and private key priv (base64; "" keeps
// the current one), clears NextPrivateKey, and switches the client to rln
// for every later request, the relay included (H15). Call it from the loop
// goroutine; the caller then reconciles so WireGuard gets the new key.
func (a *agent) setNodeKey(rln, priv string) error {
	st := *a.st
	st.NodeKey, st.NextPrivateKey = rln, ""
	if priv != "" {
		st.PrivateKey = priv
	}
	k, err := st.privateKey()
	if err != nil {
		return err
	}
	if err := SaveState(a.dir, &st); err != nil {
		return fmt.Errorf("save state: %w", err)
	}
	*a.st = st
	a.client.SetToken(rln)
	copy(a.id.PrivateKey[:], k.Bytes())
	copy(a.id.PublicKey[:], k.PublicKey().Bytes())
	return nil
}

// Problem codes the agent reacts to (M4).
const (
	codeKeyReused  = "key_reused"
	codeKeyExpired = "key_expired"
)

// olderControl: a control from before M5 refused the M5 fields of register
// or PATCH /v1/self (400 invalid_request, unknown field). The agent then
// works without routes (Q31: only what is new fails).
// inventory is what an M7 agent reports in register and its first PATCH
// /v1/self (PROTOCOL-M7 "Inventario"): agent_version, os and, as subnet
// router, snat_routes (nil otherwise). The zero value reports nothing (an
// M6 control refuses the fields: olderControl).
type inventory struct {
	version, os string
	snatRoutes  *bool
}

// inventory is this agent's report: buildinfo.Version, Deps.SysInfo (nil
// = sysInfo) and the effective snat mode when it advertises subnet routes.
func (a *agent) inventory() inventory {
	si := a.d.SysInfo
	if si == nil {
		si = sysInfo
	}
	inv := inventory{version: buildinfo.Version(), os: si()}
	if len(a.o.AdvertiseRoutes) > 0 {
		snat := a.o.snatRoutes()
		inv.snatRoutes = &snat
	}
	return inv
}

// patch is u with the inventory's fields.
func (inv inventory) patch(u cc.SelfUpdate) cc.SelfUpdate {
	u.AgentVersion, u.OS, u.SNATRoutes = inv.version, inv.os, inv.snatRoutes
	return u
}

func olderControl(err error) bool {
	return isCode(err, "invalid_request") && strings.Contains(err.Error(), "unknown field")
}

func isCode(err error, code string) bool {
	var ce *cc.Error
	return errors.As(err, &ce) && ce.Code == code
}

// kickedBy reports whether err, answered to a request signed with token,
// means the node is gone (ErrKicked): a 401 other than key_reused, for the
// node key still in force. A 401 for a key a rotation already replaced is
// not a kick: the caller retries with the current one (PROTOCOL-M4
// "Rotation", step 4).
func (a *agent) kickedBy(err error, token string) bool {
	return isStatus(err, http.StatusUnauthorized) && !isCode(err, codeKeyReused) && token == a.client.CurrentToken()
}

// keyExpired handles 403 key_expired (PROTOCOL-M4 "Key expiry"): the state
// is never deleted. A person's SSO machine signs in again (a.reauth); a
// machine waits with backoff for an admin to renew it, then the caller
// retries.
func (a *agent) keyExpired(ctx context.Context, b *backoff) error {
	if a.human {
		return a.reauth(ctx)
	}
	wait := max(b.next(), keyExpiredMinWait)
	a.logf("relnet: this node's key expired: waiting for an admin to renew it (relnet nodes renew; retrying in %s)", wait.Round(time.Second))
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-a.clk.After(wait):
		return nil
	}
}

// keyExpiredMinWait is the least time between two checks of an expired key.
const keyExpiredMinWait = 30 * time.Second

// update copies the node's public facts into s and reports whether any changed.
func (s *State) update(n *cc.Node) bool {
	old := *s
	s.NetworkID, s.Name, s.IP, s.Ephemeral = n.NetworkID, n.Name, n.IP, n.Ephemeral
	return old != *s
}

// forget removes the local state of a node that no longer exists.
func (a *agent) forget() {
	if err := RemoveState(a.dir); err != nil {
		a.logf("relnet: removing state: %v", err)
	}
}

// retry runs f until it succeeds, ctx ends, or it fails with an API error or
// a request that could not be built (only network errors and 5xx are retried).
// M4: 403 key_expired waits (a.keyExpired) and retries.
func (a *agent) retry(ctx context.Context, what string, f func() error) error {
	var b backoff
	for {
		err := f()
		if isCode(err, codeKeyExpired) {
			if err := a.keyExpired(ctx, &b); err != nil {
				return err
			}
			continue
		}
		var ce *cc.Error
		var re *cc.RequestError
		if err == nil || (errors.As(err, &ce) && ce.Status < 500) || errors.As(err, &re) || ctx.Err() != nil {
			return err
		}
		wait := b.next()
		a.logf("relnet: %s: %v (retrying in %s)", what, err, wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-a.clk.After(wait):
		}
	}
}

func isStatus(err error, status int) bool {
	var ce *cc.Error
	return errors.As(err, &ce) && ce.Status == status
}

// backoff is exponential with jitter: each wait is uniformly in [d/2, d].
type backoff struct{ d time.Duration }

func (b *backoff) next() time.Duration {
	if b.d == 0 {
		b.d = backoffMin
	} else {
		b.d = min(2*b.d, backoffMax)
	}
	return b.d/2 + rand.N(b.d/2+1)
}

func (a *agent) poke() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// loop applies first (the map fetched at start, if any) and then maps as
// they arrive, and reacts to local timers until ctx is done (nil) or the
// node is removed (ErrKicked).
func (a *agent) loop(ctx context.Context, first *cc.NetMap) error {
	since := int64(-1)
	if first != nil {
		since = first.Version
	}
	pctx, cancel := context.WithCancel(ctx)
	maps := make(chan *cc.NetMap)
	kicked := make(chan error, 1) // ErrKicked, ErrKeyReused or a failed reauth
	var pollers sync.WaitGroup
	pollers.Go(func() { a.poll(pctx, since, maps, kicked) })
	stopTick := a.tick()
	defer func() {
		stopTick()
		a.armExpiry(nil)
		cancel()
		pollers.Wait()
	}()
	if first != nil {
		a.onMap(first)
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-kicked:
			return err
		case m := <-maps:
			a.onMap(m)
		case <-a.wake:
			a.rotate()
			a.warnUnreachable()
			a.reaffirm()
			a.reconcile()
			a.publish()
		}
	}
}

// tick pokes the loop every tickEvery (clock time) until stopped.
func (a *agent) tick() (stop func()) {
	var (
		mu      sync.Mutex
		stopped bool
		cancel  func() bool
		fire    func()
	)
	fire = func() {
		a.poke()
		mu.Lock()
		defer mu.Unlock()
		if !stopped {
			cancel = a.clk.AfterFunc(tickEvery, fire)
		}
	}
	mu.Lock()
	cancel = a.clk.AfterFunc(tickEvery, fire)
	mu.Unlock()
	return func() {
		mu.Lock()
		defer mu.Unlock()
		stopped = true
		cancel()
	}
}

// poll long-polls the netmap after version since (-1 = none yet) and hands
// every new version to the loop.
func (a *agent) poll(ctx context.Context, since int64, maps chan<- *cc.NetMap, kicked chan<- error) {
	var b backoff
	for {
		rctx, cancel := context.WithTimeout(ctx, pollWait+pollSlack)
		token := a.client.CurrentToken()
		m, err := a.client.NetMap(rctx, since, pollWait)
		cancel()
		if ctx.Err() != nil {
			return
		}
		switch {
		case isCode(err, codeKeyReused):
			kicked <- ErrKeyReused
			return
		case a.kickedBy(err, token):
			kicked <- ErrKicked
			return
		case isStatus(err, http.StatusUnauthorized):
			continue // signed with a key a rotation replaced: retry with the current one
		case isCode(err, codeKeyExpired):
			if err := a.keyExpired(ctx, &b); err != nil {
				if ctx.Err() != nil {
					return
				}
				// Reauthentication cannot succeed (refused for good): stop
				// the agent, keeping its state, rather than sit without maps.
				a.logf("relnet: this node's key expired and it cannot sign in again: %v", err)
				kicked <- fmt.Errorf("key expired: %w", err)
				return
			}
			continue
		}
		if err != nil {
			wait := b.next()
			a.logf("relnet: netmap: %v (retrying in %s)", redactErr(err), wait.Round(time.Millisecond))
			select {
			case <-ctx.Done():
				return
			case <-a.clk.After(wait):
			}
			continue
		}
		b = backoff{}
		if m == nil {
			continue // not modified
		}
		since = m.Version
		select {
		case maps <- m:
		case <-ctx.Done():
			return
		}
	}
}

// firstMap fetches the current map once, without waiting (nil if the server
// has none to give). Network errors are retried; 401 is ErrKicked.
func (a *agent) firstMap(ctx context.Context) (*cc.NetMap, error) {
	var m *cc.NetMap
	err := a.retry(ctx, "netmap", func() (err error) {
		rctx, cancel := context.WithTimeout(ctx, pollSlack)
		defer cancel()
		m, err = a.client.NetMap(rctx, -1, 0)
		return err
	})
	if isCode(err, codeKeyReused) {
		return nil, ErrKeyReused
	}
	if isStatus(err, http.StatusUnauthorized) {
		return nil, ErrKicked
	}
	if err != nil {
		return nil, fmt.Errorf("netmap: %w", err)
	}
	return m, nil
}

// redactErr drops URL details a transport error may carry; the node key is
// only ever in a header, but keep logs short and predictable.
func redactErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		var ne net.Error
		if errors.As(ue.Err, &ne) && ne.Timeout() {
			return errors.New("timeout")
		}
		return ue.Err
	}
	return err
}

// onMap validates a new map; an invalid one is rejected whole and the
// previous one stays in force.
func (a *agent) onMap(m *cc.NetMap) {
	if _, err := translate(m, a.id, a.clk.Now(), func([32]byte, []netip.AddrPort) netip.AddrPort { return netip.AddrPort{} }); err != nil {
		a.logf("relnet: rejected netmap version %d: %v", m.Version, err)
		a.keyRotSeenCommitted(m) // M4: a rotation whose answer was lost
		return
	}
	prev := a.m
	a.m = m
	a.logf("relnet: netmap version %d: %d peers (policy %s)", m.Version, len(m.Peers), m.Policy)
	logDisabled(a.logf, prev, m) // M5.1
	a.relaysChanged(m.Relays)
	a.routesPrime() // M5, stream C: what the first reconcile must avoid
	a.reconcile()
	a.dnsOnMap(m)           // M4, stream D
	a.keyRotOnMap(a.ctx, m) // M4, stream K
	a.routerOnMap(m)        // M5, stream F
	a.routesOnMap(m)        // M5, stream C
	a.ipv6OnMap(m)          // M6, stream V
	a.lanIngressOnMap(m)    // M6, stream F
	a.dnsForwardOnMap(m)    // M6, stream D
	a.returnRoutesOnMap(m)  // M7, stream F
	a.siteOnMap(m)          // M7, stream F
	a.viaOnMap(m, a.via6)   // M8, stream T
	a.updateOnMap(m)        // M8, stream U: last, the map is applied
}

// reconcile converges the dataplane to the current map, fail closed:
// filter first (if it fails nothing else changes), then WireGuard, then
// routes. Each layer is only touched when its input changed.
func (a *agent) reconcile() {
	if a.m == nil {
		return
	}
	for _, s := range a.eps {
		s.seen = false
	}
	// With NAT traversal, probe-capable peers live at their virtual
	// endpoint (the Bind picks the path); the rest rotate as in M2.
	managed := map[[32]byte]bool{}
	if a.trav != nil {
		for _, p := range a.m.Peers {
			if k, err := parseKey(p.PublicKey); err == nil && probeKeyOf(p) != nil {
				managed[k] = true
			}
		}
	}
	pick := func(k [32]byte, c []netip.AddrPort) netip.AddrPort {
		if managed[k] {
			return netip.AddrPort{}
		}
		return a.pick(k, c)
	}
	want, err := translate(a.m, a.id, a.clk.Now(), pick)
	if err != nil { // cannot happen: a.m was validated
		a.logf("relnet: %v", err)
		return
	}
	for k, s := range a.eps {
		if !s.seen {
			delete(a.eps, k)
		}
	}
	a.managed = managed
	if a.trav != nil {
		if a.bindPeers == nil || !reflect.DeepEqual(want.Paths, a.bindPeers) {
			a.dp.Paths.SetPeers(want.Paths)
			a.bindPeers = want.Paths
			if a.bindPeers == nil {
				a.bindPeers = []pathbind.PeerInfo{}
			}
		}
		for i, p := range want.Config.Peers {
			if managed[p.PublicKey] {
				want.Config.Peers[i].Endpoint = a.dp.Paths.VirtualEndpoint(p.PublicKey)
			}
		}
	}
	a.armExpiry(want.Next)
	self := a.id.IP
	// M6: a dual-stack filter gets the IPv6 self with the rules in one call
	// (Set would forget it until ipv6OnMap, dropping IPv6 in between).
	ds, dual := a.dp.Filter.(filter.DualStack)
	st6 := a.v6()
	if a.rules == nil || !reflect.DeepEqual(want.Rules, a.rules) || (dual && (want.Self6.Addr() != st6.filter6 || want.Via != a.via6)) {
		var err error
		if dual && (want.Self6.IsValid() || st6.filter6.IsValid()) {
			err = ds.SetSelf(filter.Self{V4: self, V6: want.Self6.Addr(), Via: want.Via}, want.Rules)
			if err == nil {
				a.via6 = want.Via
				st6.filter6, st6.rules = want.Self6.Addr(), want.Rules
			}
		} else {
			err = a.dp.Filter.Set(self, want.Rules)
		}
		if err != nil {
			a.logf("relnet: filter: %v (WireGuard left unchanged)", err)
			return
		}
		a.rules = want.Rules
	}
	if a.cfg == nil || !reflect.DeepEqual(want.Config, *a.cfg) {
		if err := a.dp.Dev.Apply(want.Config); err != nil {
			a.logf("relnet: wireguard: %v", err)
			return
		}
		cfg := want.Config
		a.cfg = &cfg
	}
	if !a.routed || !slices.Equal(want.Routes, a.routes) {
		if err := a.dp.Net.SetRoutes(context.Background(), a.dp.Ifname, want.Routes); err != nil {
			a.logf("relnet: routes: %v", err)
			return
		}
		a.routes, a.routed = want.Routes, true
	}
	a.publish()
}

// armExpiry makes sure a local timer pokes the loop at next (nil = none).
func (a *agent) armExpiry(next *time.Time) {
	if (next == nil && a.expAt == nil) || (next != nil && a.expAt != nil && next.Equal(*a.expAt)) {
		return
	}
	if a.expStop != nil {
		a.expStop()
		a.expStop = nil
	}
	a.expAt = next
	if next != nil {
		a.expStop = a.clk.AfterFunc(next.Sub(a.clk.Now()), a.poke)
	}
}

// publish rewrites status.json when what it reports changed.
func (a *agent) publish() {
	s := Status{
		PID:       os.Getpid(),
		Phase:     "running",
		Ifname:    a.dp.Ifname,
		NodeID:    a.st.NodeID,
		Name:      a.st.Name,
		IP:        a.id.IP.String(),
		NetworkID: a.st.NetworkID,
		Peers:     []StatusPeer{},
	}
	if a.m != nil {
		s.Version, s.Policy = a.m.Version, a.m.Policy
		s.Disabled = a.m.Disabled // M5.1
	}
	s.DNS, s.Key = a.dnsStatus(), a.keyStatus()       // M4, streams D and K
	s.Routes = a.routesStatus()                       // M5, stream C
	s.IP6 = a.ipv6Status()                            // M6, stream V
	s.AgentVersion = buildinfo.Version()              // M7
	s.Update, s.Via = a.updateStatus(), a.viaStatus() // M8, streams U and T
	if a.cfg != nil && a.m != nil {
		info := map[[32]byte]cc.NetMapPeer{}
		for _, p := range a.m.Peers {
			if k, err := parseKey(p.PublicKey); err == nil {
				info[k] = p
			}
		}
		live := map[[32]byte]wg.PeerStatus{}
		if st, err := a.dp.Dev.Status(); err == nil {
			for _, p := range st {
				live[p.PublicKey] = p
			}
		}
		var paths map[[32]byte]pathsel.Route
		if a.trav != nil {
			paths = a.dp.Paths.Paths()
		}
		for _, p := range a.cfg.Peers {
			mp := info[p.PublicKey]
			sp := StatusPeer{ID: mp.ID, Name: mp.Name, IP: mp.IP, ExitNode: mp.ExitNode}
			sp.Path, sp.RTTMs = a.peerPath(paths, a.managed[p.PublicKey], p.PublicKey)
			ep := p.Endpoint
			if l, ok := live[p.PublicKey]; ok {
				if l.Endpoint.IsValid() {
					ep = l.Endpoint
				}
				if !l.LastHandshake.IsZero() {
					h := l.LastHandshake.UTC()
					sp.LastHandshake = &h
				}
			}
			if ep.IsValid() {
				sp.Endpoint = ep.String()
			}
			s.Peers = append(s.Peers, sp)
		}
	}
	old := a.status
	old.UpdatedAt = time.Time{}
	if reflect.DeepEqual(s, old) {
		return
	}
	s.UpdatedAt = a.clk.Now().UTC()
	if err := writeStatus(a.dir, &s); err != nil {
		a.logf("relnet: writing status: %v", err)
		return
	}
	a.status = s
}

// pick returns the current endpoint candidate of a peer: the first one
// until rotate moves on.
func (a *agent) pick(peer [32]byte, cands []netip.AddrPort) netip.AddrPort {
	if len(cands) == 0 {
		return netip.AddrPort{}
	}
	s := a.eps[peer]
	if s == nil || !slices.Equal(s.cands, cands) {
		ns := &epState{cands: cands, since: a.clk.Now()}
		if s != nil {
			if i := slices.Index(cands, s.cands[s.idx]); i >= 0 {
				ns.idx, ns.since = i, s.since
			}
		}
		s = ns
		a.eps[peer] = s
	}
	s.seen = true
	return s.cands[s.idx]
}

// rotate moves every peer that has had no handshake for EndpointRotation
// since its endpoint was chosen to its next candidate. A peer with a live
// session is never touched (its endpoint may have roamed).
func (a *agent) rotate() {
	if len(a.eps) == 0 {
		return
	}
	st, err := a.dp.Dev.Status()
	if err != nil {
		a.logf("relnet: wireguard status: %v", err)
		return
	}
	hs := map[[32]byte]time.Time{}
	for _, p := range st {
		hs[p.PublicKey] = p.LastHandshake
	}
	now := a.clk.Now()
	for k, s := range a.eps {
		if len(s.cands) < 2 {
			continue
		}
		if h := hs[k]; !h.IsZero() && now.Sub(h) < handshakeFresh {
			continue
		}
		if now.Sub(s.since) >= EndpointRotation {
			s.idx = (s.idx + 1) % len(s.cands)
			s.since = now
			a.logf("relnet: peer %s: no handshake, trying endpoint %s", base64.StdEncoding.EncodeToString(k[:]), s.cands[s.idx])
		}
	}
}

// teardown closes the device and removes addresses and routes.
func (a *agent) teardown() {
	if a.dp == nil {
		return
	}
	a.dnsStop()    // M4: before the interface (and its address) goes
	a.viaStop()    // M8: before the forwarder that lets it out
	a.routerStop() // M5: forwarding off before the filter and interface go
	if err := a.dp.Dev.Close(); err != nil {
		a.logf("relnet: closing device: %v", err)
	}
	if a.dp.Paths != nil {
		// Closing the device closed the Bind's sockets; this ends the rest
		// (relay connection, probe loop, STUN).
		if err := a.dp.Paths.Shutdown(); err != nil {
			a.logf("relnet: closing NAT traversal: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), teardownTime)
	defer cancel()
	if err := a.dp.Net.Down(ctx, a.dp.Ifname); err != nil {
		a.logf("relnet: bringing %s down: %v", a.dp.Ifname, err)
	}
}
