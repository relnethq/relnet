package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"relnet/internal/agent"
	"relnet/internal/buildinfo"
	"relnet/internal/clock"
	cc "relnet/internal/controlclient"
	"relnet/internal/execx"
	"relnet/internal/filter"
	"relnet/internal/netcfg"
	"relnet/internal/pathbind"
	"relnet/internal/releasesig"
	"relnet/internal/selfupdate"
	"relnet/internal/sockopt"
	"relnet/internal/wg"
)

// relnet up | down | status.

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// upFlags defines the flags of relnet up on fs. After fs.Parse, options
// checks them and returns what they say, plus -authkey-file (not read).
// relnet set checks the service's arguments with the same code.
func upFlags(fs *flag.FlagSet) (options func() (o agent.Options, keyFile string, err error)) {
	control := fs.String("control", "", "control server URL (https://host:port)")
	keyFile := fs.String("authkey-file", "", "file holding the auth key (else RELNET_AUTH_KEY)")
	name := fs.String("name", "", "node name (default: chosen by the control server)")
	iface := fs.String("iface", "", "interface name (default relnet0 on Linux, next utunN on macOS)")
	listenPort := fs.Int("listen-port", agent.DefaultListenPort, "WireGuard UDP listen port")
	stateDir := fs.String("state-dir", "", "state directory (default per OS and interface)")
	insecure := fs.Bool("insecure", false, "allow http:// to a non-loopback control server")
	backend := fs.String("backend", string(wg.BackendAuto), "auto|kernel|userspace")
	var endpoints listFlag
	fs.Var(&endpoints, "endpoint", "advertised IP:PORT (repeatable, in preference order)")
	noLAN := fs.Bool("no-lan-endpoints", false, "do not publish LAN addresses to peers (NAT traversal)")
	path := fs.String("path", "auto", "force the path to probe-capable peers: auto|direct|relay (diagnostics)")
	dnsMode := fs.String("dns", agent.DNSAuto, "internal DNS: auto (resolver on the mesh IP + OS split DNS when possible) or off")
	dnsPort := fs.Int("dns-port", 0, "resolver port on the mesh IP (0 = 53, another port if taken)")
	login := fs.Bool("login", false, "no auth key: enroll this machine by signing in (SSO); prints a URL and a code")
	network := fs.String("network", "", "-login: network to join")
	tags := fs.String("tags", "", "-login: comma-separated tags to ask for (you must own them)")
	// M5: subnet routes and exit nodes.
	advRoutes := fs.String("advertise-routes", "", "offer these comma-separated IPv4/IPv6 subnets to the mesh as subnet router (Linux; macOS beta, IPv4 only; an admin or auto_approvers approves them)")
	advExit := fs.Bool("advertise-exit-node", false, "offer this node as exit node (Linux; macOS beta)")
	exitAllowLAN := fs.Bool("exit-node-allow-lan", false, "-advertise-exit-node: also let exit-node users reach this node's LAN")
	// M7 (Q9): -snat-subnet-routes; -snat is its hidden alias (M5). The
	// exit node always masquerades.
	snatRoutes := true
	fs.BoolVar(&snatRoutes, "snat-subnet-routes", true, "subnet router: masquerade what it forwards to and from its routes with this node's address (false = keep the real source in both directions; the LAN needs a route back; Linux)")
	fs.BoolVar(&snatRoutes, "snat", true, "deprecated alias of -snat-subnet-routes")
	acceptRoutes := fs.Bool("accept-routes", false, "install the subnet routes other nodes offer (never over a connected network)")
	exitNode := fs.String("exit-node", "", "send Internet traffic through this exit node (name or mesh IP)")
	exitStrict := fs.Bool("exit-node-strict", false, "-exit-node: no Internet while the exit node is unavailable (default: fall back to the normal connection)")
	// M6
	lanIngress := fs.String("lan-ingress", "", "subnet router: let hosts of these comma-separated prefixes (inside -advertise-routes) open connections to the mesh when the ACL allows (Linux)")
	exitDNS := fs.Bool("exit-node-dns", true, "-exit-node: resolve every name through the exit node when it offers it")
	exitDNSUp := fs.String("exit-node-dns-upstream", "", "-advertise-exit-node: comma-separated IP[:PORT] resolvers for clients' queries (default: this machine's)")
	return func() (o agent.Options, _ string, err error) {
		if *control == "" {
			return o, "", errors.New("-control is required (to change an option of the installed service: sudo relnet set -OPTION)")
		}
		forcePath := *path
		switch forcePath {
		case "auto":
			forcePath = ""
		case "direct", "relay":
		default:
			return o, "", errors.New("-path must be auto, direct or relay")
		}
		switch *dnsMode {
		case agent.DNSAuto, agent.DNSOff:
		default:
			return o, "", errors.New("-dns must be auto or off")
		}
		if *dnsPort < 0 || *dnsPort > 65535 {
			return o, "", errors.New("-dns-port out of range")
		}
		if !*login && (*network != "" || *tags != "") {
			return o, "", errors.New("-network and -tags go with -login (an auth key decides them otherwise)")
		}
		b := wg.Backend(*backend)
		switch b {
		case wg.BackendAuto, wg.BackendKernel, wg.BackendUserspace:
		default:
			return o, "", errors.New("-backend must be auto, kernel or userspace")
		}

		routes, err := routeFlags(runtime.GOOS, *advRoutes, *advExit, *exitAllowLAN, *exitNode, *exitStrict)
		if err != nil {
			return o, "", err
		}
		lan, dnsUp, err := m6Flags(runtime.GOOS, routes, *lanIngress, *advExit, *exitDNSUp)
		if err != nil {
			return o, "", err
		}
		if err := m7Flags(runtime.GOOS, routes, snatRoutes); err != nil {
			return o, "", err
		}

		o = agent.Options{
			ControlURL: strings.TrimSuffix(*control, "/"),
			Name:       *name,
			Iface:      *iface,
			StateDir:   *stateDir,
			ListenPort: *listenPort,
			Endpoints:  endpoints,
			Insecure:   *insecure,
			Backend:    b,

			NoLANEndpoints: *noLAN,
			ForcePath:      forcePath,

			DNS:     *dnsMode,
			DNSPort: *dnsPort,
			Login:   *login,
			Network: *network,

			AdvertiseRoutes:  routes,
			AdvertiseExit:    *advExit,
			ExitNodeAllowLAN: *exitAllowLAN,
			SNAT:             snatRoutes,
			AcceptRoutes:     *acceptRoutes,
			ExitNode:         *exitNode,
			ExitStrict:       *exitStrict,

			LANIngress:          lan,
			ExitNodeDNS:         *exitDNS,
			ExitNodeDNSUpstream: dnsUp,

			SNATSubnetRoutes: snatRoutes,
		}
		if *tags != "" {
			o.Tags = strings.Split(*tags, ",")
		}
		if err := agent.CheckControlURL(o.ControlURL, o.Insecure); err != nil {
			return o, "", err
		}
		return o, *keyFile, nil
	}
}

func runUp(args []string) {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	options := upFlags(fs)
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		if strings.Contains(strings.Join(fs.Args(), " "), "rla_") {
			fmt.Fprintln(os.Stderr, "relnet up: do not pass auth keys as arguments (other users can read argv); use RELNET_AUTH_KEY or -authkey-file")
		} else {
			fmt.Fprintf(os.Stderr, "relnet up: unexpected arguments %q\n", fs.Args())
		}
		os.Exit(2)
	}
	o, keyFile, err := options()
	if err != nil {
		fmt.Fprintf(os.Stderr, "relnet up: %v\n", err)
		os.Exit(2)
	}
	// U14: before registering, which spends a single-use auth key.
	if err := checkUpPrivileges(runtime.GOOS, os.Geteuid(), procCapEff); err != nil {
		fmt.Fprintf(os.Stderr, "relnet up: %v\n", err)
		os.Exit(1)
	}

	authKey := os.Getenv("RELNET_AUTH_KEY")
	// Children (ip, wg, nft, route) do not need it.
	_ = os.Unsetenv("RELNET_AUTH_KEY")
	if keyFile != "" {
		data, err := os.ReadFile(keyFile)
		if err != nil {
			log.Fatalf("relnet up: %v", err)
		}
		authKey = strings.TrimSpace(string(data))
	}
	o.AuthKey = authKey

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	clk := clock.Real()
	deps := agent.Deps{
		Client:       &cc.Client{BaseURL: o.ControlURL, HTTP: &http.Client{}},
		NewDataplane: newDataplane(o, clk),
		Clock:        clk,
		// DNSListen nil: the resolver uses the OS's sockets on the mesh IP.
	}
	deps.SelfUpdate = selfupdate.NewApplier(selfupdate.DefaultPaths(), releasesig.Compiled(), buildinfo.Version()) // M8
	if o.DNS == agent.DNSAuto {
		deps.DNSConfig = osDNSConfig(execx.New(), "/") // split DNS: resolved or /etc/resolver
	}
	if o.ExitNode != "" {
		// M5: relnet's own sockets (control API, relay, WireGuard, STUN)
		// never go through the exit node.
		deps.Bypass = sockopt.New(netcfg.ExitMark)
	}
	err = agent.Run(ctx, o, deps)
	stop()
	if errors.Is(err, agent.ErrKicked) {
		log.Printf("relnet up: %v", err)
		os.Exit(agent.ExitKicked)
	}
	if errors.Is(err, agent.ErrKeyReused) {
		log.Printf("relnet up: %v", err)
		os.Exit(agent.ExitKeyReused)
	}
	if errors.Is(err, agent.ErrUpdated) { // M8: the supervisor starts it again
		log.Printf("relnet up: %v", err)
		os.Exit(agent.ExitUpdated)
	}
	if err != nil {
		log.Fatalf("relnet up: %v", err)
	}
}

// newDataplane picks the backend (P28): userspace = OpenTUN → filter.Wrap →
// NewUserspace (with c.Traversal: pathbind.New → NewUserspaceBind); kernel
// = NewKernel → NewNFT, never NAT traversal (P3); auto = kernel if
// available.
func newDataplane(o agent.Options, clk clock.Clock) func(ctx context.Context, c agent.DataplaneConfig) (*agent.Dataplane, error) {
	return func(ctx context.Context, c agent.DataplaneConfig) (*agent.Dataplane, error) {
		x := execx.New()
		b := o.Backend
		if b == "" || b == wg.BackendAuto {
			b = wg.BackendUserspace
			if ok, err := wg.KernelAvailable(ctx, x); ok {
				b = wg.BackendKernel
			} else if err != nil && runtime.GOOS == "linux" {
				log.Printf("relnet up: kernel WireGuard not usable (%v); using wireguard-go", err)
			}
		}
		ifname := o.Iface
		if ifname == "" {
			ifname = "relnet0"
			if runtime.GOOS == "darwin" {
				ifname = "utun"
			}
		}
		// Once the interface is new: an agent killed with an exit node in
		// use left its rules.
		clean := func(real string) {
			if runtime.GOOS == "linux" {
				netcfg.RemoveExitLeftovers(ctx, x, real)
			}
		}
		if b == wg.BackendKernel {
			dev, real, err := wg.NewKernel(ctx, x, ifname, log.Printf)
			if err != nil {
				return nil, err
			}
			clean(real)
			f, cleanup, err := filter.NewNFT(ctx, x, real, clk.Now)
			if err != nil {
				_ = dev.Close()
				return nil, err
			}
			// M5: WireGuard's own UDP carries the exit mark (fwmark).
			nc := netcfg.KernelWireGuard(netcfg.New(x), x)
			kd := &kernelDev{Device: dev, cleanup: cleanup, mark: nc, ifname: real}
			return &agent.Dataplane{Dev: kd, Net: nc, Filter: f, Ifname: real}, nil
		}
		t, real, err := wg.OpenTUN(ifname, c.MTU)
		if err != nil {
			return nil, err
		}
		clean(real)
		ft, f := filter.Wrap(t, clk.Now)
		// NAT traversal: wireguard-go on a pathbind.Bind (relay + direct).
		var bind pathbind.Bind
		if c.Traversal != nil {
			if bind, err = pathbind.New(*c.Traversal); err != nil {
				log.Printf("relnet up: NAT traversal unavailable (%v); peers are reached directly only", err)
				bind = nil
			}
		}
		var dev wg.Device
		if bind != nil {
			dev, err = wg.NewUserspaceBind(ft, bind, log.Printf)
		} else {
			dev, err = wg.NewUserspace(ft, log.Printf)
		}
		if err != nil {
			if bind != nil {
				_ = bind.Shutdown()
			}
			_ = ft.Close()
			return nil, err
		}
		nc := netcfg.New(x)
		if bind == nil {
			// M5: Deps.Bypass only reaches pathbind's socket; wireguard-go's
			// own one would loop through the exit node.
			nc = netcfg.WithoutExit(nc, errors.New("with the userspace backend an exit node needs the network's relay (NAT traversal)"))
		}
		return &agent.Dataplane{Dev: dev, Net: nc, Filter: f, Ifname: real, Paths: bind}, nil
	}
}

// kernelDev also removes the nftables table when the device closes. M5:
// the kernel backend reloads the whole config with `wg setconf` (new
// private key, or after a failed Apply), which clears the exit node's
// fwmark: after every Apply it goes back on (one `wg set` while an exit
// node is in use, nothing otherwise).
type kernelDev struct {
	wg.Device
	cleanup func() error
	mark    *netcfg.KernelWG
	ifname  string
}

func (k *kernelDev) Apply(c wg.Config) error {
	err := k.Device.Apply(c)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return errors.Join(err, k.mark.Reapply(ctx, k.ifname))
}

func (k *kernelDev) Close() error {
	return errors.Join(k.Device.Close(), k.cleanup())
}

// stateDirFlags are the -iface/-state-dir flags shared by down and status.
func stateDirFlags(fs *flag.FlagSet) func() string {
	iface := fs.String("iface", "", "interface name given to relnet up")
	dir := fs.String("state-dir", "", "state directory given to relnet up")
	return func() string {
		d, err := agent.StateDir(agent.Options{Iface: *iface, StateDir: *dir})
		if err != nil {
			log.Fatalf("relnet: %v", err)
		}
		return d
	}
}

func runDown(args []string) {
	fs := flag.NewFlagSet("down", flag.ExitOnError)
	dir := stateDirFlags(fs)
	leave := fs.Bool("leave", false, "also delete the node from the network and the local state")
	_ = fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	msg, err := agent.Down(ctx, dir(), *leave, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		log.Fatalf("relnet down: %v%s", err, sudoHint(err))
	}
	fmt.Println(msg)
}

// sudoHint: the state dir belongs to root (relnet up runs with sudo), so a
// plain `relnet status` cannot read it; say how instead of a bare EACCES.
func sudoHint(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return " (the state belongs to root: run it with sudo)"
	}
	return ""
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dir := stateDirFlags(fs)
	asJSON := fs.Bool("json", false, "print raw JSON")
	_ = fs.Parse(args)
	d := dir()
	st, err := agent.LoadState(d)
	if err != nil {
		log.Fatalf("relnet status: %v%s", err, sudoHint(err))
	}
	run, running, err := agent.ReadStatus(d)
	if err != nil {
		log.Fatalf("relnet status: %v%s", err, sudoHint(err))
	}
	if !running {
		run = nil
	}
	out := struct {
		StateDir   string        `json:"state_dir"`
		Registered bool          `json:"registered"`
		Running    bool          `json:"running"`
		ControlURL string        `json:"control_url,omitempty"`
		Agent      *agent.Status `json:"agent"`
		Self       *cc.Node      `json:"self"`
		SelfError  string        `json:"self_error,omitempty"`
	}{StateDir: d, Registered: st != nil, Running: running, Agent: run}
	if st != nil {
		out.ControlURL = st.ControlURL
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		c := &cc.Client{BaseURL: st.ControlURL, Token: st.NodeKey, HTTP: &http.Client{Timeout: 10 * time.Second}}
		if out.Self, err = c.Self(ctx); err != nil {
			out.Self, out.SelfError = nil, err.Error()
		}
		cancel()
	}
	if run != nil && run.Routes != nil && out.Self != nil { // M5: the control's view
		run.Routes.Approved = nonNil(out.Self.Routes.Approved)
		run.Routes.Primary = nonNil(out.Self.Routes.Primary)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}
	if st == nil {
		fmt.Printf("not set up (no node state in %s)\n", d)
		return
	}
	state := "stopped"
	if running {
		state = fmt.Sprintf("running (pid %d, %s)", run.PID, run.Phase)
	}
	fmt.Printf("node     %s (%s) %s\n", st.NodeID, st.Name, st.IP)
	fmt.Printf("network  %s\n", st.NetworkID)
	fmt.Printf("control  %s\n", st.ControlURL)
	fmt.Printf("agent    %s\n", state)
	if out.Self != nil {
		fmt.Printf("self     last seen %s, endpoints %v", out.Self.LastSeenAt.Format(time.RFC3339), out.Self.Endpoints)
		if out.Self.ObservedIP != nil {
			fmt.Printf(", observed %s", *out.Self.ObservedIP)
		}
		if out.Self.ExpiresAt != nil {
			fmt.Printf(", expires %s", out.Self.ExpiresAt.Format(time.RFC3339))
		}
		fmt.Println()
	} else {
		fmt.Printf("self     control server: %s\n", out.SelfError)
	}
	// M5.1: the control's view wins (it is current even with the agent
	// stopped); else what the running agent last saw in its map.
	disabled := (*cc.NodeDisabled)(nil)
	if out.Self != nil {
		disabled = out.Self.Disabled
	} else if run != nil {
		disabled = run.Disabled
	}
	if disabled != nil {
		fmt.Printf("DISABLED %s\n         this node is out of the network (no peers) until an admin runs relnet nodes enable\n",
			disabledText(disabled))
	}
	if run == nil {
		return
	}
	fmt.Printf("iface    %s, netmap v%d (policy %s), %d peers\n", run.Ifname, run.Version, run.Policy, len(run.Peers))
	if run.IP6 != "" { // M6
		fmt.Printf("ipv6     %s\n", run.IP6)
	}
	printStatusDNS(run.DNS)       // M4, dns.go (D)
	printStatusKey(run.Key)       // M4, keyrot.go (K)
	printStatusRoutes(run.Routes) // M5, routes_status.go (C)
	if len(run.Peers) > 0 {
		fmt.Printf("  %-20s %-15s %-6s %-8s %-22s %s\n", "PEER", "IP", "PATH", "RTT", "ENDPOINT", "HANDSHAKE")
	}
	for _, p := range run.Peers {
		hs := "never"
		if p.LastHandshake != nil {
			hs = p.LastHandshake.Format(time.RFC3339)
		}
		rtt := "-"
		if p.RTTMs != nil {
			rtt = fmt.Sprintf("%.1fms", *p.RTTMs)
		}
		path := p.Path
		if path == "" {
			path = "-" // agent older than M3
		}
		fmt.Printf("  %-20s %-15s %-6s %-8s %-22s %s\n", p.Name, p.IP, path, rtt, p.Endpoint, hs)
	}
}

// routeFlags checks the M5 flags of relnet up and returns the canonical
// -advertise-routes (PROTOCOL-M5 §3.2; the control checks them again).
// Only Linux advertises (Q15); macOS too since M6 (beta, IPv4 only).
func routeFlags(goos, adv string, advExit, allowLAN bool, exitNode string, strict bool) ([]netip.Prefix, error) {
	var routes []netip.Prefix
	for _, s := range strings.Split(adv, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			return nil, fmt.Errorf("-advertise-routes: %q is not an IP prefix", s)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("-advertise-routes: %s: use -advertise-exit-node to offer Internet", s)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("-advertise-routes: %s is not canonical (did you mean %s?)", s, p.Masked())
		}
		for _, bad := range notAdvertisable {
			if p.Overlaps(bad) {
				return nil, fmt.Errorf("-advertise-routes: %s overlaps %s", p, bad)
			}
		}
		if !slices.Contains(routes, p) {
			routes = append(routes, p)
		}
	}
	switch {
	case len(routes) > 64:
		return nil, fmt.Errorf("-advertise-routes: at most 64 prefixes")
	case (len(routes) > 0 || advExit) && goos != "linux" && goos != "darwin":
		return nil, fmt.Errorf("only Linux and macOS can be a subnet router or exit node; %s can use them (-accept-routes, -exit-node)", goos)
	case goos == "darwin" && slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Addr().Is6() }):
		// M6: a macOS router forwards IPv4 only (no NAT66 in pf here).
		return nil, fmt.Errorf("-advertise-routes: IPv6 routes need a Linux router (macOS routes IPv4 only)")
	case allowLAN && !advExit:
		return nil, fmt.Errorf("-exit-node-allow-lan goes with -advertise-exit-node")
	case strict && exitNode == "":
		return nil, fmt.Errorf("-exit-node-strict goes with -exit-node")
	case exitNode != "" && advExit:
		return nil, fmt.Errorf("-exit-node and -advertise-exit-node cannot be used together")
	}
	return routes, nil
}

// notAdvertisable: the mesh's CGNAT range, loopback, link-local,
// multicast/reserved and "this network" (422 route_invalid otherwise).
// M6 (PROTOCOL-M6 "IPv6"): relnet's virtual endpoints, ::1, link-local,
// multicast and IPv4-mapped; the network's own ULA /48 only the control
// knows (it refuses it).
var notAdvertisable = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("fd52:4c4e:6574::/48"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("::ffff:0:0/96"),
}

// m6Flags checks relnet up's M6 flags: -lan-ingress (canonical prefixes,
// each inside one of the advertised routes, Linux only: Q19) and
// -exit-node-dns-upstream (IP or IP:PORT, port 53 by default, only with
// -advertise-exit-node).
func m6Flags(goos string, routes []netip.Prefix, lanIngress string, advExit bool, upstreams string) ([]netip.Prefix, []netip.AddrPort, error) {
	var lan []netip.Prefix
	for _, s := range strings.Split(lanIngress, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return nil, nil, fmt.Errorf("-lan-ingress: %q is not an IP prefix", s)
		}
		if p != p.Masked() {
			return nil, nil, fmt.Errorf("-lan-ingress: %s is not canonical (did you mean %s?)", s, p.Masked())
		}
		if !slices.ContainsFunc(routes, func(r netip.Prefix) bool { return r.Bits() <= p.Bits() && r.Contains(p.Addr()) }) {
			return nil, nil, fmt.Errorf("-lan-ingress: %s is not inside -advertise-routes", p)
		}
		if !slices.Contains(lan, p) {
			lan = append(lan, p)
		}
	}
	if len(lan) > 0 && goos != "linux" {
		return nil, nil, fmt.Errorf("-lan-ingress: only Linux routers let their LAN into the mesh (this is %s)", goos)
	}
	var ups []netip.AddrPort
	for _, s := range strings.Split(upstreams, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, nil, fmt.Errorf("-exit-node-dns-upstream: %q is not IP or IP:PORT", s)
			}
			ap = netip.AddrPortFrom(a, 53)
		}
		ups = append(ups, ap)
	}
	if len(ups) > 0 && !advExit {
		return nil, nil, fmt.Errorf("-exit-node-dns-upstream goes with -advertise-exit-node")
	}
	return lan, ups, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// m7Flags checks relnet up's M7 flags: -snat-subnet-routes=false (keep
// the real source address) only on Linux subnet routers (Q14: macOS
// routers always masquerade).
func m7Flags(goos string, routes []netip.Prefix, snatRoutes bool) error {
	if !snatRoutes && len(routes) > 0 && goos != "linux" {
		return fmt.Errorf("-snat-subnet-routes=false: only Linux routers keep the real source address (this is %s)", goos)
	}
	return nil
}
