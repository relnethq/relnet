// Package agent is `relnet up`: it registers the node, long-polls its network
// map and applies it (filter → WireGuard → routes, fail closed).
//
// Frozen in M2 F0: only types here. Implementation (stream B): run.go and
// the rest of the package. Extended in M4 F0 (DNS, key rotation, SSO) and
// M5 F0 (subnet routes and exit nodes, docs/PROTOCOL-M5.md "Router" and
// "Client") and M6 F0 (docs/PROTOCOL-M6.md: IPv6, LAN ingress, DNS
// forwarding, macOS router, rebinding on network changes; the zero values
// of the new options change nothing) and M7 F0 (docs/PROTOCOL-M7.md:
// agent_version and os, source IP and site-to-site on Linux routers) and
// M8 F0 (docs/PROTOCOL-M8.md: self-update, IPv6 LANs, 4via6).
package agent

import (
	"context"
	"crypto/ecdh"
	"net"
	"net/netip"
	"time"

	"relnet/internal/clock"
	cc "relnet/internal/controlclient"
	"relnet/internal/dns"
	"relnet/internal/dnscfg"
	"relnet/internal/filter"
	"relnet/internal/fwd"
	"relnet/internal/netcfg"
	"relnet/internal/netmon"
	"relnet/internal/pathbind"
	"relnet/internal/selfupdate"
	"relnet/internal/sockopt"
	"relnet/internal/via"
	"relnet/internal/wg"
)

// Defaults fixed by the M2 plan (P23).
const (
	DefaultMTU        = 1280
	DefaultListenPort = 51820
	Keepalive         = 25 * time.Second
	EndpointRotation  = 15 * time.Second       // try the next endpoint after this long without a handshake
	ExitKicked        = 3                      // process exit code when the control server removed the node (401)
	ExitKeyReused     = 4                      // process exit code on 401 key_reused (M4: state kept, see ErrKeyReused)
	ExitUpdated       = selfupdate.ExitRestart // M8: the supervisor starts the new binary (ErrUpdated)
)

// Options come from `relnet up` flags. Whether the node is ephemeral is
// decided by its auth key (P16: there is no -ephemeral flag).
type Options struct {
	ControlURL string
	AuthKey    string // only needed on first run (no state yet)
	Name       string
	Iface      string // "" = OS default (Linux relnet0, macOS next utunN)
	StateDir   string // "" = OS default (P15)
	ListenPort int
	Endpoints  []string   // advertised "ip:port", in preference order
	Insecure   bool       // allow http:// to a non-loopback control server
	Backend    wg.Backend // "" = wg.BackendAuto
	// NoLANEndpoints: do not publish LAN addresses as discovered endpoints
	// (relnet up -no-lan-endpoints).
	NoLANEndpoints bool
	// ForcePath pins the path of every probe-capable peer: "" (auto),
	// "direct" or "relay" (hidden relnet up -path, P16; demo and support).
	ForcePath string

	// DNS runs the internal resolver (M4): "" or "off" = off (the zero
	// value, so tests and the e2e harness never bind :53); "auto" = on,
	// configuring the OS resolver when it can (relnet up passes "auto").
	DNS string
	// DNSPort is the resolver's port on the mesh IP (0 = 53, falling back
	// to another port if 53 is taken).
	DNSPort int
	// Login enrolls the machine through SSO when there is no state and no
	// AuthKey (relnet up -login), and reauthenticates an expired SSO node.
	Login bool
	// Network and Tags are what -login asks for (the auth key decides them
	// otherwise).
	Network string
	Tags    []string

	// M5. The zero value means no routes at all (M1-M4 behaviour).
	// AdvertiseRoutes are the IPv4 prefixes this node offers as subnet
	// router (Linux only, Q15); AdvertiseExit offers it as exit node
	// (0.0.0.0/0). Both need approval (admin or auto_approvers).
	AdvertiseRoutes []netip.Prefix
	AdvertiseExit   bool
	// SNAT masquerades forwarded traffic (relnet up -snat, default true:
	// up.go sets it; Q13). M7: -snat is a hidden alias of
	// -snat-subnet-routes and up.go sets both fields to the same value.
	SNAT bool
	// ExitNodeAllowLAN: as exit node, also forward to the exit's own LAN
	// (default: Internet only, Q7).
	ExitNodeAllowLAN bool
	// AcceptRoutes installs the subnet routes of the map (Q6); off = they
	// are ignored.
	AcceptRoutes bool
	// ExitNode is the exit node to use: a node name or mesh IP ("" =
	// none). ExitStrict: if it disappears, no Internet at all instead of
	// falling back to the normal connection (Q32).
	ExitNode   string
	ExitStrict bool

	// M6. The zero value means nothing new (M1-M5.1 behaviour).
	// AdvertiseRoutes may also hold IPv6 prefixes (::/0 is AdvertiseExit's
	// job). LANIngress are the prefixes of this router's LAN (inside
	// AdvertiseRoutes) whose hosts may open connections to the mesh when
	// the ACL lets them (relnet up -lan-ingress; Linux only, Q19).
	LANIngress []netip.Prefix
	// ExitNodeDNS: while using an exit node that resolves for its clients
	// (Peer.dns_forwarder), send every DNS query through it (relnet up
	// -exit-node-dns, default true: up.go sets it; Q8).
	ExitNodeDNS bool
	// ExitNodeDNSUpstream: as exit node, the resolvers it forwards its
	// clients' queries to (empty = the system's; Q26).
	ExitNodeDNSUpstream []netip.AddrPort

	// M7. SNATSubnetRoutes: as subnet router, masquerade what it forwards
	// to and from its routes (relnet up -snat-subnet-routes, default true:
	// up.go sets it, and SNAT too). The effective value is SNAT ||
	// SNATSubnetRoutes, so options of M5/M6 tests (SNAT only) behave as
	// before; false for both = keep the real source address in both
	// directions (Q8; Linux only, Q14). The exit node always masquerades.
	SNATSubnetRoutes bool
}

// snatRoutes is the effective SNAT mode of a subnet router (M7): Options.
// SNAT is the M5 flag, now an alias of SNATSubnetRoutes.
func (o *Options) snatRoutes() bool { return o.SNAT || o.SNATSubnetRoutes }

// Capabilities are what this agent announces in register and PATCH
// /v1/self: M5 "routes" (Peer.routes, Peer.exit_node, Rule.dst/internet);
// M6 "ipv6" (ip6 addresses, IPv6 rules, Peer.exit_node_v6, AAAA),
// "lan_ingress" (Rule.src_lan) and "dns_forward" (dns.forward/serve,
// Peer.dns_forwarder). M7 "lan_src" (Rule.keep_src, Peer.return_routes,
// Peer.site_routes, Rule.src_lan in allowed_in and together with dst).
// Always sent, even without routes.
//
// M8: frozen as the M7 list; a.capabilities adds what this machine can do:
// "self_update", "lan_src6" and "via6" (updateCapabilities, lan6Capabilities
// and viaCapabilities).
var Capabilities = []string{"routes", "ipv6", "lan_ingress", "dns_forward", "lan_src"}

// DNS modes (Options.DNS).
const (
	DNSOff  = "off"
	DNSAuto = "auto"
)

// DataplaneConfig is what NewDataplane gets once the node's mesh IP is
// known. Traversal is nil for the kernel backend and when the network map
// has no relays (M6, Q22: unless an exit node is in use, then it is a
// pathbind.Config without Relay, so WireGuard's socket can be kept off
// the exit; a.exitTraversal); otherwise the userspace dataplane builds
// its WireGuard device on pathbind.New(*Traversal) (wg.NewUserspaceBind)
// and returns the Bind in Dataplane.Paths.
type DataplaneConfig struct {
	Self      netip.Prefix // <ip>/32
	MTU       int
	Traversal *pathbind.Config
	// Self6 (M6) is the node's mesh IPv6 address (/128; zero = no IPv6).
	// The dataplane gives it to the filter (filter.DualStack); the
	// address itself is assigned by netcfg.SetAddr6 (a.ipv6OnMap).
	Self6 netip.Prefix
}

// Dataplane is what NewDataplane builds once the node's mesh IP is known.
type Dataplane struct {
	Dev    wg.Device
	Net    netcfg.Configurator
	Filter filter.Filter
	Ifname string // real name (e.g. utun7)
	// Paths is the NAT traversal Bind under Dev; nil = no NAT traversal
	// (kernel, or no relays): peers are reached directly with M2 rotation.
	Paths pathbind.Bind
}

// Deps are injected so tests can use fakes, netstack and a fake clock.
type Deps struct {
	Client *cc.Client // BaseURL set; Run manages Token (auth key, then node key)
	// NewDataplane is called after registration (c.Self = <ip>/32).
	// Prod userspace: wg.OpenTUN → filter.Wrap → wg.NewUserspace (or, with
	// c.Traversal, pathbind.New → wg.NewUserspaceBind) → netcfg.New.
	// Prod kernel: wg.NewKernel → filter.NewNFT → netcfg.New (up.go picks by
	// Options.Backend; auto = wg.KernelAvailable); never NAT traversal.
	// e2e: wgnetstack.New(c.Self.Addr()) (the closure keeps *netstack.Net).
	NewDataplane func(ctx context.Context, c DataplaneConfig) (*Dataplane, error)
	Clock        clock.Clock                      // nil = clock.Real()
	Logf         func(format string, args ...any) // nil = log.Printf; never given secrets

	// M4.
	// DNSListen opens the resolver's sockets on addr (the mesh IP) once the
	// interface is up: UDP and TCP (nil listener = UDP only). nil = the
	// OS's sockets; e2e passes gonet sockets of the node's netstack.
	DNSListen func(addr netip.AddrPort) (net.PacketConn, net.Listener, error)
	// DNSConfig points the OS resolver at it (nil = leave the OS alone).
	DNSConfig dnscfg.Configurator
	// OpenURL shows an SSO URL and its confirmation code to the person
	// (nil = print them to the log).
	OpenURL func(url, code string)
	// KeyGen makes WireGuard key pairs (nil = crypto/rand X25519); tests
	// make rotations deterministic with it.
	KeyGen func() (*ecdh.PrivateKey, error)

	// M5.
	// Forwarder turns on IPv4 forwarding and SNAT for subnet routers and
	// exit nodes (nil = fwd.New of the OS; tests pass fwd/fake).
	Forwarder fwd.Forwarder
	// Bypass keeps relnet's own sockets off the mesh while an exit node is
	// in use (nil = none): Run applies it to the control API client, the
	// relay (same HTTP client) and the UDP socket of WireGuard, STUN and
	// probes (pathbind, through Config.Listen).
	Bypass sockopt.Bypass

	// M6.
	// LANIngress opens the LAN → mesh rules of a router with -lan-ingress
	// (nil = filter.NewLANIngress; tests pass filter/fake).
	LANIngress filter.NewLANIngressFunc
	// NetMon reports network changes (nil = netmon.Watch; tests pass
	// netmon/fake): the agent rebinds its socket (a.rebindStart).
	NetMon netmon.WatchFunc
	// DNSDial is how the DNS forwarder and the split DNS / exit DNS client
	// reach their upstreams (nil = the package's DNSDial, else the OS's
	// sockets; never Bypass: what goes through the mesh must stay in it,
	// H12). e2e, whose dataplane is a netstack, passes its stack's dialer.
	DNSDial dns.DialFunc
	// HostIPv6 says whether this host has global IPv6, so that an exit
	// node also offers ::/0 (nil = the package's HostIPv6, which looks at
	// the interfaces).
	HostIPv6 func() bool

	// M7.
	// SysInfo is the node's "os" as reported to the control ("<goos>/
	// <goarch> · <distro or macOS x.y> · <kernel>", PROTOCOL-M7; nil =
	// the package's sysInfo for this OS, sysinfo_*.go).
	SysInfo func() string
	// Site opens the mesh → LAN rules of a router for flows that keep
	// their real source (site-to-site, source IP; nil = filter.NewSite;
	// tests pass filter/fake).
	Site filter.NewSiteFunc

	// M8.
	// SelfUpdate replaces this process's binary (nil = never: no
	// "self_update"; relnet up passes selfupdate.NewApplier, tests and e2e
	// selfupdate/fake).
	SelfUpdate selfupdate.Applier
	// Via opens the translator of a router with a site (nil = via.Open;
	// tests pass via/fake).
	Via via.OpenFunc
}

// RunFunc is the frozen signature of Run.
type RunFunc func(ctx context.Context, o Options, d Deps) error

var _ RunFunc = Run
