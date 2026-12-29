package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"relnet/internal/buildinfo"
	"relnet/internal/tunnel"
)

const usage = `relnet — a management layer for WireGuard

Control server:
  relnet control [-listen localhost:7070] [-db relnet.db] [-inactivity 5m] [-sweep 1s]
                 [-dns-suffix relnet] [-tls-cert FILE -tls-key FILE]
                 [-trusted-proxy CIDR]... [-event-retention 168h]
                 [-secret-key-file relnet.key] [-webhook-allow-private]
                 [-relay=true] [-relay-url URL] [-relay-rate B/s] [-relay-burst B]
                 [-relay-max-rate B/s] [-stun-listen :3478]
                 [-oidc-issuer URL -oidc-client-id ID [-oidc-client-secret-file FILE]
                  -public-url URL [-oidc-admin EMAIL|ISS|SUB|idp:GROUP]... [-oidc-allowed-domain D]...
                  [-oidc-trust-email] [-oidc-insecure] [-oidc-groups-claim groups]
                  [-oidc-extra-scope S]... [-oidc-groups-refresh 1h] [-oidc-groups-max-stale D]
                  [-oidc-auth-param K=V]...]
                 [-db postgres://USER@HOST/DB [-db-password-file FILE] -instance-id ID
                  -cluster-url URL [-stun-advertise HOST:PORT] [-cluster-reconfigure] [-relay-mesh=true]]
                 [-update-check-url URL [-update-check=true] | -update-source SRC]
      The relay (GET /v1/relay, WebSocket) and STUN (UDP) let nodes behind NAT
      connect; -relay=false and -stun-listen "" turn them off. Rates default
      to 1 MiB/s per node (burst 4 MiB) and 64 MiB/s in total.
      -oidc-issuer turns on single sign-on: admins listed in -oidc-admin get
      a 12 h token with relnet login, and people enroll their machines with
      relnet up -login. -public-url is where browsers reach this server
      (https, or http on loopback with -oidc-insecure).
      -oidc-groups-claim names the claim with the provider's groups, used as
      idp:<group> inside ACL groups and in -oidc-admin ("" = off).
      -oidc-groups-refresh (M6, default 1h, 0 = off) keeps each person's
      refresh token (offline_access, sealed with the master key) and asks
      the provider for their groups again that often, so leaving a group
      takes effect without signing in again; a person disabled at the
      provider (invalid_grant) loses their nodes (idp_user_inactive) and
      relnet login tokens. Temporary provider errors change nothing unless
      they last longer than -oidc-groups-max-stale. -oidc-auth-param adds
      authorization parameters (Google: access_type=offline and
      prompt=consent).
      With a postgres:// -db (never with a password in it: -db-password-file,
      PGPASSWORD or ~/.pgpass) several instances share one database behind a
      load balancer (GET /healthz); see docs/OPERATIONS-HA.md. With
      -relay-mesh (M6, default on) every instance relays its own nodes and
      forwards to the others over -cluster-url once every live instance
      has it (until then, M5: only the leader relays).
      -update-check-url (M7, no default: without it the control never
      looks) is a latest-release URL (GitHub API format); the leader asks
      once an hour and nodes running an older vX.Y.Z show "update
      available" (relnet nodes list, relnet version -check).
      -update-check=false turns it off with a URL set. Agents never ask.
      -update-source (M8, no default, instead of -update-check-url) is where
      signed releases come from: dir:/path or https://host/manifest.json.
      The leader verifies the signature, keeps the binaries in the database
      and agents run by relnet service update from this server.
  relnet control migrate -from DB -to DB [-db-password-file FILE]
      Copies a whole control database between SQLite and PostgreSQL (either
      way), with every control stopped; the target must be empty.
  relnet control reset-admin-token [-db relnet.db|postgres://...] [-db-password-file FILE] [-yes]
      Lost the admin token: revokes every server admin token (network
      tokens and relnet login tokens stay), creates a new one and prints it
      once. Runs on the server against the database, controls running or
      not; asks [y/N] on a terminal, -yes otherwise. Event api_token.reset.
  relnet control setup-url [-db ...] [-public-url URL]
      Prints a new link that creates the first admin account of the web
      panel (relnet control prints one at start until it exists).
  relnet control reset-password [-db ...] EMAIL
      Sets a new random password for a web panel account and prints it once
      (there is no email recovery); ends the account's sessions.
  relnet control reset-2fa [-db ...] EMAIL
      Turns two-factor sign-in off for a web panel account that lost its
      authenticator app and recovery codes; ends the account's sessions.
  relnet control backup -o FILE [-db relnet.db] [-secret-key-file FILE] [-passphrase-file FILE]
      Copies the SQLite database, the master key and the installer's
      control.env into one new 0600 file, with the control running or not.
      Whoever reads it controls the network: -passphrase-file encrypts it.
  relnet control restore FILE [-db relnet.db] [-secret-key-file FILE] [-passphrase-file FILE]
      Puts a backup in place, with the control stopped, after checking it
      whole; the database and key of before are moved aside, not deleted.

Agent (needs root; one process per network and interface, runs in the foreground):
  relnet up -control URL [-authkey-file FILE] [-name NAME] [-iface NAME]
            [-listen-port 51820] [-endpoint IP:PORT]... [-state-dir DIR] [-insecure]
            [-backend auto|kernel|userspace] [-no-lan-endpoints]
            [-dns auto|off] [-dns-port N] [-login -network NET [-tags a,b]]
            [-advertise-routes CIDR[,CIDR...]] [-advertise-exit-node] [-exit-node-allow-lan]
            [-accept-routes] [-exit-node NAME|IP [-exit-node-strict]] [-snat-subnet-routes=true]
            [-path auto|direct|relay] [-lan-ingress CIDR[,CIDR...]]
            [-exit-node-dns=true] [-exit-node-dns-upstream IP[:PORT]]
      The auth key (only needed on first run) comes from RELNET_AUTH_KEY or
      -authkey-file; whether the node is ephemeral is decided by the key.
      -iface defaults to relnet0 on Linux and the next free utunN on macOS.
      -state-dir defaults to /var/lib/relnet/<iface> (Linux) or
      /Library/Application Support/relnet/<iface> (macOS).
      http:// control URLs are refused unless loopback or -insecure.
      -backend auto = kernel WireGuard + nftables when available (Linux),
      otherwise wireguard-go with relnet's in-process filter.
      NAT traversal (relay, STUN, hole punching) needs the userspace backend:
      behind NAT use -backend userspace; kernel WireGuard only goes direct.
      -no-lan-endpoints keeps LAN addresses from being offered to peers.
      -dns auto answers <node>.<suffix> on the mesh IP (port 53, or another if
      taken) and points the OS at it for that suffix only (systemd-resolved
      on Linux, /etc/resolver on macOS); -dns off turns it off.
      -login enrolls the machine by signing in (SSO) instead of an auth key:
      it prints a URL and a code to confirm in the browser.
      -advertise-routes / -advertise-exit-node make this node a subnet router
      or exit node (Linux; macOS beta, IPv4 only, needs pf's com.apple
      anchors); an admin (relnet routes approve) or the ACL's
      auto_approvers approves them. An exit node with global IPv6 (Linux)
      also offers ::/0 (NAT66) in networks with IPv6. -accept-routes installs the routes others
      offer (never over a connected network); -exit-node sends Internet
      traffic through that node, falling back to the normal connection while
      it is gone unless -exit-node-strict; on Linux, connections opened from
      outside (SSH) keep the normal one. -snat-subnet-routes=false (M7,
      Linux; -snat is its old name) keeps the real source address of what
      the router forwards to and from its routes, in both directions: the
      LAN must route the mesh (and other offices) back to the router
      (relnet routes check-return). The exit node always masquerades.
      -path forces the path to peers (diagnostics).
      -lan-ingress (M6, Linux routers) lets hosts of those prefixes (inside
      -advertise-routes) open connections to mesh nodes the ACL allows
      (src host:/CIDR), masqueraded to this router's mesh IP.
      -exit-node-dns (M6, default on) resolves every name through the exit
      node when it offers DNS; -exit-node-dns-upstream sets the resolvers an
      exit node uses for its clients (default: this machine's).
      Exit code 3: the control server removed this node.
      Exit code 4: the server reports this node's key as reused (possibly
      stolen); the local state is kept for an admin to check.
      Exit code 75: updated (M8); relnet service starts the new binary.
  relnet service install [-authkey-file FILE] -- <relnet up arguments>
  relnet service uninstall [-purge]
  relnet service status [-json]
      M8: relnet up under systemd or launchd, one per machine; needed for
      updates from the control server, with rollback if the new binary is not
      healthy within 60 s. uninstall keeps the node's state unless -purge.
  relnet set [-exit-node NAME|IP|off] [-advertise-exit-node[=false]]
             [-advertise-routes CIDR[,CIDR...]] [-accept-routes[=false]] ...
      Changes only those options of the installed service, keeps the others
      and restarts it; if it does not start, the previous ones come back
      (relnet set -h lists the options).
  relnet exit-node list [-iface NAME] [-state-dir DIR] [-json]
      The exit nodes this machine may use and the one in use.
  relnet down [-iface NAME] [-state-dir DIR] [-leave]
      Brings the interface down and keeps the node and its state;
      -leave also deletes the node from the network and the local state.
  relnet status [-iface NAME] [-state-dir DIR] [-json]
      Per peer: PATH (direct, relay, none, legacy) and RTT. Says DISABLED
      (with why) when an admin or an ACL change took the node out of the network.
      M6: the mesh IPv6 address, LAN ingress, where DNS queries go (exit,
      split domains) and whether the exit node carries IPv6 too.

API client (uses RELNET_API, RELNET_API_TOKEN, RELNET_NETWORK; -json for raw output;
-network NET may be left out: the server's only network is used):
  relnet network create <name> [-policy open|grants]
  relnet network list
  relnet network set-policy <name> open|grants
  relnet network update <name> [-key-rotation 90d|off] [-key-expiry D|off] [-human-key-expiry D|off] [-ipv6 on|off]
                        [-auto-update off|notify|auto]
  relnet network rm <name> [-yes]
      Shows what goes with it (nodes, access, webhooks) and asks to type the
      name; without a terminal, -yes is required. -ipv6 on gives the
      network a /64 of the installation's ULA and each node an address
      with its IPv4 inside (M6 agents only).
  relnet authkey create -network NET [-reusable] [-ephemeral] [-ttl 1h] [-node-ttl D] [-tags a,b]
  relnet authkey list|get|revoke -network NET [<id>]
  relnet authkey rotate -network NET <id> [-grace 0s] [-ttl D]
      A new key with the same configuration; the old one stops working after
      -grace (default at once). The secret is printed once.
  relnet nodes list -network NET
  relnet nodes update -network NET <id|name> [-name NEW] [-tags t1,t2 | -tags ""]
  relnet nodes update -network NET <id|name> -version vX.Y.Z|latest | -cancel
      M8: the agent's update, only to releases signed by relnet's key.
  relnet nodes get|rotate|renew -network NET <id|name>
  relnet nodes disable|enable -network NET <id|name>
  relnet nodes rm -network NET <id|name> [-yes]
      Shows the node (owner, IP, routes it serves) and asks [y/N]; without a
      terminal, -yes is required.
      disable takes a node out of the network without deleting it; enable
      brings it back (refused while its SSO owner is not in the ACL's members).
  relnet access create -network NET -subject S -target T -ports P[,P...] [-ttl 1h] [-description D]
      (T: node:<name>, tag:<tag>, host:<name> or cidr:<prefix>)
  relnet access list -network NET [-status active|expired|revoked] [-subject S]
  relnet access revoke -network NET <id>
  relnet access check -network NET -from node:A|user:EMAIL|agent:X|host:H|LAN-IP -to T -port P
      (T: node:<name or id>, an IPv4 or IPv6 address, host:<name> or autogroup:internet;
      a bare name is a node; -from host:/LAN IP: through a router with -lan-ingress)
      Exit status 0 when allowed, 1 when denied (for scripts and CI).
  relnet access request [-network NET] -target T -ports P[,P...] -reason R [-ttl 1h]
      Ask for access for the agent whose agent token is in
      RELNET_API_TOKEN; somebody who may give access decides within 24 h.
      People ask in the web panel (My access).
  relnet access requests [-network NET] [-status pending|approved|denied|cancelled|expired] [-mine]
      The network's requests; -mine: only those of the agent token in use.
  relnet access approve -network NET <id> [-ports P[,P...]] [-ttl D]
  relnet access deny -network NET <id> [-reason R]
      approve can give fewer ports or less time than asked for, never more;
      the time counts from the approval.
  relnet events [-network NET] [-type T[,T...]] [-f]
  relnet webhook create -network NET -url URL [-events T[,T...]] [-description D] [-disabled]
  relnet webhook list -network NET
  relnet webhook get|enable|disable|delete|test|deliveries -network NET <id>
  relnet dns get -network NET
  relnet dns set|add|rm -network NET <alias> [node:<name>]
  relnet dns set -network NET [-search on|off] [-tag-names on|off] [-exit-dns on|off]
  relnet dns upstream list|add|rm -network NET [<domain> [<server>...]]
      Split DNS (M6): <domain> is answered by <server> (an IP behind a subnet
      router) for the nodes the ACL lets reach <server>:53, through the
      router. -exit-dns off stops exit nodes from resolving for their users.
  relnet acl get|versions -network NET
  relnet acl set|validate -network NET -f FILE [-yes]   (FILE may have // comments)
  relnet acl rollback -network NET [-yes] <version>
      A change that takes people out of members disables their nodes: validate
      lists them, set and rollback ask first (-yes: don't ask).
  relnet token list | create [-network NET [-subject agent:NAME]] [-ttl D] [-description D] | revoke <id>
      create prints the secret once; list never shows it. -subject
      makes an agent token: it can only ask for access, for that identity.
      Revoking it also revokes the access it got by asking.
  relnet token rotate <id> [-grace 1h]
  relnet login | logout | whoami        (SSO; the token is kept in your user config)
  relnet login -token-stdin
      Without SSO (local accounts): create an API token in the web panel
      (Settings, API tokens) and paste it, or pipe it in; it is saved like
      the SSO one. logout forgets it without revoking it.
  relnet users list | rm <id> | refresh <id>
      refresh (M6) asks the provider for the person's groups now.
  relnet routes list -network NET
  relnet routes approve|unapprove -network NET <node> <prefix>[,<prefix>...]   (revoke = unapprove)
  relnet routes site -network NET <node> <1-4294967295|off>
      M8 (4via6): the router's site. Two offices with the same IPv4 network
      get different sites: host:printer@site:8 in the ACL, and the name
      192-168-1-10-via-8.<suffix>. Two routers of one office share its site.
  relnet routes check-return [-iface NAME] [-state-dir DIR] <lan-ip>
      (M7, on a router with -snat-subnet-routes=false, as root) checks that
      <lan-ip> answers through this router and prints the route the LAN
      is missing if not.
  relnet mcp [-api URL] [-token-file FILE]
      A Model Context Protocol server on stdin and stdout, for AI agents:
      list machines, check access, ask for it and see what came of it. Takes
      an agent token, from RELNET_API_TOKEN or a file only its owner reads.
      The join key of an approved request is saved in a file, never shown.
  relnet version [-check]
      This binary's version; -check (M7, uses RELNET_API/RELNET_API_TOKEN,
      server token) also shows the control's and the latest release.
  relnet release status [-json]
      M8: the signed release the control has read from -update-source and
      whether its binaries are stored (server token).
  relnet release sign -key FILE <dir> | verify [-key-pub BASE64] <dir>
      M8, maintainers: sign what scripts/build-release.sh writes, or check
      it (-key-pub: with that key instead of the compiled ones).
  relnet server instances               (control instances and the leader; PostgreSQL)
  relnet server relay                   (relay mode, leader or mesh, and links between instances; M6)

Funnel / public HTTP tunnel:
  relnet server [-domain localhost:8080] [-http :8080] [-control :7000] [-token T]
  relnet http <port|host:port> [-server localhost:7000] [-subdomain NAME] [-token T]
  (the tunnel token can also come from RELNET_TOKEN)
`

// version is the binary's version (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	buildinfo.SetMain(version) // M7: agent_version, relnet version
	if code, done := checkCommand(os.Args[1:], os.Stdout, os.Stderr); done {
		os.Exit(code)
	}
	switch os.Args[1] {
	case "server":
		if len(os.Args) > 2 && os.Args[2] == "instances" {
			runServerInstances(os.Args[3:]) // M5, cluster.go (H)
			return
		}
		if len(os.Args) > 2 && os.Args[2] == "relay" {
			runServerRelay(os.Args[3:]) // M6, relay_status.go (M)
			return
		}
		runServer(os.Args[2:])
	case "http":
		runHTTP(os.Args[2:])
	case "control":
		runControl(os.Args[2:])
	case "network":
		runNetwork(os.Args[2:])
	case "authkey":
		runAuthKey(os.Args[2:])
	case "nodes":
		runNodes(os.Args[2:])
	case "up":
		runUp(os.Args[2:])
	case "down":
		runDown(os.Args[2:])
	case "status":
		runStatus(os.Args[2:])
	case "access":
		runAccess(os.Args[2:])
	case "events":
		runEvents(os.Args[2:])
	case "webhook":
		runWebhook(os.Args[2:])
	// M4
	case "dns":
		runDNS(os.Args[2:])
	case "acl":
		runACL(os.Args[2:])
	case "token":
		runToken(os.Args[2:])
	case "login":
		runLogin(os.Args[2:])
	case "logout":
		runLogout(os.Args[2:])
	case "whoami":
		runWhoami(os.Args[2:])
	case "users":
		runUsers(os.Args[2:])
	// M5
	case "routes":
		if len(os.Args) > 2 && os.Args[2] == "check-return" {
			runRoutesCheckReturn(os.Args[3:]) // M7, routes_check.go (F)
			return
		}
		runRoutes(os.Args[2:]) // routes.go (R)
	// M7
	// M8
	case "release":
		runRelease(os.Args[2:])
	case "service":
		runService(os.Args[2:])
	case "set":
		runSet(os.Args[2:])
	case "exit-node":
		runExitNode(os.Args[2:])
	// Access requests, the MCP server and backups
	case "mcp":
		runMCP(os.Args[2:])
	case "version", "-version", "--version":
		runVersion(os.Args[2:]) // version.go (I)
	default: // checkCommand and knownCommands disagree
		fmt.Fprintf(os.Stderr, "relnet: unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}

func runServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	domain := fs.String("domain", "localhost:8080", "public base domain (tunnels are <name>.<domain>)")
	httpAddr := fs.String("http", ":8080", "public HTTP listen address")
	control := fs.String("control", ":7000", "control listen address for clients")
	token := new(string)
	secretVar(fs, token, "token", "RELNET_TOKEN", "shared auth token (RELNET_TOKEN; empty = no auth)")
	_ = fs.Parse(args)

	if *token == "" {
		log.Print("WARNING: no token set, anyone can open tunnels")
	}
	s := tunnel.NewServer(*domain, *token)
	go func() { log.Fatal(s.ListenControl(*control)) }()
	log.Printf("public HTTP on %s, tunnels at http://<name>.%s", *httpAddr, *domain)
	log.Fatal(http.ListenAndServe(*httpAddr, s))
}

func runHTTP(args []string) {
	fs := flag.NewFlagSet("http", flag.ExitOnError)
	server := fs.String("server", "localhost:7000", "tunnel server control address")
	sub := fs.String("subdomain", "", "requested subdomain (random if empty)")
	token := new(string)
	secretVar(fs, token, "token", "RELNET_TOKEN", "shared auth token (RELNET_TOKEN)")
	// Allow the port before or after flags: `relnet http 3000 -subdomain demo`.
	var target string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	if target == "" {
		target = fs.Arg(0)
	}
	if target == "" {
		fmt.Print(usage)
		os.Exit(2)
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = "localhost:" + target
	}

	c := &tunnel.Client{Server: *server, Token: *token, Subdomain: *sub, Local: target}
	backoff := time.Second
	for {
		start := time.Now()
		err := c.Run()
		log.Printf("disconnected: %v", err)
		if err != nil && (strings.Contains(err.Error(), "invalid") || strings.Contains(err.Error(), "in use")) {
			os.Exit(1)
		}
		if time.Since(start) > 30*time.Second {
			backoff = time.Second
		}
		log.Printf("reconnecting in %s", backoff)
		time.Sleep(backoff)
		backoff = min(backoff*2, 30*time.Second)
	}
}
