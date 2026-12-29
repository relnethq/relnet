package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/releasesig"
)

func runControl(args []string) {
	if len(args) > 0 && args[0] == "migrate" {
		runControlMigrate(args[1:]) // M5, migrate.go (P)
		return
	}
	if len(args) > 0 && args[0] == "reset-admin-token" {
		runControlResetAdminToken(args[1:]) // M5.1, reset_admin.go
		return
	}
	if len(args) > 0 && args[0] == "setup-url" {
		runControlSetupURL(args[1:]) // self-hosted login, accounts.go
		return
	}
	if len(args) > 0 && args[0] == "reset-password" {
		runControlResetPassword(args[1:])
		return
	}
	if len(args) > 0 && args[0] == "reset-2fa" {
		runControlReset2FA(args[1:])
		return
	}
	if len(args) > 0 && args[0] == "backup" {
		runControlBackup(args[1:]) // backup.go
		return
	}
	if len(args) > 0 && args[0] == "restore" {
		runControlRestore(args[1:])
		return
	}
	fs := flag.NewFlagSet("control", flag.ExitOnError)
	listen := fs.String("listen", "localhost:7070", "API listen address")
	dbPath := fs.String("db", "relnet.db", "database: a SQLite path, or postgres://user@host/db (M5; never with a password)")
	// M5: PostgreSQL and several instances (docs/PROTOCOL-M5.md "Cluster").
	dbPasswordFile := fs.String("db-password-file", "", "file holding the PostgreSQL password (or PGPASSWORD / ~/.pgpass)")
	instanceID := fs.String("instance-id", "", "this instance's name in the cluster (default hostname-pid)")
	clusterURL := fs.String("cluster-url", "", "URL other instances use to reach this one (relay proxy; required with PostgreSQL and -relay)")
	stunAdvertise := fs.String("stun-advertise", "", "STUN host:port advertised to nodes, the same on every instance (default <control host>:3478)")
	clusterReconfigure := fs.Bool("cluster-reconfigure", false, "accept a dns suffix, OIDC issuer, relay or secret key different from the cluster's (rewrites them)")
	inactivity := fs.Duration("inactivity", 5*time.Minute, "remove ephemeral nodes after this long without polling")
	sweep := fs.Duration("sweep", time.Second, "how often to expire nodes")
	suffix := fs.String("dns-suffix", "", "domain for node names (<name>.<suffix>) until the network gets its own in the panel (default: the one the database already uses; relnet for a new one)")
	tlsCert := fs.String("tls-cert", "", "TLS certificate (PEM); serve HTTPS with -tls-key (both read again when they change)")
	tlsKey := fs.String("tls-key", "", "TLS private key (PEM)")
	var proxies []netip.Prefix
	fs.Func("trusted-proxy", "IP or CIDR of a reverse proxy whose X-Forwarded-For is trusted (repeatable)", func(v string) error {
		p, err := parsePrefixOrAddr(v)
		if err == nil {
			proxies = append(proxies, p)
		}
		return err
	})
	retention := fs.Duration("event-retention", 7*24*time.Hour, "how long events are kept")
	keyFile := fs.String("secret-key-file", "relnet.key", "master key sealing webhook secrets (created 0600 if missing)")
	allowPrivate := fs.Bool("webhook-allow-private", false, "let webhook URLs resolve to loopback/private/link-local/CGNAT addresses (LAN, labs); refused by default (SSRF)")
	denyPrivate := fs.Bool("webhook-deny-private", true, "deprecated: private webhook destinations are refused by default; =false is -webhook-allow-private")
	relayOn := fs.Bool("relay", true, "serve the relay at GET /v1/relay (NAT traversal)")
	relayURL := fs.String("relay-url", "", "relay URL advertised to nodes (default: relative /v1/relay on the control URL)")
	relayRate := fs.Int("relay-rate", 0, "relay bytes/s per node (0 = 1 MiB/s)")
	relayBurst := fs.Int("relay-burst", 0, "relay burst bytes per node (0 = 4 MiB)")
	relayMaxRate := fs.Int("relay-max-rate", 0, "relay bytes/s for all nodes together (0 = 64 MiB/s)")
	stunListen := fs.String("stun-listen", ":3478", `STUN UDP listen address ("" = off)`)
	panelOn := fs.Bool("panel", true, "serve the web panel at /")
	var of oidcFlags
	fs.StringVar(&of.issuer, "oidc-issuer", "", "OpenID Connect provider URL; turns on SSO (relnet login, relnet up -login)")
	fs.StringVar(&of.clientID, "oidc-client-id", "", "OIDC client ID")
	fs.StringVar(&of.secretFile, "oidc-client-secret-file", "", "file holding the OIDC client secret (never on the command line)")
	fs.Var((*listFlag)(&of.admins), "oidc-admin", `who gets a 12 h server admin token from relnet login: email, "<iss>|<sub>" or idp:<group> (needs -oidc-groups-claim) (repeatable)`)
	fs.BoolVar(&of.trustEmail, "oidc-trust-email", false, "accept emails the provider does not mark as verified")
	fs.Var((*listFlag)(&of.domains), "oidc-allowed-domain", "only emails @DOMAIN may sign in (repeatable)")
	fs.StringVar(&of.publicURL, "public-url", "", "this server's external URL: setup and invitation links of the web panel; required with -oidc-issuer (https unless loopback)")
	fs.BoolVar(&of.insecure, "oidc-insecure", false, "allow http:// issuer and public URL on loopback (tests and demos)")
	fs.StringVar(&of.groupsClaim, "oidc-groups-claim", "groups", `claim with the user's provider groups, for idp: in ACL groups ("" = off)`)
	fs.Var((*listFlag)(&of.extraScopes), "oidc-extra-scope", `scope requested besides "openid email profile", e.g. groups (repeatable)`)
	// M6
	fs.DurationVar(&of.groupsRefresh, "oidc-groups-refresh", time.Hour, "how often each person's provider groups are refreshed with their refresh token (0 = only at sign-in)")
	fs.DurationVar(&of.groupsMaxStale, "oidc-groups-max-stale", 0, "treat a person whose group refresh keeps failing for this long as inactive (0 = never)")
	fs.Func("oidc-auth-param", "extra authorization request parameter K=V, e.g. access_type=offline (repeatable)", func(v string) error {
		k, val, ok := strings.Cut(v, "=")
		if !ok || k == "" {
			return fmt.Errorf("%q is not K=V", v)
		}
		if of.authParams == nil {
			of.authParams = map[string]string{}
		}
		of.authParams[k] = val
		return nil
	})
	relayMesh := fs.Bool("relay-mesh", true, "every instance relays its own nodes and forwards to the others over -cluster-url (PostgreSQL; the cluster switches once every live instance has it; false = M5 leader-only relay)")
	// M7 (PROTOCOL-M7 "Release"): no URL = no check at all.
	updateCheck := fs.Bool("update-check", true, "with -update-check-url: the leader checks once an hour whether a newer relnet release exists (false = never)")
	updateCheckURL := fs.String("update-check-url", "", "latest-release URL to check (e.g. https://api.github.com/repos/<org>/relnet/releases/latest); empty = no update check")
	// M8 (PROTOCOL-M8 "Origen de releases"): signed releases. No default.
	updateSource := fs.String("update-source", "", "where signed releases come from: dir:/path or https://host/manifest.json (binaries next to it); empty = agents are never updated from here")
	var af acmeFlags
	af.register(fs)
	_ = fs.Parse(args)
	if *updateSource != "" && *updateCheckURL != "" {
		log.Fatal("-update-source and -update-check-url exclude each other (the source already says which release is the latest)")
	}
	if af.domain != "" {
		// HTTPS with Let's Encrypt: https on :443 and the public URL of the
		// domain unless given.
		listenSet := false
		fs.Visit(func(f *flag.Flag) { listenSet = listenSet || f.Name == "listen" })
		if !listenSet {
			*listen = ":443"
		}
		if of.publicURL == "" {
			of.publicURL = "https://" + af.domain
		}
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		log.Fatal("-tls-cert and -tls-key go together")
	}
	oidcCfg, err := of.config()
	if err != nil {
		log.Fatalf("relnet control: %v", err)
	}
	if of.publicURL != "" {
		if err := checkPublicURL(of.publicURL); err != nil {
			log.Fatalf("relnet control: %v", err)
		}
	}

	pg := strings.HasPrefix(*dbPath, "postgres://") || strings.HasPrefix(*dbPath, "postgresql://")
	if pg {
		// H14: every instance must share the key; creating one here would
		// split the cluster.
		if _, err := os.Stat(*keyFile); err != nil {
			log.Fatalf("with PostgreSQL -secret-key-file must exist (the same key on every instance): %v", err)
		}
		if *relayOn && *clusterURL == "" {
			log.Fatal("with PostgreSQL and -relay, -cluster-url is required (the relay is proxied to the leader)")
		}
	} else if *dbPasswordFile != "" {
		log.Fatal("-db-password-file is only for a postgres:// -db")
	}
	if err := af.check(*tlsCert, pg); err != nil {
		log.Fatalf("relnet control: %v", err)
	}
	db, err := control.OpenDBWith(*dbPath, control.DBOptions{PasswordFile: *dbPasswordFile})
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	secret, err := loadSecretKey(*keyFile)
	if err != nil {
		log.Fatal(err)
	}
	for name, v := range map[string]int{"-relay-rate": *relayRate, "-relay-burst": *relayBurst, "-relay-max-rate": *relayMaxRate} {
		if v < 0 {
			log.Fatalf("%s must not be negative", name)
		}
	}
	if *suffix, err = control.ResolveDNSSuffix(context.Background(), db, *suffix, pg); err != nil {
		log.Fatalf("relnet control: %v", err)
	}
	srv := control.New(control.Config{
		DB: db, Inactivity: *inactivity, DNSSuffix: *suffix,
		TrustedProxies: proxies, EventRetention: *retention,
		SecretKey: secret, WebhookAllowPrivate: *allowPrivate || !*denyPrivate,
		Relay: control.RelayConfig{
			Enabled: *relayOn, URL: *relayURL,
			RatePerNode: *relayRate, Burst: *relayBurst, MaxRate: *relayMaxRate,
		},
		STUNListen: *stunListen,
		OIDC:       oidcCfg,
		// M5
		InstanceID: *instanceID, ClusterURL: *clusterURL, STUNAdvertise: *stunAdvertise,
		ClusterReconfigure: *clusterReconfigure, Version: version,
		// M6
		RelayMesh: *relayMesh,
		// M7
		UpdateCheck: *updateCheck, UpdateCheckURL: *updateCheckURL,
		UpdateSource: *updateSource, UpdateVerifier: releasesig.Compiled(), // M8
		// Set by the unit the installer writes.
		UpdateRequest: os.Getenv("RELNET_UPDATE_REQUEST"), UpdateStatus: os.Getenv("RELNET_UPDATE_STATUS"),
		PublicURL: of.publicURL, Panel: panelHandler(*panelOn),
		SingleNetwork: true, // one network per server (no flag)
	})
	// H1: an instance whose settings differ from the cluster's (meta), or
	// with a bad -instance-id / -cluster-url, refuses to start.
	if err := srv.ClusterErr(); err != nil {
		log.Fatalf("relnet control: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The port first: what announce prints is only useful once the server
	// can be reached, and a failed bind must not burn the one-time token.
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("relnet control: %v", err)
	}
	announce := func() {
		if err := announceBootstrap(ctx, srv, *keyFile, panelBase(of.publicURL, *listen, *tlsCert != "")); err != nil {
			log.Fatal(err)
		}
	}
	go srv.Run(ctx, *sweep)

	if af.domain != "" {
		if err := af.serve(ctx, ln, srv.Handler(), announce); err != nil {
			log.Fatal(err)
		}
		return
	}

	hs := newHTTPServer(srv.Handler())
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(shutdown)
	}()
	if *tlsCert != "" {
		// A renewed certificate (certbot, the installer's --tls own) is
		// picked up without a restart.
		cr, cerr := newCertReloader(*tlsCert, *tlsKey, certCheckEvery)
		if cerr != nil {
			log.Fatal(cerr)
		}
		hs.TLSConfig = &tls.Config{GetCertificate: cr.GetCertificate, MinVersion: tls.VersionTLS12}
		log.Printf("control API on https://%s (contract at /v1/openapi.yaml)", *listen)
		announce()
		err = hs.ServeTLS(ln, "", "")
	} else {
		log.Printf("control API on http://%s (contract at /v1/openapi.yaml)", *listen)
		if h, _, _ := net.SplitHostPort(*listen); h == "" || !isLoopback(h) {
			log.Print("WARNING: plain HTTP on a non-loopback address: credentials travel in clear; use -tls-cert/-tls-key")
		}
		announce()
		err = hs.Serve(ln)
	}
	if err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

// Timeouts of the control's HTTP servers (S8/B9; variables so tests can
// shorten them). ReadTimeout covers the request's header and body only: once
// the body is read net/http clears the read deadline, so long-polls (the
// netmap's, the events') and the hijacked relay connections (they reset
// their deadlines) are not cut. No WriteTimeout: it would cut the long-polls
// and the binary downloads (update_glue.go sets its own).
var (
	httpReadHeaderTimeout = 10 * time.Second
	httpReadTimeout       = 30 * time.Second
	httpIdleTimeout       = 120 * time.Second
)

// newHTTPServer is an http.Server for relnet control with the timeouts
// above: a client cannot hold a connection by sending its body slowly, nor
// keep idle keep-alive connections open.
func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		IdleTimeout:       httpIdleTimeout,
	}
}

// adminTokenPath is where relnet control writes the server admin token it
// creates (announceBootstrap): next to the master key, in the data
// directory (relnet.key -> relnet.admin-token).
func adminTokenPath(keyFile string) string {
	return strings.TrimSuffix(keyFile, filepath.Ext(keyFile)) + ".admin-token"
}

// announceBootstrap runs once the port is open. A server without any
// server-wide token gets one (an admin of the whole server that does not
// expire): it goes to a 0600 file, never to the log (journald and log
// shippers keep it), and the log says only where. Until the first admin
// account exists, every start also prints a fresh setup link (relnet
// control setup-url prints one too).
func announceBootstrap(ctx context.Context, srv *control.Server, keyFile, panel string) error {
	if token, err := srv.Bootstrap(ctx); err != nil {
		return err
	} else if token != "" {
		path := adminTokenPath(keyFile)
		if err := writeSecretFile(path, token+"\n"); err != nil {
			return fmt.Errorf("write the server admin token: %w", err)
		}
		log.Printf("created a server-wide admin API token in %s (mode 0600): read it there, then delete the file", path)
	}
	if code, err := srv.SetupCode(ctx); err != nil {
		return err
	} else if code != "" {
		log.Printf("no admin account yet; create it in the web panel (link valid until used or the next start):\n\n    %s\n",
			control.SetupURL(panel, code))
	}
	return nil
}

// writeSecretFile writes data to a new file at path with mode 0600 (a
// previous file there is replaced, never written through).
func writeSecretFile(path, data string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// oidcFlags are relnet control's SSO flags (M4).
type oidcFlags struct {
	issuer, clientID, secretFile, publicURL string
	admins, domains                         []string
	trustEmail, insecure                    bool
	// M5
	groupsClaim string
	extraScopes []string
	// M6
	groupsRefresh, groupsMaxStale time.Duration
	authParams                    map[string]string
}

// config checks the flags and returns the SSO config (nil = SSO off).
func (f oidcFlags) config() (*control.OIDCConfig, error) {
	if f.issuer == "" {
		if f.clientID != "" || f.secretFile != "" || len(f.admins) > 0 || len(f.domains) > 0 || f.trustEmail || f.insecure || len(f.extraScopes) > 0 ||
			len(f.authParams) > 0 || f.groupsMaxStale != 0 {
			return nil, errors.New("the -oidc-* flags need -oidc-issuer")
		}
		return nil, nil
	}
	if f.clientID == "" {
		return nil, errors.New("-oidc-issuer needs -oidc-client-id")
	}
	if f.publicURL == "" {
		return nil, errors.New("-oidc-issuer needs -public-url (the URL browsers use to reach this server)")
	}
	for _, fl := range [][2]string{{"-oidc-issuer", f.issuer}, {"-public-url", f.publicURL}} {
		name, raw := fl[0], fl[1]
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, fmt.Errorf("%s %q is not an http(s) URL", name, raw)
		}
		if u.Scheme == "http" && !(f.insecure && isLoopback(u.Hostname())) {
			return nil, fmt.Errorf("%s must be https (http only on loopback with -oidc-insecure)", name)
		}
	}
	if f.insecure {
		for _, raw := range []string{f.issuer, f.publicURL} {
			if u, _ := url.Parse(raw); !isLoopback(u.Hostname()) {
				return nil, errors.New("-oidc-insecure only works with a loopback issuer and public URL")
			}
		}
	}
	if f.groupsClaim == "" {
		// An idp: admin would silently match nobody with the groups off.
		for _, a := range f.admins {
			if strings.HasPrefix(a, "idp:") {
				return nil, fmt.Errorf("-oidc-admin %s needs the groups claim (-oidc-groups-claim is empty)", a)
			}
		}
	}
	if f.groupsRefresh < 0 || f.groupsMaxStale < 0 {
		return nil, errors.New("-oidc-groups-refresh and -oidc-groups-max-stale must not be negative")
	}
	var secret string
	if f.secretFile != "" {
		b, err := os.ReadFile(f.secretFile)
		if err != nil {
			return nil, fmt.Errorf("-oidc-client-secret-file: %w", err)
		}
		secret = strings.TrimSpace(string(b))
	}
	return &control.OIDCConfig{
		Issuer: strings.TrimSuffix(f.issuer, "/"), ClientID: f.clientID, ClientSecret: secret,
		PublicURL: strings.TrimSuffix(f.publicURL, "/"), Admins: f.admins, AllowedDomains: f.domains,
		TrustEmail: f.trustEmail, Insecure: f.insecure,
		GroupsClaim: f.groupsClaim, ExtraScopes: f.extraScopes,
		GroupsRefresh: f.groupsRefresh, GroupsMaxStale: f.groupsMaxStale, AuthParams: f.authParams,
	}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

func parsePrefixOrAddr(v string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP or CIDR", v)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// loadSecretKey reads the 32-byte master key (base64 in the file), creating
// it with mode 0600 on first start.
func loadSecretKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("create secret key: %w", err)
		}
		_, err = fmt.Fprintln(f, base64.StdEncoding.EncodeToString(key))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, fmt.Errorf("write secret key: %w", err)
		}
		log.Printf("created master secret key %s (keep it with the database; without it webhook secrets are lost)", path)
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		log.Printf("WARNING: %s is readable by group/others (mode %v); chmod 600 it", path, fi.Mode().Perm())
	}
	key, err := control.ParseSecretKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}

// apiFlags adds the flags every API client command shares.
func apiFlags(fs *flag.FlagSet) (*cc.Client, *bool) {
	c := &cc.Client{}
	fs.StringVar(&c.BaseURL, "api", envOr("RELNET_API", "http://localhost:7070"), "control API URL (RELNET_API)")
	secretVar(fs, &c.Token, "api-token", "RELNET_API_TOKEN", "API token (RELNET_API_TOKEN; default: the one saved by relnet login)")
	// The flags are parsed later: the saved login is looked up per request.
	c.HTTP = &http.Client{Transport: savedLoginTransport{c}}
	return c, fs.Bool("json", false, "print the raw JSON response")
}

// savedLoginTransport sends the token of relnet login (useSavedLogin) on
// requests that carry none: no -api-token, no RELNET_API_TOKEN.
type savedLoginTransport struct{ c *cc.Client }

func (t savedLoginTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Header.Get("Authorization") == "" {
		x := &cc.Client{BaseURL: t.c.BaseURL}
		if useSavedLogin(x, time.Now()); x.Token != "" {
			r = r.Clone(r.Context())
			r.Header.Set("Authorization", "Bearer "+x.Token)
		}
	}
	return http.DefaultTransport.RoundTrip(r)
}

// secretVar is a string flag that defaults to the environment variable env,
// without -h printing its value as the default.
func secretVar(fs *flag.FlagSet, p *string, name, env, usage string) {
	fs.StringVar(p, name, os.Getenv(env), usage)
	fs.Lookup(name).DefValue = ""
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	if h := failHint(err); h != "" {
		fmt.Fprintln(os.Stderr, h)
	}
	os.Exit(1)
}

// failHint is a next step for errors people hit first: a 401 means no
// credential, or one that expired or was revoked.
func failHint(err error) string {
	var e *cc.Error
	if errors.As(err, &e) && e.Status == http.StatusUnauthorized {
		return "hint: the API token is missing, expired or revoked. Run relnet login (SSO), or create an API token in the web panel\n" +
			"(Settings, API tokens) and save it with relnet login -token-stdin (or set RELNET_API_TOKEN)."
	}
	return ""
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// parseInterleaved lets positional args appear before flags
// (`relnet network create lab -json`).
func parseInterleaved(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		_ = fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func runNetwork(args []string) {
	if len(args) > 0 && args[0] == "set-policy" {
		runNetworkSetPolicy(args[1:])
		return
	}
	if len(args) > 0 && args[0] == "update" {
		runNetworkUpdate(args[1:]) // M4, keyrot.go (K)
		return
	}
	if len(args) > 0 && args[0] == "rm" {
		runNetworkRm(args[1:]) // M6, network_rm.go (K)
		return
	}
	if len(args) == 0 || (args[0] != "create" && args[0] != "list") {
		fmt.Print(usage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet("network "+args[0], flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	policy := fs.String("policy", "", "create: open (default, full mesh) or grants (deny by default)")
	pos := parseInterleaved(fs, args[1:])
	ctx := context.Background()

	if args[0] == "create" {
		if len(pos) != 1 {
			fail(fmt.Errorf("usage: relnet network create <name>"))
		}
		n, err := c.CreateNetworkWith(ctx, cc.NetworkCreate{Name: pos[0], Policy: *policy})
		if err != nil {
			fail(err)
		}
		if *asJSON {
			printJSON(n)
			return
		}
		fmt.Printf("created network %s (%s, policy %s)\n", n.Name, n.ID, n.Policy)
		return
	}
	nets, err := c.ListNetworks(ctx)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(nets)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tPOLICY\tCREATED")
	for _, n := range nets {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", n.ID, n.Name, n.Policy, n.CreatedAt.Format(time.RFC3339))
	}
	tw.Flush()
}

func runAuthKey(args []string) {
	if len(args) > 0 && args[0] != "create" {
		switch args[0] {
		case "list", "get", "revoke", "rotate":
			runAuthKeyM6(args) // M6, authkey.go (K)
			return
		}
	}
	if len(args) == 0 || args[0] != "create" {
		fmt.Print(usage)
		os.Exit(2)
	}
	fs := flag.NewFlagSet("authkey create", flag.ExitOnError)
	c, asJSON := apiFlags(fs)
	network := fs.String("network", os.Getenv("RELNET_NETWORK"), "network ID or name (RELNET_NETWORK)")
	var req cc.AuthKeyCreate
	fs.BoolVar(&req.Reusable, "reusable", false, "allow registering more than one node")
	fs.BoolVar(&req.Ephemeral, "ephemeral", false, "nodes registered with it are ephemeral")
	fs.StringVar(&req.TTL, "ttl", "", "key validity, e.g. 1h or 7d (server default 1h)")
	fs.StringVar(&req.NodeTTL, "node-ttl", "", "lifetime of nodes registered with it")
	fs.StringVar(&req.Description, "description", "", "free text")
	tags := fs.String("tags", "", "comma-separated tags given to its nodes")
	_ = fs.Parse(args[1:])
	requireNetwork(c, network)
	if *tags != "" {
		req.Tags = strings.Split(*tags, ",")
	}
	k, err := c.CreateAuthKey(context.Background(), *network, req)
	if err != nil {
		fail(err)
	}
	if *asJSON {
		printJSON(k)
		return
	}
	kind := "single-use"
	if k.Reusable {
		kind = "reusable"
	}
	if k.Ephemeral {
		kind += ", ephemeral"
	}
	fmt.Fprintf(os.Stderr, "auth key %s (%s), expires %s\n", k.ID, kind, k.ExpiresAt.Format(time.RFC3339))
	fmt.Println(k.Key)
}

func runNodes(args []string) {
	if len(args) > 0 && args[0] == "update" {
		runNodesUpdate(args[1:])
		return
	}
	if len(args) > 0 {
		switch args[0] { // M4
		case "get":
			runNodesGet(args[1:]) // nodes_get.go (D)
			return
		case "rotate":
			runNodesRotate(args[1:]) // keyrot.go (K)
			return
		case "renew":
			runNodesRenew(args[1:]) // keyrot.go (K)
			return
		case "disable": // M5.1, disable.go
			runNodesDisable(args[1:])
			return
		case "enable":
			runNodesEnable(args[1:])
			return
		case "rm": // M6, nodes_rm.go (K)
			runNodesRm(args[1:])
			return
		}
	}
	if len(args) == 0 || args[0] != "list" {
		fmt.Print(usage)
		os.Exit(2)
	}
	runNodesList(args[1:]) // M7, nodes_list.go (I)
}
