// Package control implements relnet's control server, the management layer
// on top of WireGuard: networks, API tokens, auth keys, nodes, access grants
// and the long-polled network map. Its HTTP contract is api/openapi.yaml; the
// CLI uses only that public API.
package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"relnet/internal/installer"
	"strings"
	"sync/atomic"
	"time"

	"relnet/api"
	"relnet/internal/acl"
	"relnet/internal/clock"
	"relnet/internal/oidc"
	"relnet/internal/pgdb"
	"relnet/internal/policy"
	"relnet/internal/relay"
	"relnet/internal/relaymesh"
	"relnet/internal/releasesig"
)

// Config configures a Server. Zero values get sensible defaults.
type Config struct {
	DB *sql.DB
	// Clock is the domain clock (expiries, webhook backoff); tests inject
	// clock/fake. nil = Now if set (M1 compatibility), else the real clock.
	// HTTP long-poll waits always use real time.
	Clock clock.Clock
	// Now is the M1 clock hook; ignored when Clock is set.
	Now func() time.Time
	// Inactivity removes ephemeral nodes that have not polled for this long.
	Inactivity time.Duration
	// DNSSuffix is the domain under which nodes are named (<name>.<suffix>).
	DNSSuffix string
	Logger    *log.Logger

	// TrustedProxies are the peers whose X-Forwarded-For is believed when
	// recording a node's observed_ip. Empty = use RemoteAddr only.
	TrustedProxies []netip.Prefix
	// EventRetention is how long events are kept (default 7 days).
	EventRetention time.Duration
	// SecretKey (32 bytes) seals webhook secrets at rest (AES-256-GCM).
	SecretKey []byte
	// WebhookClient sends webhook deliveries (nil = a default client with a
	// 10 s timeout). Redirects are never followed.
	WebhookClient *http.Client
	// WebhookAllowPrivate turns off the SSRF guard (ssrf.go), which by
	// default refuses webhook URLs that resolve to loopback, private,
	// link-local, CGNAT (the mesh) or otherwise non-public addresses, at
	// creation and again at dial time. For labs and tests, or webhooks to
	// the LAN.
	WebhookAllowPrivate bool

	// Relay configures the relay served at GET /v1/relay (M3). Disabled by
	// default here; `relnet control` enables it (-relay).
	Relay RelayConfig
	// STUNListen is the UDP address of the STUN service (e.g. ":3478"; ""
	// = off unless STUNConn is set).
	STUNListen string
	// STUNConn, if set, is used for STUN instead of listening on STUNListen
	// (tests pass a netsim socket). The server does not close it.
	STUNConn net.PacketConn

	// OIDC turns on single sign-on (M4): admins log in (relnet login) and
	// people enroll their machines (relnet up -login). nil = SSO off (the
	// SSO routes answer 404 oidc_disabled).
	OIDC *OIDCConfig
	// OIDCProvider replaces discovery of OIDC.Issuer (tests inject one
	// built on oidc/oidctest). nil = oidc.Discover at start.
	OIDCProvider oidc.Provider

	// M5 (PROTOCOL-M5 "Database and high availability"). With PostgreSQL
	// (DB from OpenDB("postgres://...")) several instances may share the
	// database; with SQLite there is one instance, always the leader.
	//
	// InstanceID names this instance ("" = hostname-pid); ClusterURL is
	// how the other instances reach it (the relay proxy; required with
	// PostgreSQL and the relay). STUNAdvertise is the STUN address every
	// instance advertises ("" = from STUNListen). ClusterReconfigure
	// overwrites the cluster-wide settings in meta instead of refusing to
	// start when they differ (cluster_config_mismatch).
	InstanceID         string
	ClusterURL         string
	STUNAdvertise      string
	ClusterReconfigure bool
	// Version is the binary's version (GET /v1/server/instances).
	Version string

	// M6 (PROTOCOL-M6 "Relay en malla"): RelayMesh announces capRelayMesh
	// in instances.capabilities; when every live instance does, each one
	// relays its own agents and forwards to the others over
	// /v1/cluster/relay. `relnet control -relay-mesh` (on by default since M6b).
	RelayMesh bool

	// M7 (PROTOCOL-M7 "Release"): the leader checks for a newer relnet
	// release at UpdateCheckURL (e.g. a GitHub
	// /repos/<org>/relnet/releases/latest) every hour; "" = never (no
	// request at all, GET /v1/server/release says "not configured").
	// UpdateCheck turns it off even with a URL (`relnet control
	// -update-check`, default on). UpdateCheckClient makes the requests
	// (nil = a default client with a 10 s timeout; tests inject a
	// transport).
	UpdateCheck       bool
	UpdateCheckURL    string
	UpdateCheckClient *http.Client
	// M8 (PROTOCOL-M8 "Origen de releases"): where signed releases come
	// from: "dir:/path" (a directory with manifest.json, its .sig and the
	// binaries) or "https://…/manifest.json"; "" = none: nothing is read nor
	// requested and no agent can be updated. Exclusive with UpdateCheckURL
	// (`relnet control` refuses both). UpdateCheck=false turns it off too,
	// and UpdateCheckClient makes its requests. UpdateVerifier checks the
	// signatures (nil = the keys compiled into this binary; tests inject
	// releasesig/fake).
	UpdateSource   string
	UpdateVerifier releasesig.Verifier
	// UpdateRequest and UpdateStatus are the files between the control and
	// the updater the installer sets up (self_update.go); "" = this server
	// is not updated from the panel.
	UpdateRequest, UpdateStatus string
	// PublicURL is this server's external URL (self-hosted login): the
	// base of setup and invitation links, and https here makes the panel's
	// session cookie Secure. "" = OIDC.PublicURL if set; without either,
	// links are built by the panel from the address it was opened at.
	PublicURL string
	// Panel serves the web panel at / (internal/panel; nil = off).
	Panel http.Handler

	// SingleNetwork limits the server to one network: once it exists,
	// POST /v1/networks answers 409 network_limit. `relnet control` always
	// sets it (there is no flag); the library default (off) is for tests
	// that check isolation between networks. A database that already holds
	// several networks keeps them, it just cannot gain more.
	SingleNetwork bool
}

// OIDCConfig configures single sign-on with one OpenID Connect provider
// (PROTOCOL-M4 "OIDC").
type OIDCConfig struct {
	Issuer, ClientID, ClientSecret string
	// PublicURL is the control server's external URL; the provider
	// redirects to <PublicURL>/v1/auth/oidc/callback. https unless
	// loopback with Insecure.
	PublicURL string
	// Admins get a server-wide admin token (12 h) from relnet login: an
	// email or, safer, "<iss>|<sub>".
	Admins []string
	// AllowedDomains, if set, are the only email domains that may sign in
	// (exact match after "@").
	AllowedDomains []string
	// TrustEmail accepts emails the provider does not mark verified
	// (Microsoft Entra, Q18).
	TrustEmail bool
	// Insecure allows an http issuer and public URL on loopback (tests and
	// the demo only).
	Insecure bool
	// HTTPClient talks to the provider (nil = a default client with a
	// 10 s timeout).
	HTTPClient *http.Client
	// GroupsClaim is the claim with the user's IdP groups (M5, Q8; "" =
	// groups off). `relnet control` defaults it to "groups".
	GroupsClaim string
	// ExtraScopes are requested besides "openid email profile" (M5: some
	// providers send groups only with a "groups" scope; SP10).
	ExtraScopes []string
	// M6 (PROTOCOL-M6 "Refresco de grupos", Q9): GroupsRefresh is how
	// often the leader refreshes each person's groups with their stored
	// refresh token (0 = off, as in M5; `relnet control` defaults it to
	// 1h); with it on, offline_access is requested. GroupsMaxStale treats
	// a person whose refresh keeps failing for this long as inactive (0 =
	// never, Q23). AuthParams are extra authorization request parameters
	// (Google: access_type=offline, prompt=consent; Q25).
	GroupsRefresh  time.Duration
	GroupsMaxStale time.Duration
	AuthParams     map[string]string
}

// RelayConfig configures the embedded relay. Rates are bytes per second;
// zero values get the defaults in brackets.
type RelayConfig struct {
	Enabled bool
	// URL advertised in NetMap.relays ("" = relative "/v1/relay", resolved
	// by agents against their control URL).
	URL         string
	RatePerNode int           // per node [1 MiB/s]
	Burst       int           // per-node bucket [4 MiB]
	MaxRate     int           // all relay traffic together [64 MiB/s]
	MaxConns    int           // [10000]
	Idle        time.Duration // close after this long without traffic [2 min]
}

// Relay defaults.
const (
	DefaultRelayRate     = 1 << 20
	DefaultRelayBurst    = 4 << 20
	DefaultRelayMaxRate  = 64 << 20
	DefaultRelayMaxConns = 10000
	DefaultRelayIdle     = 2 * time.Minute
)

// relayJSON is the Relay schema (NetMap.relays).
type relayJSON struct {
	ID   string   `json:"id"`
	URL  string   `json:"url"`
	STUN []string `json:"stun"`
}

// Frozen signatures of the M4 glue files (streams change
// bodies, never these). dns_glue.go (D), acl_glue.go (A), keyrot_glue.go
// (K), sso_glue.go and users.go (S).
var (
	// D
	_ func(*Server)                                                                                            = (*Server).initDNS
	_ func(*Server, *http.Request, *caller) (int, any, error)                                                  = (*Server).getDNS
	_ func(*Server, *http.Request, *caller) (int, any, error)                                                  = (*Server).putDNS
	_ func(*Server, context.Context, querier, *networkRow, *nodeRow, []netmapPeerJSON) (*netmapDNSJSON, error) = (*Server).netmapDNS
	_ func(*Server, context.Context, querier, int64, string) (bool, error)                                     = (*Server).nameTaken

	// A
	_ func(*Server)                                                           = (*Server).initACL
	_ func(*Server, *http.Request, *caller) (int, any, error)                 = (*Server).getACL
	_ func(*Server, *http.Request, *caller) (int, any, error)                 = (*Server).putACL
	_ func(*Server, *http.Request, *caller) (int, any, error)                 = (*Server).validateACL
	_ func(*Server, *http.Request, *caller) (int, any, error)                 = (*Server).listACLVersions
	_ func(*Server, *http.Request, *caller) (int, any, error)                 = (*Server).getACLVersion
	_ func(*Server, *http.Request, *caller) (int, any, error)                 = (*Server).rollbackACL
	_ func(*Server, context.Context, querier, int64) ([]policy.Grant, error)  = (*Server).aclGrants
	_ func(*Server, context.Context, querier, int64) (*acl.Doc, int64, error) = (*Server).currentACL

	// K
	_ func(*Server)                                                        = (*Server).initKeyRot
	_ func(*Server, *http.Request, *caller) (int, any, error)              = (*Server).selfRotate
	_ func(*Server, *http.Request, *caller) (int, any, error)              = (*Server).rotateNode
	_ func(*Server, *http.Request, *caller) (int, any, error)              = (*Server).renewNode
	_ func(*Server, *http.Request, *caller) (int, any, error)              = (*Server).rotateAPIToken
	_ func(*Server, *networkRow, time.Time, bool) *time.Time               = (*Server).keyExpiresAt
	_ func(*Server, context.Context, *sql.Tx, *networkRow) error           = (*Server).keyExpiryChanged
	_ func(*Server, context.Context, querier, int64, string) (bool, error) = (*Server).keyRetired
	_ func(*Server, context.Context, *nodeRow) error                       = (*Server).keyRotCommit
	_ func(*Server, *http.Request, []byte) error                           = (*Server).keyRotReuse
	_ func(*Server, context.Context) error                                 = (*Server).sweepKeys
	_ func(*Server, *nodeRow, *networkRow) netmapKeyJSON                   = (*Server).netmapKey

	// S
	_ func(*Server)                                           = (*Server).initSSO
	_ func(*Server, http.ResponseWriter, *http.Request)       = (*Server).authLogin
	_ func(*Server, http.ResponseWriter, *http.Request)       = (*Server).authLoginToken
	_ func(*Server, http.ResponseWriter, *http.Request)       = (*Server).registerInteractive
	_ func(*Server, http.ResponseWriter, *http.Request)       = (*Server).pollInteractive
	_ func(*Server, *http.Request, *caller) (int, any, error) = (*Server).selfReauth
	_ func(*Server, http.ResponseWriter, *http.Request)       = (*Server).oidcStart
	_ func(*Server, http.ResponseWriter, *http.Request)       = (*Server).oidcCallback
	_ func(*Server, http.ResponseWriter, *http.Request)       = (*Server).loginApprove
	_ func(*Server, http.ResponseWriter, *http.Request)       = (*Server).loginDeny
	_ func(*Server, context.Context) error                    = (*Server).sweepLogins
	_ func(*Server, *http.Request, *caller) (int, any, error) = (*Server).listUsers
	_ func(*Server, *http.Request, *caller) (int, any, error) = (*Server).getUser
	_ func(*Server, *http.Request, *caller) (int, any, error) = (*Server).deleteUser
	_ func(*Server, *http.Request, *caller) (int, any, error) = (*Server).whoami
)

// Frozen signatures of the M5 glue files (streams change
// bodies, never these). cluster_glue.go (H), routes_glue.go (R),
// groups_glue.go (G), store_pg.go (P), dns_glue.go additions (N).
var (
	// H
	_ func(*Server)                                           = (*Server).initCluster
	_ func(*Server, context.Context)                          = (*Server).runCluster
	_ func(*Server, context.Context, *sql.Tx, []string) error = (*Server).busPublish
	_ func(*Server, context.Context, string) error            = (*Server).busSend
	_ func(*Server, context.Context, func(context.Context))   = (*Server).leaderOnly
	_ func(*Server) bool                                      = (*Server).isLeader
	_ func(*Server) int64                                     = (*Server).leaderEpoch
	_ func(*Server, http.ResponseWriter, *http.Request) bool  = (*Server).relayRoute
	_ func(*Server) string                                    = (*Server).instanceID
	_ func(*Server, http.ResponseWriter, *http.Request)       = (*Server).healthz
	_ func(*Server, *http.Request, *caller) (int, any, error) = (*Server).listInstances

	// R
	_ func(*Server)                                                                          = (*Server).initRoutes
	_ func(*Server, context.Context, *sql.Tx, *txState, *nodeRow, []string) error            = (*Server).routesAdvertised
	_ func(*Server, context.Context, *sql.Tx, *txState, map[int64]map[int64]bool) error      = (*Server).routesNodesRemoved
	_ func(*Server, context.Context, querier, ...*nodeRow) error                             = (*Server).fillNodeRoutes
	_ func(*Server, context.Context, querier, int64, *policyInput) error                     = (*Server).policyRoutes
	_ func(*Server, context.Context, querier, *nodeRow, []policy.View, *netMapJSON) error    = (*Server).netmapRoutes
	_ func(*Server, context.Context) error                                                   = (*Server).sweepRoutes
	_ func(*Server, context.Context, querier, int64, string) (string, error)                 = (*Server).routeTargetProblem
	_ func(*Server, context.Context, querier, *policyInput, *acl.Doc) ([]acl.Problem, error) = (*Server).aclRouteProblems
	_ func(*Server, *http.Request, *caller) (int, any, error)                                = (*Server).listRoutes
	_ func(*Server, *http.Request, *caller) (int, any, error)                                = (*Server).putNodeRoutes

	// G
	_ func(*Server)                                                                    = (*Server).initGroups
	_ func(*Server, context.Context, *sql.Tx, *txState, int64, []string, string) error = (*Server).userGroupsSeen
	_ func(*Server, context.Context, querier, *acl.Doc) (*acl.Doc, error)              = (*Server).aclResolve
	_ func(*Server, context.Context, querier) (int64, error)                           = (*Server).idpGroupsVersion
	_ func(*Server, *userJSON, []string) bool                                          = (*Server).isOIDCAdmin

	// N
	_ func(*Server, *accessRow, bool) *string = (*Server).accessAddress

	// P
	_ func(*Server, error) bool                     = (*Server).retryable
	_ func(*Server, error) bool                     = (*Server).insertRace
	_ func(*Server, context.Context, *sql.Tx) error = (*Server).lockEvents
	_ func(*Server, string) string                  = (*Server).sqlTagMatch
	_ func(*Server, string, string) string          = (*Server).sqlJSONField
	_ func(*Server, string, string) string          = (*Server).sqlMax
)

// Frozen signatures of the M6 glue files (streams change
// bodies, never these). relaymesh_glue.go (M), groups_refresh_glue.go and
// users.go (G), ipv6_glue.go (V), lan_glue.go (A), dns_glue.go (D),
// authkeys_rotate.go (K). stripForCaps (nodes.go) is F0's, frozen.
var (
	// M
	_ func(*Server)                                           = (*Server).initRelayMesh
	_ func(*Server) relay.Remote                              = (*Server).relayRemote
	_ func(*Server) string                                    = (*Server).relayMode
	_ func(*Server, context.Context, []liveInstance)          = (*Server).relayMeshHeartbeat
	_ func(*Server) int                                       = (*Server).relayLinksUp
	_ func(*Server) []relaymesh.LinkStats                     = (*Server).relayLinkStats
	_ func(*Server, http.ResponseWriter, *http.Request)       = (*Server).clusterRelayHandler
	_ func(*Server, *http.Request, *caller) (int, any, error) = (*Server).relayStatus

	// G
	_ func(*Server, context.Context, *sql.Tx, *txState, int64, string) error = (*Server).storeRefreshToken
	_ func(*Server, context.Context) error                                   = (*Server).sweepGroups
	_ func(*Server, *http.Request, *caller) (int, any, error)                = (*Server).refreshUserGroups

	// V
	_ func(*Server, context.Context, *sql.Tx, int64, string) (sql.NullString, error)                                 = (*Server).allocateIP6
	_ func(*Server, context.Context, *sql.Tx, *txState, *networkRow, bool) error                                     = (*Server).networkIPv6
	_ func(*Server, *networkRow) *string                                                                             = (*Server).networkIP6Prefix
	_ func(*Server, context.Context, querier, int64, *policyInput) error                                             = (*Server).policyIPv6
	_ func(*Server, context.Context, querier, *networkRow, *nodeRow, *policyInput, []policy.View, *netMapJSON) error = (*Server).netmapIPv6

	// A
	_ func(*Server, context.Context, *sql.Tx, *txState, *nodeRow, []string) error                       = (*Server).lanIngressAdvertised
	_ func(*Server, context.Context, querier, int64, *policyInput) error                                = (*Server).policyLANIngress
	_ func(*Server, context.Context, querier, *nodeRow, *policyInput, []policy.View, *netMapJSON) error = (*Server).netmapLANIngress

	// D
	_ func(*Server, context.Context, querier, int64, *policyInput) error                                             = (*Server).policyDNS
	_ func(*Server, context.Context, querier, *networkRow, *nodeRow, *policyInput, []policy.View, *netMapJSON) error = (*Server).netmapDNSForward

	// K
	_ func(*Server, *http.Request, *caller) (int, any, error) = (*Server).rotateAuthKey

	// F0 (frozen)
	_ func(*Server, *nodeRow, *netMapJSON) = (*Server).stripForCaps
)

// Frozen signatures of the M7 glue files (streams change
// bodies, never these). inventory_glue.go and release_glue.go (I),
// site_glue.go (A). stripForCaps keeps its M6 signature (lan_src, F0).
var (
	// I
	_ func(*Server, context.Context, *sql.Tx, *nodeRow, inventoryReport) error = (*Server).inventorySeen
	_ func(*nodeRow) *string                                                   = managedBy
	_ func(*Server)                                                            = (*Server).initRelease
	_ func(*Server, context.Context)                                           = (*Server).runReleaseCheck
	_ func(*Server, *string) bool                                              = (*Server).updateAvailable
	_ func(*Server, *http.Request, *caller) (int, any, error)                  = (*Server).getRelease

	// A
	_ func(*Server, context.Context, *sql.Tx, *txState, *nodeRow, *bool) error                          = (*Server).snatRoutesSeen
	_ func(*Server, context.Context, querier, int64, *policyInput) error                                = (*Server).policySite
	_ func(*Server, context.Context, querier, *nodeRow, *policyInput, []policy.View, *netMapJSON) error = (*Server).netmapSite
)

// Frozen signatures of the M8 glue files (streams change
// bodies, never these). update_glue.go and blobs_glue.go (R), site6_glue.go
// and via_glue.go (A), relay_rekey.go (K). stripForCaps keeps its signature.
var (
	// R
	_ func(*Server)                                                                                = (*Server).initUpdates
	_ func(*Server, context.Context)                                                               = (*Server).runUpdates
	_ func(*Server, *nodeRow) *string                                                              = (*Server).updateBlocked
	_ func(*Server, context.Context, *sql.Tx, *txState, *nodeRow, *updateReport) error             = (*Server).updateSeen
	_ func(*Server, context.Context, querier, *nodeRow, *netMapJSON) error                         = (*Server).updateForMap
	_ func(*Server, context.Context, querier) (manifest *string, cached, verified bool, err error) = (*Server).releaseStored
	_ func(*Server, *http.Request, *caller) (int, any, error)                                      = (*Server).requestUpdate
	_ func(*Server, *http.Request, *caller) (int, any, error)                                      = (*Server).cancelUpdate
	_ func(*Server, http.ResponseWriter, *http.Request, *nodeRow)                                  = (*Server).updateBinary

	// A
	_ func(*Server, context.Context, querier, int64, *policyInput) error                                = (*Server).policySite6
	_ func(*Server, context.Context, querier, int64, *policyInput) error                                = (*Server).policyVia
	_ func(*Server, context.Context, *sql.Tx, *txState, *nodeRow, *int64) error                         = (*Server).siteForRoutes
	_ func(*Server, context.Context, querier, *nodeRow, *policyInput, []policy.View, *netMapJSON) error = (*Server).viaForMap

	// K
	_ func(*Server, [][2][32]byte) = (*Server).onNodesRekeyed
)

// Frozen signatures of relay_glue.go (stream A changes bodies, never these).
var (
	_ func(*Server)                                     = (*Server).initRelay
	_ func(*Server, context.Context)                    = (*Server).runRelay
	_ func(*Server, context.Context)                    = (*Server).runSTUN
	_ func(*Server, http.ResponseWriter, *http.Request) = (*Server).relayHandler
	_ func(*Server, [][32]byte)                         = (*Server).onNodesRemoved
	_ func(*Server) []relayJSON                         = (*Server).relaysJSON
)

type Server struct {
	db         *sql.DB
	clock      clock.Clock
	singleNet  bool // Config.SingleNetwork
	now        func() time.Time
	inactivity time.Duration
	suffix     string
	log        *log.Logger
	notify     notifier // netmap long-polls, keyed by network pk
	evNotify   notifier // event long-polls, keyed by network pk or evAny

	trustedProxies     []netip.Prefix
	eventRetention     time.Duration
	secretKey          []byte
	webhookClient      *http.Client
	webhookDenyPrivate bool // !Config.WebhookAllowPrivate

	wh  *webhookState // webhook_delivery.go (stream D)
	pol *policyState  // policy_glue.go (stream C)

	relayCfg   RelayConfig    // defaults applied
	stunListen string         // Config.STUNListen
	stunConn   net.PacketConn // Config.STUNConn
	relay      *relayState    // relay_glue.go (M3 stream A)
	// visibleToCalls counts visibleTo calls (tests check the relay's hot
	// path does no SQL).
	visibleToCalls atomic.Int64
	// inputs caches loadPolicyInput for the maps and the relay
	// (sharedPolicyInput).
	inputs policyInputCache
	// selfLimit rate-limits visible PATCH /v1/self changes (self.go).
	selfLimit patchLimiter

	// M4 stream state, created by the init hooks from New.
	oidcCfg      *OIDCConfig   // Config.OIDC (nil = SSO off)
	oidcProvider oidc.Provider // Config.OIDCProvider, or discovered by initSSO
	dns          *dnsState     // dns_glue.go (D)
	acl          *aclState     // acl_glue.go (A)
	keyrot       *keyRotState  // keyrot_glue.go (K)
	sso          *ssoState     // sso_glue.go (S)

	// M5. dialect is dialectSQLite or dialectPostgres (store_pg.go; only
	// store_pg.go and txstate.go read it). txRetries counts transactions
	// run again (tests, metrics).
	dialect   string
	txRetries atomic.Int64
	// writeSem (capacity 1) queues this process's s.tx writers before they
	// take a connection (PostgreSQL, store_pg.go beginWrite).
	writeSem      chan struct{}
	stunAdvertise string        // Config.STUNAdvertise
	clusterCfg    clusterConfig // Config.Instance*, Cluster*, Version
	cluster       *clusterState // cluster_glue.go (H)
	routes        *routesState  // routes_glue.go (R)
	groups        *groupsState  // groups_glue.go (G)

	// M6. relayMesh is stream M's state (relaymesh_glue.go; nil = off).
	relayMeshOn bool            // Config.RelayMesh
	relayMesh   *relayMeshState // relaymesh_glue.go (M)

	// M7. releaseCfg is Config.UpdateCheck*; release is stream I's state
	// (release_glue.go; created by initRelease).
	releaseCfg releaseConfig
	release    *releaseState

	// M8. updates is stream R's state (update_glue.go; created by
	// initUpdates); updateSource and updateVerifier are Config's.
	updateSource string
	// Config.UpdateRequest and UpdateStatus (self_update.go).
	updateRequest, updateStatus string
	updateVerifier              releasesig.Verifier
	updates                     *updateState

	// Self-hosted login (local_auth.go) and the web panel.
	basePublicURL string
	panel         http.Handler
	local         *localState
}

// releaseConfig is the M7 release check configuration (Config).
type releaseConfig struct {
	on     bool // Config.UpdateCheck && Config.UpdateCheckURL != ""
	url    string
	client *http.Client
}

// clusterConfig is the M5 instance configuration (Config).
type clusterConfig struct {
	instanceID  string
	url         string
	reconfigure bool
	version     string
}

const (
	meshCIDR              = "100.64.0.0/10"
	idempotencyTTL        = 24 * time.Hour
	defaultEventRetention = 7 * 24 * time.Hour
)

func New(cfg Config) *Server {
	s := &Server{
		db:                 cfg.DB,
		clock:              cfg.Clock,
		inactivity:         cfg.Inactivity,
		suffix:             cfg.DNSSuffix,
		log:                cfg.Logger,
		notify:             newNotifier(),
		evNotify:           newNotifier(),
		trustedProxies:     cfg.TrustedProxies,
		eventRetention:     cfg.EventRetention,
		secretKey:          cfg.SecretKey,
		webhookClient:      cfg.WebhookClient,
		webhookDenyPrivate: !cfg.WebhookAllowPrivate,
		relayCfg:           cfg.Relay,
		stunListen:         cfg.STUNListen,
		stunConn:           cfg.STUNConn,
		oidcCfg:            cfg.OIDC,
		oidcProvider:       cfg.OIDCProvider,
		dialect:            dialectSQLite,
		stunAdvertise:      cfg.STUNAdvertise,
		writeSem:           make(chan struct{}, 1),
		basePublicURL:      strings.TrimSuffix(cfg.PublicURL, "/"),
		panel:              cfg.Panel,
		singleNet:          cfg.SingleNetwork,
		clusterCfg: clusterConfig{instanceID: cfg.InstanceID, url: cfg.ClusterURL,
			reconfigure: cfg.ClusterReconfigure, version: cfg.Version},
		relayMeshOn: cfg.RelayMesh,
		releaseCfg: releaseConfig{on: cfg.UpdateCheck && cfg.UpdateCheckURL != "", url: cfg.UpdateCheckURL,
			client: cfg.UpdateCheckClient},
		updateVerifier: cfg.UpdateVerifier,
	}
	if cfg.UpdateCheck {
		s.updateSource = cfg.UpdateSource
		s.updateRequest, s.updateStatus = cfg.UpdateRequest, cfg.UpdateStatus
	}
	if s.updateVerifier == nil {
		s.updateVerifier = releasesig.Compiled()
	}
	if s.db != nil && pgdb.Is(s.db) {
		s.dialect = dialectPostgres
	}
	switch {
	case s.clock != nil:
		s.now = s.clock.Now
	case cfg.Now != nil:
		s.now = cfg.Now
		s.clock = clock.Real()
	default:
		s.clock = clock.Real()
		s.now = s.clock.Now
	}
	if s.inactivity == 0 {
		s.inactivity = 5 * time.Minute
	}
	if s.suffix == "" {
		s.suffix = "mesh"
	}
	if s.log == nil {
		s.log = log.Default()
	}
	if s.eventRetention == 0 {
		s.eventRetention = defaultEventRetention
	}
	rc := &s.relayCfg
	if rc.RatePerNode == 0 {
		rc.RatePerNode = DefaultRelayRate
	}
	if rc.Burst == 0 {
		rc.Burst = DefaultRelayBurst
	}
	if rc.MaxRate == 0 {
		rc.MaxRate = DefaultRelayMaxRate
	}
	if rc.MaxConns == 0 {
		rc.MaxConns = DefaultRelayMaxConns
	}
	if rc.Idle == 0 {
		rc.Idle = DefaultRelayIdle
	}
	s.initPolicy()
	s.initWebhooks()
	s.initRelay()
	s.initDNS()
	s.initACL()
	s.initKeyRot()
	s.initSSO()
	s.initCluster()
	s.initRoutes()
	s.initGroups()
	s.initRelayMesh()
	s.initIPv6()
	s.initRelease()
	s.initUpdates()
	s.initLocal()
	return s
}

// Handler returns the HTTP API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(api.OpenAPI)
	})

	mux.Handle("GET /v1/networks", s.anyPermission(s.listNetworks))
	mux.Handle("POST /v1/networks", s.admin(s.createNetwork))
	mux.Handle("GET /v1/networks/{network}", s.anyPermission(s.getNetwork))
	mux.Handle("PATCH /v1/networks/{network}", s.can(permSettingsWrite, s.updateNetwork))
	mux.Handle("DELETE /v1/networks/{network}", s.admin(s.deleteNetwork))

	mux.Handle("GET /v1/api-tokens", s.admin(s.listAPITokens))
	mux.Handle("POST /v1/api-tokens", s.admin(s.createAPIToken))
	mux.Handle("DELETE /v1/api-tokens/{id}", s.admin(s.deleteAPIToken))

	mux.Handle("GET /v1/networks/{network}/auth-keys", s.can(permKeysRead, s.listAuthKeys))
	mux.Handle("POST /v1/networks/{network}/auth-keys", s.can(permKeysWrite, s.createAuthKey))
	mux.Handle("GET /v1/networks/{network}/auth-keys/{id}", s.can(permKeysRead, s.getAuthKey))
	mux.Handle("DELETE /v1/networks/{network}/auth-keys/{id}", s.can(permKeysWrite, s.revokeAuthKey))

	// M4 (api/openapi.yaml 0.4.0)
	mux.Handle("GET /v1/networks/{network}/dns", s.can(permDNSRead, s.getDNS))
	mux.Handle("PUT /v1/networks/{network}/dns", s.can(permDNSWrite, s.putDNS))

	mux.Handle("GET /v1/networks/{network}/acl", s.can(permPolicyRead, s.getACL))
	mux.Handle("PUT /v1/networks/{network}/acl", s.can(permPolicyWrite, s.putACL))
	mux.Handle("POST /v1/networks/{network}/acl/validate", s.can(permPolicyRead, s.validateACL))
	mux.Handle("GET /v1/networks/{network}/acl/versions", s.can(permPolicyRead, s.listACLVersions))
	mux.Handle("GET /v1/networks/{network}/acl/versions/{version}", s.can(permPolicyRead, s.getACLVersion))
	mux.Handle("POST /v1/networks/{network}/acl/rollback", s.can(permPolicyWrite, s.rollbackACL))

	mux.Handle("POST /v1/networks/{network}/nodes/{id}/rotate", s.can(permMachinesWrite, s.rotateNode))
	mux.Handle("POST /v1/networks/{network}/nodes/{id}/renew", s.can(permMachinesWrite, s.renewNode))
	mux.Handle("POST /v1/api-tokens/{id}/rotate", s.admin(s.rotateAPIToken))
	mux.Handle("POST /v1/self/rotate", s.withNode(s.selfRotate))

	mux.HandleFunc("POST /v1/auth/login", s.authLogin)
	mux.HandleFunc("POST /v1/auth/login/{id}/token", s.authLoginToken)
	mux.HandleFunc("POST /v1/auth/login/{id}/approve", s.loginApprove)
	mux.HandleFunc("POST /v1/auth/login/{id}/deny", s.loginDeny)
	mux.HandleFunc("GET /v1/auth/oidc/start", s.oidcStart)
	mux.HandleFunc("GET /v1/auth/oidc/callback", s.oidcCallback)
	mux.HandleFunc("POST /v1/register/interactive", s.registerInteractive)
	mux.HandleFunc("GET /v1/register/interactive/{id}", s.pollInteractive)
	mux.Handle("POST /v1/self/reauth", s.withNode(s.selfReauth))
	mux.Handle("GET /v1/users", s.canSrv(permUsersRead, s.listUsers))
	mux.Handle("GET /v1/users/{id}", s.canSrv(permUsersRead, s.getUser))
	mux.Handle("DELETE /v1/users/{id}", s.canSrv(permUsersWrite, s.deleteUser))
	mux.Handle("PATCH /v1/users/{id}", s.adminSrv(s.updateUser))
	// Accounts (account.go)
	mux.Handle("POST /v1/users/{id}/password-reset", s.adminSrv(s.createPasswordReset))
	mux.HandleFunc("POST /v1/password-resets/lookup", s.public(s.lookupPasswordReset))
	mux.HandleFunc("POST /v1/password-resets/accept", s.public(s.acceptPasswordReset))
	mux.Handle("POST /v1/me/totp", s.member(s.startMyTOTP))
	mux.Handle("POST /v1/me/totp/confirm", s.member(s.confirmMyTOTP))
	mux.Handle("POST /v1/me/totp/disable", s.member(s.disableMyTOTP))
	mux.Handle("DELETE /v1/users/{id}/totp", s.adminSrv(s.resetUserTOTP))
	mux.Handle("GET /v1/me/sessions", s.member(s.listMySessions))
	mux.Handle("DELETE /v1/me/sessions", s.member(s.endMyOtherSessions))
	mux.Handle("DELETE /v1/me/sessions/{id}", s.member(s.endMySession))
	// Custom roles (roles.go)
	mux.Handle("GET /v1/roles", s.canSrv(permUsersRead, s.listRoles))
	mux.Handle("POST /v1/roles", s.adminSrv(s.createRole))
	mux.Handle("PATCH /v1/roles/{id}", s.adminSrv(s.updateRole))
	mux.Handle("DELETE /v1/roles/{id}", s.adminSrv(s.deleteRole))
	mux.Handle("GET /v1/whoami", s.anyToken(s.whoami))

	mux.Handle("GET /v1/networks/{network}/nodes", s.can(permMachinesRead, s.listNodes))
	mux.Handle("GET /v1/networks/{network}/nodes/{id}", s.can(permMachinesRead, s.getNode))
	mux.Handle("PATCH /v1/networks/{network}/nodes/{id}", s.can(permMachinesWrite, s.updateNode))
	mux.Handle("DELETE /v1/networks/{network}/nodes/{id}", s.can(permMachinesWrite, s.deleteNode))

	mux.Handle("GET /v1/networks/{network}/access", s.can(permAccessRead, s.listAccess))
	mux.Handle("POST /v1/networks/{network}/access", s.can(permAccessWrite, s.createAccess))
	mux.Handle("POST /v1/networks/{network}/access/check", s.can(permAccessRead, s.checkAccess))
	mux.Handle("GET /v1/networks/{network}/access/{id}", s.can(permAccessRead, s.getAccess))
	mux.Handle("DELETE /v1/networks/{network}/access/{id}", s.can(permAccessWrite, s.revokeAccess))
	mux.Handle("PATCH /v1/networks/{network}/access/{id}", s.can(permAccessWrite, s.updateAccess))

	mux.Handle("POST /v1/register", s.withAuthKey(s.register))
	mux.Handle("GET /v1/self", s.withNode(s.getSelf))
	mux.Handle("PATCH /v1/self", s.withNode(s.patchSelf))
	mux.Handle("DELETE /v1/self", s.withNode(s.leave))
	mux.Handle("GET /v1/self/netmap", s.withNode(s.netmap))
	mux.HandleFunc("GET /v1/relay", s.relayHandler)

	mux.Handle("GET /v1/events", s.can(permActivityRead, s.listEvents))

	// M5 (api/openapi.yaml 0.6.0)
	mux.Handle("GET /v1/networks/{network}/routes", s.can(permRoutesRead, s.listRoutes))
	mux.Handle("PUT /v1/networks/{network}/nodes/{id}/routes", s.can(permRoutesWrite, s.putNodeRoutes))
	// M5.1 (api/openapi.yaml 0.7.0)
	mux.Handle("POST /v1/networks/{network}/nodes/{id}/disable", s.can(permMachinesWrite, s.disableNodeHandler))
	mux.Handle("POST /v1/networks/{network}/nodes/{id}/enable", s.can(permMachinesWrite, s.enableNodeHandler))
	mux.Handle("GET /v1/server/instances", s.canSrv(permServerRead, s.listInstances))
	mux.HandleFunc("GET /healthz", s.healthz)
	// M6 (api/openapi.yaml 0.8.0)
	mux.Handle("POST /v1/networks/{network}/auth-keys/{id}/rotate", s.can(permKeysWrite, s.rotateAuthKey))
	mux.Handle("POST /v1/users/{id}/refresh", s.canSrv(permUsersWrite, s.refreshUserGroups))
	mux.Handle("GET /v1/server/relay", s.canSrv(permServerRead, s.relayStatus))
	mux.HandleFunc("GET /v1/cluster/relay", s.clusterRelayHandler)
	// M7 (api/openapi.yaml 0.9.0)
	mux.Handle("GET /v1/server/release", s.canSrv(permServerRead, s.getRelease))
	mux.Handle("PATCH /v1/server/release", s.adminSrv(s.setUpdateCheck))
	mux.Handle("POST /v1/server/update", s.adminSrv(s.updateServer))

	// M8 (api/openapi.yaml 0.11.0)
	mux.Handle("POST /v1/networks/{network}/nodes/{id}/update", s.can(permMachinesWrite, s.requestUpdate))
	mux.Handle("DELETE /v1/networks/{network}/nodes/{id}/update", s.can(permMachinesWrite, s.cancelUpdate))
	mux.HandleFunc("GET /v1/self/update/binary", func(w http.ResponseWriter, r *http.Request) {
		n, err := s.nodeFromBearer(r)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		s.updateBinary(w, r, n)
	})

	// API 0.13.0 (api/openapi.yaml): access requests (access_requests.go).
	// What an agent token may use is in agentRoutes too (agent_token.go).
	mux.Handle("GET /v1/me/targets", s.requester(s.listMyTargets))
	mux.Handle("POST /v1/me/access/check", s.requester(s.checkMyAccess))
	mux.Handle("GET /v1/me/access-requests", s.requester(s.listMyAccessRequests))
	mux.Handle("POST /v1/me/access-requests", s.requester(s.createAccessRequest))
	mux.Handle("GET /v1/me/access-requests/{id}", s.requester(s.getMyAccessRequest))
	mux.Handle("DELETE /v1/me/access-requests/{id}", s.requester(s.cancelAccessRequest))
	mux.Handle("POST /v1/me/access-requests/{id}/claim", s.agent(s.claimAccessRequest))
	mux.Handle("GET /v1/networks/{network}/access-requests", s.can(permAccessRead, s.listAccessRequests))
	mux.Handle("GET /v1/networks/{network}/access-requests/{id}", s.can(permAccessRead, s.getAccessRequest))
	mux.Handle("POST /v1/networks/{network}/access-requests/{id}/approve", s.can(permAccessWrite, s.approveAccessRequest))
	mux.Handle("POST /v1/networks/{network}/access-requests/{id}/deny", s.can(permAccessWrite, s.denyAccessRequest))

	// The installer with this server as default control: the panel's
	// "Add machine" command (curl .../install.sh | sudo RELNET_AUTH_KEY=... sh).
	mux.Handle("GET /install.sh", installer.Handler(s.basePublicURL, s.clusterCfg.version))

	// Self-hosted login (local_auth.go, api/openapi.yaml 0.8.0)
	mux.HandleFunc("GET /v1/setup", s.public(s.getSetup))
	mux.HandleFunc("POST /v1/setup", s.public(s.postSetup))
	mux.HandleFunc("POST /v1/auth/session", s.public(s.createSession))
	mux.HandleFunc("DELETE /v1/auth/session", s.public(s.deleteSession))
	mux.HandleFunc("POST /v1/invites/lookup", s.public(s.lookupInvite))
	mux.HandleFunc("POST /v1/invites/accept", s.public(s.acceptInvite))
	mux.Handle("GET /v1/networks/{network}/invites", s.can(permUsersRead, s.listInvites))
	mux.Handle("POST /v1/networks/{network}/invites", s.can(permUsersWrite, s.createInvite))
	mux.Handle("DELETE /v1/networks/{network}/invites/{id}", s.can(permUsersWrite, s.revokeInvite))
	mux.Handle("GET /v1/me", s.member(s.getMe))
	mux.Handle("GET /v1/me/machines", s.member(s.listMyMachines))
	mux.Handle("DELETE /v1/me/machines/{id}", s.member(s.deleteMyMachine))
	mux.Handle("POST /v1/me/auth-keys", s.member(s.createMyAuthKey))
	mux.Handle("GET /v1/me/access", s.requester(s.listMyAccess))
	mux.Handle("PUT /v1/me/password", s.member(s.changeMyPassword))

	mux.Handle("GET /v1/networks/{network}/webhooks", s.can(permWebhooksRead, s.listWebhooks))
	mux.Handle("POST /v1/networks/{network}/webhooks", s.admin(s.createWebhook))
	mux.Handle("GET /v1/networks/{network}/webhooks/{id}", s.can(permWebhooksRead, s.getWebhook))
	mux.Handle("PATCH /v1/networks/{network}/webhooks/{id}", s.admin(s.updateWebhook))
	mux.Handle("DELETE /v1/networks/{network}/webhooks/{id}", s.admin(s.deleteWebhook))
	mux.Handle("GET /v1/networks/{network}/webhooks/{id}/deliveries", s.can(permWebhooksRead, s.listDeliveries))
	mux.Handle("POST /v1/networks/{network}/webhooks/{id}/test", s.admin(s.testWebhook))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// The web panel owns every path outside the API.
		if s.panel != nil && !strings.HasPrefix(r.URL.Path, "/v1/") && r.URL.Path != "/v1" {
			s.panel.ServeHTTP(w, r)
			return
		}
		writeProblem(w, notFound("route "+r.Method+" "+r.URL.Path))
	})
	return s.securityHeaders(mux)
}

// securityHeaders (S10): HSTS when the server is reached over https (TLS
// here, or an https public URL behind a proxy), and on the API's answers,
// which can carry secrets (tokens, invitation and reset links): no MIME
// sniffing and no caching unless the handler says otherwise. The panel
// sets its own (internal/panel).
func (s *Server) securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		if s.secureCookie(r) {
			hd.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if r.URL.Path == "/v1" || strings.HasPrefix(r.URL.Path, "/v1/") {
			hd.Set("X-Content-Type-Options", "nosniff")
			hd.Set("Cache-Control", "no-store")
		}
		h.ServeHTTP(w, r)
	})
}

// ---- authentication ----

// caller is the authenticated principal of a request.
type caller struct {
	scope string // idempotency scope: the credential's ID

	tokenNetwork *int64 // API token: nil = server-scoped
	tokenPK      int64  // API token's pk (0 for other credentials)
	authKey      *authKeyRow
	node         *nodeRow
	// user is the SSO user an API token was issued to (relnet login, M4);
	// nil for other tokens.
	user *userRow
	// perms are those of user's custom role (roles.go).
	perms []string
	// subject is the identity of an agent token, agent:<name>; "" for every
	// other credential (agent_token.go).
	subject string
}

// userRow is an SSO user (users table, M4). Identity is (Issuer, Subject);
// Email is lowercase.
type userRow struct {
	pk                     int64
	ID                     string
	Issuer, Subject, Email string
	Name                   string
	// role is admin, user or a custom role's id for a local account, ""
	// for SSO.
	role string
}

func (c *caller) serverScoped() bool {
	return c.authKey == nil && c.node == nil && c.tokenNetwork == nil
}

// handlerFunc returns (status, body, error). A nil body writes no content.
type handlerFunc func(r *http.Request, c *caller) (int, any, error)

func bearer(r *http.Request) string {
	v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

// admin is for API tokens and admin accounts only; can (roles.go) also lets
// in custom roles.
func (s *Server) admin(h handlerFunc) http.Handler {
	return s.wrap(h, func(r *http.Request) (*caller, error) {
		c, err := s.tokenCaller(r)
		if err != nil {
			return nil, err
		}
		// Everybody else uses /v1/me (member) and what their role's
		// permissions open (can).
		if !c.isAdmin() {
			return nil, errForbidden
		}
		return c, nil
	})
}

// anyToken accepts every API token, invited people's sessions included
// (GET /v1/whoami).
func (s *Server) anyToken(h handlerFunc) http.Handler {
	return s.wrap(h, s.tokenCaller)
}

// member is for the routes of a person with a local account (/v1/me):
// their panel session, admin or invited.
func (s *Server) member(h handlerFunc) http.Handler {
	return s.wrap(h, func(r *http.Request) (*caller, error) {
		c, err := s.tokenCaller(r)
		if err != nil {
			return nil, err
		}
		if c.user == nil || c.user.role == "" {
			return nil, errForbidden
		}
		return c, nil
	})
}

// tokenCaller authenticates an API token: Authorization: Bearer rlt_..., or
// the panel's session cookie (local_auth.go), which on a request that
// changes something must come from the panel's own origin (CSRF). An agent
// token is refused here on any route but those of agentRoutes, whatever the
// route's own wrapper lets in.
func (s *Server) tokenCaller(r *http.Request) (*caller, error) {
	secret := bearer(r)
	if secret == "" {
		if secret = s.sessionCookie(r); secret != "" && !safeMethod(r.Method) && !s.sameOrigin(r) {
			return nil, errCrossOrigin
		}
	}
	if !strings.HasPrefix(secret, "rlt_") && !strings.HasPrefix(secret, agentTokenPrefix+"_") {
		return nil, errUnauthorized
	}
	var (
		pk      int64
		id      string
		network sql.NullInt64
		expires sql.NullInt64
		userPK  sql.NullInt64
		u       userRow
		uID     sql.NullString
		uIss    sql.NullString
		uSub    sql.NullString
		uEmail  sql.NullString
		uName   sql.NullString
		uRole   sql.NullString
		perms   sql.NullString
		subject sql.NullString
	)
	now := s.now()
	hash := hashSecret(secret)
	// M4: during a rotation's grace period the previous secret works
	// too (prev_hash until prev_until).
	err := s.db.QueryRowContext(r.Context(),
		`SELECT t.pk, t.id, t.network_pk, t.expires_at, t.user_pk, t.subject, u.id, u.issuer, u.sub, u.email, u.name, u.role, ro.permissions
		FROM api_tokens t LEFT JOIN users u ON u.pk = t.user_pk LEFT JOIN roles ro ON ro.id = u.role
		WHERE t.hash = ? OR (t.prev_hash = ? AND t.prev_until > ?)`,
		hash, hash, ms(now)).Scan(&pk, &id, &network, &expires, &userPK, &subject, &uID, &uIss, &uSub, &uEmail, &uName, &uRole, &perms)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errUnauthorized
	}
	if err != nil {
		return nil, err
	}
	if expires.Valid && expires.Int64 <= ms(now) {
		return nil, errUnauthorized
	}
	_, _ = s.db.ExecContext(r.Context(), `UPDATE api_tokens SET last_used_at = ? WHERE pk = ?`, ms(now), pk)
	c := &caller{scope: id, tokenPK: pk}
	if network.Valid {
		c.tokenNetwork = &network.Int64
	}
	if subject.Valid {
		c.subject = subject.String
		if !agentRoutes[r.Pattern] {
			return nil, errForbidden
		}
	}
	if userPK.Valid {
		if !uID.Valid { // its user is gone (the row cascades; belt and braces)
			return nil, errUnauthorized
		}
		u = userRow{pk: userPK.Int64, ID: uID.String, Issuer: uIss.String, Subject: uSub.String, Email: uEmail.String,
			Name: uName.String, role: uRole.String}
		c.user = &u
		if perms.Valid {
			c.perms = decodePermissions(perms.String)
		}
	}
	return c, nil
}

// adminSrv is admin restricted to server-scoped tokens: a network-scoped
// token gets 403 (M4: /v1/users).
func (s *Server) adminSrv(h handlerFunc) http.Handler {
	return s.admin(func(r *http.Request, c *caller) (int, any, error) {
		if !c.serverScoped() {
			return 0, nil, errForbidden
		}
		return h(r, c)
	})
}

// withAuthKey only resolves the key: whether it may still be used is checked
// by the handler, so an idempotent retry of a successful registration with a
// now-consumed single-use key still replays its response.
func (s *Server) withAuthKey(h handlerFunc) http.Handler {
	return s.wrap(h, func(r *http.Request) (*caller, error) {
		secret := bearer(r)
		if !strings.HasPrefix(secret, "rla_") {
			return nil, errUnauthorized
		}
		k, err := s.authKeyByHash(r.Context(), s.db, hashSecret(secret))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errUnauthorized
		}
		if err != nil {
			return nil, err
		}
		return &caller{scope: k.ID, authKey: k}, nil
	})
}

func (s *Server) withNode(h handlerFunc) http.Handler {
	return s.wrap(h, func(r *http.Request) (*caller, error) {
		n, err := s.nodeFromBearer(r)
		if err != nil {
			return nil, err
		}
		return &caller{scope: n.ID, node: n}, nil
	})
}

// nodeFromBearer authenticates a node key (Authorization: Bearer rln_...):
// the node, or errUnauthorized if the key is unknown or the node expired.
// The one place node keys are checked: withNode and the relay use it.
//
// M4 (PROTOCOL-M4 "Rotation"): the node's previous key also works during
// its rotation overlap (prev_key_until > now; n.viaPrevKey) and that match
// wins over retired_keys; the first use of the current key while an overlap
// is open commits the rotation (s.keyRotCommit). A retired node key gets
// 401 key_reused after s.keyRotReuse (node.key_reuse_detected). A node
// whose key expired gets 403 key_expired everywhere but /v1/self/reauth.
func (s *Server) nodeFromBearer(r *http.Request) (*nodeRow, error) {
	secret := bearer(r)
	if !strings.HasPrefix(secret, "rln_") {
		return nil, errUnauthorized
	}
	ctx, hash, now := r.Context(), hashSecret(secret), s.now()
	n, err := s.nodeByKey(ctx, hash)
	if errors.Is(err, sql.ErrNoRows) {
		n, err = s.nodeByPrevKey(ctx, hash, now)
	}
	if errors.Is(err, sql.ErrNoRows) {
		// A previous key whose overlap just ended counts as retired now,
		// not only after the next sweep.
		if err := s.retireEndedPrevKey(ctx, hash, now); err != nil {
			return nil, err
		}
		retired, err := s.nodeKeyRetired(ctx, hash)
		if err != nil {
			return nil, err
		}
		if !retired {
			return nil, errUnauthorized
		}
		if err := s.keyRotReuse(r, hash); err != nil {
			return nil, err
		}
		return nil, errKeyReused
	}
	if err != nil {
		return nil, err
	}
	if n.ExpiresAt != nil && !n.ExpiresAt.After(now) {
		return nil, errUnauthorized
	}
	if !n.viaPrevKey && n.prevKeyUntil != nil {
		if err := s.keyRotCommit(ctx, n); err != nil {
			return nil, err
		}
	}
	if n.KeyStatus == keyExpired && r.URL.Path != "/v1/self/reauth" {
		return nil, errKeyExpired
	}
	return n, nil
}

// wrap authenticates, applies idempotency to POSTs and renders the result.
func (s *Server) wrap(h handlerFunc, auth func(*http.Request) (*caller, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := auth(r)
		if err != nil {
			s.writeErr(w, err)
			return
		}
		// Read the body, then authenticate again: somebody removed while
		// their request was still arriving is refused.
		if c.tokenPK != 0 && !safeMethod(r.Method) && r.Body != nil {
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
			if err != nil {
				writeProblem(w, errf(http.StatusBadRequest, "invalid_request", "cannot read body: %v", err))
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			if c, err = auth(r); err != nil {
				s.writeErr(w, err)
				return
			}
		}
		key := r.Header.Get("Idempotency-Key")
		if r.Method != http.MethodPost || key == "" {
			status, body, err := h(r, c)
			s.writeResult(w, status, body, err)
			return
		}
		s.idempotent(w, r, c, key, h)
	})
}

func (s *Server) writeErr(w http.ResponseWriter, err error) {
	var ae *apiError
	if !errors.As(err, &ae) {
		s.log.Printf("internal error: %v", err)
		ae = errf(http.StatusInternalServerError, "internal", "internal server error")
	}
	writeProblem(w, ae)
}

func (s *Server) writeResult(w http.ResponseWriter, status int, body any, err error) {
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if hb, ok := body.(interface{ setHeaders(http.Header) }); ok {
		hb.setHeaders(w.Header())
	}
	if _, empty := body.(emptyBody); body == nil || empty {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(body)
}

// idempotent runs h at most once per (credential, key). The stored response
// is replayed for retries with an identical request.
func (s *Server) idempotent(w http.ResponseWriter, r *http.Request, c *caller, key string, h handlerFunc) {
	if len(key) > 255 {
		writeProblem(w, errf(http.StatusBadRequest, "invalid_request", "Idempotency-Key longer than 255 characters"))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeProblem(w, errf(http.StatusBadRequest, "invalid_request", "cannot read body: %v", err))
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	// M5.1: the query string is part of the request (acl/rollback?disable_nodes=true
	// is not the same request as without it); unchanged when there is none.
	target := r.URL.Path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	sum := sha256.Sum256(append([]byte(r.Method+" "+target+"\n"), body...))

	ctx := r.Context()
	res, err := s.execRetry(ctx,
		`INSERT INTO idempotency (scope, key, req_hash, created_at, owner) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
		c.scope, key, sum[:], ms(s.now()), s.instanceID())
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 && !s.idempotencyReplay(w, r, c, key, sum[:]) {
		return
	}
	s.idempotencyRun(w, r, c, key, h)
}

// idempotencyReplay answers a request whose Idempotency-Key is already
// recorded: the stored response, 422 for another request, 409 while in
// progress. true = this request took an abandoned key over and must run.
func (s *Server) idempotencyReplay(w http.ResponseWriter, r *http.Request, c *caller, key string, sum []byte) bool {
	ctx := r.Context()
	var (
		hash   []byte
		status int
		stored []byte
	)
	err := s.db.QueryRowContext(ctx, `SELECT req_hash, status, body FROM idempotency WHERE scope = ? AND key = ?`,
		c.scope, key).Scan(&hash, &status, &stored)
	if err == nil {
		stored, err = s.openIdempotency(c.scope, key, stored)
	}
	switch {
	case err != nil:
		s.writeErr(w, err)
	case !bytes.Equal(hash, sum):
		writeProblem(w, errf(http.StatusUnprocessableEntity, "idempotency_key_reused",
			"Idempotency-Key was already used with a different request"))
	case status == 0:
		// H5: in progress, unless its owner died or it is older than
		// a minute (then this request takes it over and runs).
		took, err := s.idempotencyTakeOver(ctx, c.scope, key, sum)
		if err != nil {
			s.writeErr(w, err)
			return false
		}
		if took {
			return true
		}
		writeProblem(w, errf(http.StatusConflict, "idempotency_in_progress",
			"a request with this Idempotency-Key is still being processed"))
	default:
		w.Header().Set("Idempotent-Replayed", "true")
		if len(stored) > 0 {
			ct := "application/json"
			if status >= 400 {
				ct = "application/problem+json"
			}
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(status)
		_, _ = w.Write(stored)
	}
	return false
}

// idempotencyRun runs h once for an Idempotency-Key whose row this request
// owns (just inserted or taken over).
func (s *Server) idempotencyRun(w http.ResponseWriter, r *http.Request, c *caller, key string, h handlerFunc) {
	ctx := r.Context()
	// First time: run and record (server errors are not recorded, so the
	// client may retry them).
	rec := &recorder{header: w.Header()}
	status, out, herr := h(r, c)
	s.writeResult(rec, status, out, herr)
	if rec.status >= 500 {
		_, _ = s.execRetry(context.WithoutCancel(ctx), `DELETE FROM idempotency WHERE scope = ? AND key = ?`, c.scope, key)
	} else {
		_, _ = s.execRetry(context.WithoutCancel(ctx), `UPDATE idempotency SET status = ?, body = ? WHERE scope = ? AND key = ?`,
			rec.status, s.sealIdempotency(c.scope, key, rec.buf.Bytes()), c.scope, key)
	}
	w.WriteHeader(rec.status)
	_, _ = w.Write(rec.buf.Bytes())
}

// emptyBody marks a result that only sets headers (e.g. 304 with an ETag).
type emptyBody interface{ empty() }

type recorder struct {
	header http.Header
	status int
	buf    bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) WriteHeader(code int)        { r.status = code }
func (r *recorder) Write(b []byte) (int, error) { return r.buf.Write(b) }

// Bootstrap creates a server-scoped API token if none exists and returns it.
// It returns "" when one already exists.
func (s *Server) Bootstrap(ctx context.Context) (string, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM api_tokens WHERE network_pk IS NULL`).Scan(&n); err != nil {
		return "", err
	}
	if n > 0 {
		return "", nil
	}
	secret, hash := newSecret("rlt")
	_, err := s.execRetry(ctx,
		`INSERT INTO api_tokens (id, description, hash, created_at) VALUES (?, 'bootstrap', ?, ?)`,
		newID("tok"), hash, ms(s.now()))
	return secret, err
}
