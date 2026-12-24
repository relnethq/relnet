package control

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"relnet/internal/acl"
	"relnet/internal/clock"
	"relnet/internal/oidc"
)

// Single sign-on (stream S, PROTOCOL-M4 "OIDC", "Cookie de
// state", "Flujos de login"): admin login (loopback redirect + PKCE),
// enrolment by URL (relnet up -login) and reauthentication of expired SSO
// nodes. Signatures frozen in server.go; bodies are S's.
//
// A login flow is a row of logins (kind admin|register|reauth) that lives
// loginTTL. Its browser part: GET /v1/auth/oidc/start sets the state cookie
// (a random secret S; the row keeps only H(S)) and sends the browser to the
// provider with state=S, a nonce and our own PKCE challenge (the verifier
// is sealed in the row). The callback checks cookie == state, consumes the
// state (pending → exchanging, once), exchanges the code and verifies the
// ID token, resolves the person (iss, sub), then:
//   - admin: if the person is in -oidc-admin, redirects to the CLI's
//     loopback redirect_uri with a one-time code (only H(code) is kept);
//     POST /v1/auth/login/{id}/token trades it, with the CLI's PKCE
//     verifier, for a 12 h server token, once;
//   - register/reauth: shows the confirmation page; its form posts back
//     with the cookie and csrf = HMAC(S, id). Approving creates the node
//     (or renews its key) and seals the result for the agent's poll, which
//     gets it once.

//go:embed web/*.tmpl
var ssoTemplates embed.FS

var ssoPages = template.Must(template.ParseFS(ssoTemplates, "web/*.tmpl"))

const (
	loginTTL      = 10 * time.Minute
	adminTokenTTL = 12 * time.Hour
	// Per client IP: loginBurst flows at once, then one every loginEvery
	// (POST /v1/auth/login, /v1/register/interactive, /v1/self/reauth).
	loginBurst = 30
	loginEvery = 2 * time.Second
	// Pending flows (not yet finished, not expired): per network and in all.
	maxPendingPerNetwork = 50
	maxPending           = 1000
	pollMaxWait          = 60 * time.Second
	pollDefaultWait      = 30 * time.Second
	// codeAlphabet has no look-alikes (0/O, 1/I/L).
	codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	codeLen      = 6
)

// Kinds and statuses of a login row.
const (
	loginAdmin    = "admin"
	loginRegister = "register"
	loginReauth   = "reauth"

	statusPending    = "pending"    // created; the browser may start
	statusExchanging = "exchanging" // state consumed, code being exchanged
	statusSignedIn   = "signed_in"  // person known; admin: code issued; else: awaiting confirmation
	statusApproved   = "approved"   // result ready for the poll
	statusDone       = "done"       // result delivered
	statusDenied     = "denied"     // the person refused, or verification failed
	// refusals with their own problem code (the code is the status)
	statusNotAdmin      = "not_admin"
	statusNotMember     = "not_member"
	statusTagNotOwned   = "tag_not_owned"
	statusEmailConflict = "user_email_conflict"
)

// ssoState is stream S's runtime state (initSSO).
type ssoState struct {
	cookie string // state cookie name
	secure bool   // Secure cookie (https public URL)

	mu       sync.Mutex
	provider oidc.Provider // discovered on first use (Config.OIDCProvider wins)

	limit ipLimiter
	wake  notifier // poll long-polls, keyed by login pk

	// Seams (tests): the network's ACL and its membership rules. Defaults:
	// s.currentACL, acl.MayJoin, acl.OwnsTag (stream A).
	aclDoc   func(ctx context.Context, q querier, netPK int64) (*acl.Doc, int64, error)
	mayJoin  func(d *acl.Doc, user string) bool
	ownsTag  func(d *acl.Doc, user, tag string) bool
	discover oidc.DiscoverFunc
}

func (s *Server) initSSO() {
	s.sso = &ssoState{
		cookie: "relnet_login", wake: newNotifier(),
		aclDoc: s.currentACL, mayJoin: acl.MayJoin, ownsTag: acl.OwnsTag, discover: s.discoverOIDC,
	}
	if s.oidcCfg != nil && strings.HasPrefix(s.oidcCfg.PublicURL, "https://") {
		// __Host-: Secure, Path=/, no Domain (PROTOCOL-M4 "Cookie de state").
		s.sso.cookie, s.sso.secure = "__Host-relnet_login", true
	}
}

// discoverOIDC is oidc.DiscoverWith with the M5 options of OIDCConfig
// (groups claim and extra scopes, stream G).
func (s *Server) discoverOIDC(ctx context.Context, hc *http.Client, issuer, clientID, secret, redirect string, insecure bool, clk clock.Clock) (oidc.Provider, error) {
	return oidc.DiscoverWith(ctx, hc, issuer, clientID, secret, redirect, insecure, clk,
		oidc.Options{GroupsClaim: s.oidcCfg.GroupsClaim, ExtraScopes: s.oidcCfg.ExtraScopes,
			Refresh: s.oidcCfg.GroupsRefresh > 0, AuthParams: s.oidcCfg.AuthParams})
}

var errOIDCDisabled = errf(http.StatusNotFound, "oidc_disabled", "single sign-on is not configured on this server")

func (s *Server) publicURL() string { return strings.TrimSuffix(s.oidcCfg.PublicURL, "/") }

// ssoProvider returns the identity provider, discovering it on first use (a
// provider that is down at start does not keep the server from starting).
// ID token times are the provider's: they are checked against real time,
// not the server's domain clock.
func (s *Server) ssoProvider(ctx context.Context) (oidc.Provider, error) {
	if s.oidcProvider != nil {
		return s.oidcProvider, nil
	}
	s.sso.mu.Lock()
	defer s.sso.mu.Unlock()
	if s.sso.provider != nil {
		return s.sso.provider, nil
	}
	cfg := s.oidcCfg
	p, err := s.sso.discover(ctx, cfg.HTTPClient, cfg.Issuer, cfg.ClientID, cfg.ClientSecret,
		s.publicURL()+"/v1/auth/oidc/callback", cfg.Insecure, clock.Real())
	if err != nil {
		return nil, err
	}
	s.sso.provider = p
	return p, nil
}

// ---- login rows ----

type loginRow struct {
	pk                     int64
	id, kind, code, status string
	stateHash              []byte
	nonce                  sql.NullString
	verifier               []byte
	request                sql.NullString
	requesterIP            sql.NullString
	networkPK, nodePK      sql.NullInt64
	userPK                 sql.NullInt64
	result                 []byte
	delivered              bool
	expiresAt              int64
}

const loginCols = `pk, id, kind, code, status, state_hash, nonce, verifier, request, requester_ip,
	network_pk, node_pk, user_pk, result, delivered, expires_at FROM logins`

func scanLogin(sc interface{ Scan(...any) error }) (*loginRow, error) {
	l := &loginRow{}
	return l, sc.Scan(&l.pk, &l.id, &l.kind, &l.code, &l.status, &l.stateHash, &l.nonce, &l.verifier, &l.request,
		&l.requesterIP, &l.networkPK, &l.nodePK, &l.userPK, &l.result, &l.delivered, &l.expiresAt)
}

func (s *Server) loginByID(ctx context.Context, q querier, id string) (*loginRow, error) {
	return scanLogin(q.QueryRowContext(ctx, `SELECT `+loginCols+` WHERE id = ?`, id))
}

func (s *Server) loginExpired(l *loginRow) bool { return l.expiresAt <= ms(s.now()) }

// setLoginStatus moves login pk from status from to to (and the extra
// assignments) and wakes its poll; false if it was not in from. q is s.db,
// or a transaction whose caller publishes topicLogin itself (ch.publish).
func (s *Server) setLoginStatus(ctx context.Context, q querier, pk int64, from, to string, set string, args ...any) (bool, error) {
	if set != "" {
		set = ", " + set
	}
	res, err := q.ExecContext(ctx, `UPDATE logins SET status = ?`+set+` WHERE pk = ? AND status = ?`,
		append(append([]any{to}, args...), pk, from)...)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		if db, ok := q.(*sql.DB); ok && db == s.db {
			s.broadcast(ctx, topicLogin+strconv.FormatInt(pk, 10))
		}
		// Inside s.tx the caller publishes topicLogin with ch.publish, so
		// the poll wakes only once the change is committed (M5 bus).
	}
	return n > 0, nil
}

// newCode is the 6-character confirmation code.
func newCode() string {
	b := make([]byte, codeLen)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = codeAlphabet[int(b[i])%len(codeAlphabet)] // 256 % 31 bias is irrelevant here
	}
	return string(b)
}

func loginAD(kind, id string) []byte { return []byte("login\x00" + kind + "\x00" + id) }

// startLogin inserts a pending login flow and returns its row ID and,
// for interactive flows, the poll token.
func (s *Server) startLogin(ctx context.Context, kind string, req any, ip string, netPK, nodePK sql.NullInt64) (id, code, poll string, expires time.Time, err error) {
	now := fromMS(ms(s.now()))
	expires = now.Add(loginTTL)
	b, err := json.Marshal(req)
	if err != nil {
		return "", "", "", time.Time{}, err
	}
	poll, pollHash := newSecret("rlr")
	id = newID("lgn")
	if kind != loginAdmin {
		code = newCode()
	}
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		var all, inNet int
		if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(CASE WHEN network_pk = ? THEN 1 ELSE 0 END), 0) FROM logins
			WHERE status IN ('pending', 'exchanging', 'signed_in') AND expires_at > ?`, netPK, ms(now)).Scan(&all, &inNet); err != nil {
			return err
		}
		if all >= maxPending || (netPK.Valid && inNet >= maxPendingPerNetwork) {
			return tooManyLogins(time.Minute)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO logins (id, kind, poll_hash, code, request, requester_ip, network_pk, node_pk,
			created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, kind, pollHash, code, string(b), nullString(ip), netPK, nodePK, ms(now), ms(expires))
		return err
	})
	return id, code, poll, expires, err
}

func nullString(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func tooManyLogins(retry time.Duration) *apiError {
	e := errf(http.StatusTooManyRequests, "rate_limited", "too many sign-ins in progress; try again later")
	e.headers = http.Header{"Retry-After": {strconv.Itoa(max(1, int(math.Ceil(retry.Seconds()))))}}
	return e
}

// limitIP applies the per-IP rate limit of unauthenticated SSO starts.
func (s *Server) limitIP(r *http.Request) error {
	if d := s.sso.limit.take(s.observedIP(r), time.Now()); d > 0 {
		return tooManyLogins(d)
	}
	return nil
}

// ipLimiter is a token bucket per client IP, on real time.
type ipLimiter struct {
	mu  sync.Mutex
	ips map[string]*tokenBucket
	// burst and every override loginBurst and loginEvery (0 = those).
	burst float64
	every time.Duration
}

func (l *ipLimiter) take(ip string, now time.Time) time.Duration {
	loginBurst, loginEvery := float64(loginBurst), time.Duration(loginEvery)
	if l.burst > 0 {
		loginBurst, loginEvery = l.burst, l.every
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ips == nil {
		l.ips = map[string]*tokenBucket{}
	}
	b := l.ips[ip]
	if b == nil {
		if len(l.ips) >= 4096 { // forget clients whose bucket is full again
			for k, o := range l.ips {
				if now.Sub(o.at) >= time.Duration(loginBurst)*loginEvery {
					delete(l.ips, k)
				}
			}
		}
		b = &tokenBucket{tokens: loginBurst, at: now}
		l.ips[ip] = b
	}
	b.tokens = min(loginBurst, b.tokens+float64(now.Sub(b.at))/float64(loginEvery))
	b.at = now
	if b.tokens < 1 {
		return time.Duration((1 - b.tokens) * float64(loginEvery))
	}
	b.tokens--
	return 0
}

// ---- admin login (relnet login) ----

type loginStartReq struct {
	RedirectURI   string `json:"redirect_uri"`
	CodeChallenge string `json:"code_challenge"`
	State         string `json:"state,omitempty"`
}

// checkLoopbackRedirect accepts http://127.0.0.1:<port>/<path>, [::1] or
// localhost, with an explicit port and a path (RFC 8252 §7.3).
func checkLoopbackRedirect(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil || len(raw) > 512:
		return errors.New("must be a URL")
	case u.Scheme != "http" || u.User != nil || u.Fragment != "" || u.Opaque != "":
		return errors.New("must be http://127.0.0.1:<port>/<path> (or [::1], localhost)")
	case u.Port() == "":
		return errors.New("needs an explicit port")
	case u.Path == "" || u.Path == "/":
		return errors.New("needs a path, like /callback")
	}
	if p, err := strconv.Atoi(u.Port()); err != nil || p < 1 || p > 65535 {
		return errors.New("bad port")
	}
	h := u.Hostname()
	if a, err := netip.ParseAddr(h); h != "localhost" && (err != nil || !a.IsLoopback() || a.Zone() != "") {
		return errors.New("must point to this machine: 127.0.0.1, [::1] or localhost")
	}
	return nil
}

func isB64URL(s string) bool {
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// authLogin is POST /v1/auth/login ({redirect_uri} on loopback → {id, url,
// expires_at}).
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	status, body, err := s.authLoginResult(r)
	s.writeResult(w, status, body, err)
}

type loginStartedJSON struct {
	ID        string    `json:"id"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) authLoginResult(r *http.Request) (int, any, error) {
	if s.oidcCfg == nil {
		return 0, nil, errOIDCDisabled
	}
	if err := s.limitIP(r); err != nil {
		return 0, nil, err
	}
	var req loginStartReq
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	if err := checkLoopbackRedirect(req.RedirectURI); err != nil {
		v.add("redirect_uri", "%v", err)
	}
	if len(req.CodeChallenge) != 43 || !isB64URL(req.CodeChallenge) {
		v.add("code_challenge", "must be an S256 PKCE challenge (43 base64url characters)")
	}
	if len(req.State) > 128 {
		v.add("state", "at most 128 characters")
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	id, _, _, exp, err := s.startLogin(r.Context(), loginAdmin, req, s.observedIP(r), sql.NullInt64{}, sql.NullInt64{})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, loginStartedJSON{ID: id, URL: s.startURL(id), ExpiresAt: exp}, nil
}

func (s *Server) startURL(id string) string {
	return s.publicURL() + "/v1/auth/oidc/start?login=" + url.QueryEscape(id)
}

// authLoginToken is POST /v1/auth/login/{id}/token ({code, pkce_verifier} →
// {token, user, expires_at}, once).
func (s *Server) authLoginToken(w http.ResponseWriter, r *http.Request) {
	status, body, err := s.authLoginTokenResult(r)
	s.writeResult(w, status, body, err)
}

var errLoginExpired = errf(http.StatusGone, "login_expired", "this sign-in expired or was already used; start again")

func errLoginDenied(detail string) *apiError {
	return errf(http.StatusForbidden, "login_denied", "%s", detail)
}

func (s *Server) authLoginTokenResult(r *http.Request) (int, any, error) {
	if s.oidcCfg == nil {
		return 0, nil, errOIDCDisabled
	}
	var req struct {
		Code         string `json:"code"`
		PKCEVerifier string `json:"pkce_verifier"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	l, err := s.loginByID(ctx, s.db, r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) || (err == nil && l.kind != loginAdmin) {
		return 0, nil, errLoginExpired
	}
	if err != nil {
		return 0, nil, err
	}
	if l.delivered || l.status == statusDone || s.loginExpired(l) {
		return 0, nil, errLoginExpired
	}
	if err := refusal(l.status); err != nil {
		return 0, nil, err
	}
	if l.status != statusSignedIn {
		return 0, nil, errLoginDenied("the sign-in is not finished in the browser")
	}
	var start loginStartReq
	_ = json.Unmarshal([]byte(l.request.String), &start)
	codeHash := hashSecret(req.Code)
	stored, _ := hex.DecodeString(l.code)
	if req.Code == "" || subtle.ConstantTimeCompare(codeHash, stored) != 1 || !oidc.PKCEMatches(req.PKCEVerifier, start.CodeChallenge) {
		// One wrong try burns the flow: the code cannot be guessed.
		if _, err := s.setLoginStatus(ctx, s.db, l.pk, statusSignedIn, statusDenied, ""); err != nil {
			return 0, nil, err
		}
		return 0, nil, errLoginDenied("wrong code or PKCE verifier")
	}
	secret, hash := newSecret("rlt")
	now := fromMS(ms(s.now()))
	exp := now.Add(adminTokenTTL)
	var u *userJSON
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		ok, err := s.setLoginStatus(ctx, tx, l.pk, statusSignedIn, statusDone, "delivered = 1")
		ch.publish(topicLogin + strconv.FormatInt(l.pk, 10))
		if err != nil {
			return err
		}
		if !ok {
			return errLoginExpired
		}
		if u, err = s.userByPK(ctx, tx, l.userPK.Int64); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO api_tokens (id, description, hash, created_at, expires_at, user_pk)
			VALUES (?, ?, ?, ?, ?, ?)`, newID("tok"), "relnet login "+u.Email, hash, ms(now), ms(exp), l.userPK)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, errLoginExpired // the user was deleted meanwhile
	}
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, struct {
		Token     string    `json:"token"`
		User      userJSON  `json:"user"`
		ExpiresAt time.Time `json:"expires_at"`
	}{secret, *u, exp}, nil
}

// refusal is the problem of a refused flow's status (nil otherwise).
func refusal(status string) error {
	switch status {
	case statusDenied:
		return errLoginDenied("the sign-in was refused")
	case statusNotAdmin:
		return errf(http.StatusForbidden, "not_admin", "this person is not an admin of this server (-oidc-admin)")
	case statusNotMember:
		return errf(http.StatusForbidden, "not_member", "this person may not enroll machines in this network (ACL members)")
	case statusTagNotOwned:
		return errf(http.StatusForbidden, "tag_not_owned", "this person does not own the requested tags (ACL tag_owners)")
	case statusEmailConflict:
		return errf(http.StatusConflict, "user_email_conflict", "another account already uses this email; an admin must resolve it")
	}
	return nil
}

// ---- enrolment by URL (relnet up -login) and reauth ----

type interactiveReq struct {
	Network             string   `json:"network"`
	Tags                []string `json:"tags,omitempty"`
	Hostname            string   `json:"hostname,omitempty"`
	PublicKey           string   `json:"public_key"`
	Name                string   `json:"name,omitempty"`
	ListenPort          *int     `json:"listen_port,omitempty"`
	Endpoints           []string `json:"endpoints,omitempty"`
	ProbeKey            *string  `json:"probe_key,omitempty"`
	DiscoveredEndpoints []string `json:"discovered_endpoints,omitempty"`
}

type interactiveStartedJSON struct {
	ID        string    `json:"id"`
	URL       string    `json:"url"`
	Code      string    `json:"code"`
	PollToken string    `json:"poll_token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// registerInteractive is POST /v1/register/interactive (RegisterRequest +
// network → {id, url, code, poll_token, expires_at}).
func (s *Server) registerInteractive(w http.ResponseWriter, r *http.Request) {
	status, body, err := s.registerInteractiveResult(r)
	s.writeResult(w, status, body, err)
}

func (s *Server) registerInteractiveResult(r *http.Request) (int, any, error) {
	if s.oidcCfg == nil {
		return 0, nil, errOIDCDisabled
	}
	if err := s.limitIP(r); err != nil {
		return 0, nil, err
	}
	var req interactiveReq
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	if b, err := base64.StdEncoding.DecodeString(req.PublicKey); err != nil || len(b) != 32 {
		v.add("public_key", "must be a base64 WireGuard public key (32 bytes)")
	}
	if req.Network == "" {
		v.add("network", "is required")
	}
	if req.Name != "" && !dnsLabel.MatchString(req.Name) {
		v.add("name", "must be a lowercase DNS label")
	}
	if len(req.Hostname) > 253 || strings.IndexFunc(req.Hostname, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		v.add("hostname", "at most 253 printable characters")
	}
	if len(req.Tags) > 32 {
		v.add("tags", "at most 32 tags")
	}
	seen := map[string]bool{}
	var tags []string
	for _, t := range req.Tags {
		if !dnsLabel.MatchString(t) {
			v.add("tags", "%q is not a lowercase DNS label", t)
		} else if !seen[t] {
			seen[t] = true
			tags = append(tags, t)
		}
	}
	req.Tags = tags
	if req.ListenPort != nil {
		validListenPort(&v, *req.ListenPort)
	}
	req.Endpoints = normalizeEndpoints(&v, "endpoints", req.Endpoints)
	req.DiscoveredEndpoints = normalizeEndpoints(&v, "discovered_endpoints", req.DiscoveredEndpoints)
	if req.ProbeKey != nil {
		pk := normalizeProbeKey(&v, *req.ProbeKey, req.PublicKey)
		req.ProbeKey = &pk
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	net, err := s.resolveNetwork(ctx, s.db, req.Network, &caller{})
	if err != nil {
		return 0, nil, err
	}
	if err := ssoAllowedIn(net); err != nil {
		return 0, nil, err
	}
	var taken int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE network_pk = ? AND public_key = ?`,
		net.pk, req.PublicKey).Scan(&taken); err != nil {
		return 0, nil, err
	}
	if taken > 0 {
		return 0, nil, errf(http.StatusConflict, "conflict", "public_key is already registered in this network")
	}
	if retired, err := s.keyRetired(ctx, s.db, net.pk, req.PublicKey); err != nil {
		return 0, nil, err
	} else if retired {
		return 0, nil, errf(http.StatusConflict, "key_reused", "this public key was retired by a key rotation in this network")
	}
	req.Network = net.ID
	id, code, poll, exp, err := s.startLogin(ctx, loginRegister, req, s.observedIP(r),
		sql.NullInt64{Int64: net.pk, Valid: true}, sql.NullInt64{})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, interactiveStartedJSON{ID: id, URL: s.startURL(id), Code: code, PollToken: poll, ExpiresAt: exp}, nil
}

// ssoAllowedIn refuses enrolment by SSO in open networks (PROTOCOL-M4 §7.2,
// Q20: whoever enters an open network sees everything). There is no switch
// to allow it yet.
func ssoAllowedIn(net *networkRow) error {
	if net.Policy == "open" {
		return errf(http.StatusForbidden, "forbidden",
			"network %s has policy open: machines cannot be enrolled by sign-in (use an auth key, or policy grants with an ACL)", net.Name)
	}
	return nil
}

// selfReauth is POST /v1/self/reauth (node key, also an expired one → same
// answer as /v1/register/interactive; completing it renews key_expires_at).
func (s *Server) selfReauth(r *http.Request, c *caller) (int, any, error) {
	if s.oidcCfg == nil {
		return 0, nil, errOIDCDisabled
	}
	if !c.node.ownerUserPK.Valid {
		return 0, nil, errf(http.StatusForbidden, "forbidden",
			"only machines enrolled by sign-in reauthenticate; an admin renews other nodes (relnet nodes renew)")
	}
	if err := s.limitIP(r); err != nil {
		return 0, nil, err
	}
	n := c.node
	id, code, poll, exp, err := s.startLogin(r.Context(), loginReauth, struct{}{}, s.observedIP(r),
		sql.NullInt64{Int64: n.networkPK, Valid: true}, sql.NullInt64{Int64: n.pk, Valid: true})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, interactiveStartedJSON{ID: id, URL: s.startURL(id), Code: code, PollToken: poll, ExpiresAt: exp}, nil
}

// pollInteractive is GET /v1/register/interactive/{id}?wait= (Bearer rlr_ →
// 201 RegisterResponse once, 202 pending, 403, 410).
func (s *Server) pollInteractive(w http.ResponseWriter, r *http.Request) {
	if s.oidcCfg == nil {
		writeProblem(w, errOIDCDisabled)
		return
	}
	poll := bearer(r)
	if !strings.HasPrefix(poll, "rlr_") {
		writeProblem(w, errUnauthorized)
		return
	}
	wait := pollDefaultWait
	if v := r.URL.Query().Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || time.Duration(n)*time.Second > pollMaxWait {
			writeProblem(w, errf(http.StatusBadRequest, "invalid_request", "wait must be between 0 and 60"))
			return
		}
		wait = time.Duration(n) * time.Second
	}
	ctx := r.Context()
	deadline := time.After(wait)
	for {
		l, err := scanLogin(s.db.QueryRowContext(ctx, `SELECT `+loginCols+` WHERE id = ? AND poll_hash = ? AND kind != ?`,
			r.PathValue("id"), hashSecret(poll), loginAdmin))
		if errors.Is(err, sql.ErrNoRows) {
			writeProblem(w, errUnauthorized) // unknown flow, or another flow's token
			return
		}
		if err != nil {
			s.writeErr(w, err)
			return
		}
		changed := s.sso.wake.wait(l.pk)
		switch {
		case l.delivered || l.status == statusDone || s.loginExpired(l):
			writeProblem(w, errLoginExpired)
			return
		case l.status == statusApproved:
			s.deliverLogin(w, r, l)
			return
		}
		if err := refusal(l.status); err != nil {
			s.writeErr(w, err)
			return
		}
		select {
		case <-changed:
		case <-deadline:
			w.WriteHeader(http.StatusAccepted)
			return
		case <-ctx.Done():
			return
		}
	}
}

// deliverLogin hands the result of approved flow l to its poll, once.
func (s *Server) deliverLogin(w http.ResponseWriter, r *http.Request, l *loginRow) {
	ctx := r.Context()
	ok, err := s.setLoginStatus(ctx, s.db, l.pk, statusApproved, statusDone, "delivered = 1, result = NULL")
	if err != nil {
		s.writeErr(w, err)
		return
	}
	if !ok { // another poll got it
		writeProblem(w, errLoginExpired)
		return
	}
	if l.kind == loginReauth {
		args := append([]any{l.nodePK}, s.liveArgs()...)
		n, err := s.scanNode(s.db.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ? AND `+liveNodes, args...))
		if errors.Is(err, sql.ErrNoRows) {
			writeProblem(w, errLoginExpired)
			return
		}
		s.writeResult(w, http.StatusOK, n.nodeJSON, err)
		return
	}
	body, err := s.wh.box.open(l.result, loginAD(l.kind, l.id))
	if err != nil {
		s.writeErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(body)
}

// ---- browser ----

// page renders template name with data, with the headers of every SSO page.
func (s *Server) page(w http.ResponseWriter, status int, name string, data any) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := ssoPages.ExecuteTemplate(w, name, data); err != nil {
		s.log.Printf("sso: page %s: %v", name, err)
	}
}

type messagePage struct {
	Title, Message string
}

func (s *Server) message(w http.ResponseWriter, status int, title, msg string) {
	s.page(w, status, "message", messagePage{title, msg})
}

func (s *Server) setStateCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: s.sso.cookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.sso.secure, SameSite: http.SameSiteLaxMode,
	})
}

// stateCookie is the request's state secret ("" if none).
func (s *Server) stateCookie(r *http.Request) string {
	c, err := r.Cookie(s.sso.cookie)
	if err != nil {
		return ""
	}
	return c.Value
}

// csrfToken binds the confirmation form to the browser's state secret and
// the flow.
func csrfToken(state, id string) string {
	m := hmac.New(sha256.New, []byte(state))
	m.Write([]byte("relnet csrf\x00" + id))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// oidcStart is GET /v1/auth/oidc/start?login={id} (302 to the provider,
// state cookie).
func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	if s.oidcCfg == nil {
		writeProblem(w, errOIDCDisabled)
		return
	}
	ctx := r.Context()
	l, err := s.loginByID(ctx, s.db, r.URL.Query().Get("login"))
	if errors.Is(err, sql.ErrNoRows) {
		s.message(w, http.StatusNotFound, "Unknown sign-in", "This sign-in link is not valid.")
		return
	}
	if err != nil {
		s.internalPage(w, err)
		return
	}
	if l.status != statusPending || s.loginExpired(l) {
		s.message(w, http.StatusGone, "Sign-in expired", "This sign-in link expired or was already used. Start again from your terminal.")
		return
	}
	p, err := s.ssoProvider(ctx)
	if err != nil {
		s.log.Printf("sso: identity provider: %v", err)
		s.message(w, http.StatusServiceUnavailable, "Sign-in unavailable", "The identity provider cannot be reached. Try again later.")
		return
	}
	state, nonce := oidc.RandomString(32), oidc.RandomString(16)
	verifier, challenge := oidc.NewPKCE()
	ok, err := s.setLoginStatus(ctx, s.db, l.pk, statusPending, statusPending,
		"state_hash = ?, nonce = ?, verifier = ?", hashSecret(state), nonce, s.wh.box.seal([]byte(verifier), loginAD("verifier", l.id)))
	if err != nil {
		s.internalPage(w, err)
		return
	}
	if !ok {
		s.message(w, http.StatusGone, "Sign-in expired", "This sign-in link expired or was already used. Start again from your terminal.")
		return
	}
	s.setStateCookie(w, state, int(loginTTL/time.Second))
	http.Redirect(w, r, p.AuthURL(state, nonce, challenge), http.StatusFound)
}

func (s *Server) internalPage(w http.ResponseWriter, err error) {
	s.log.Printf("sso: internal error: %v", err)
	s.message(w, http.StatusInternalServerError, "Error", "Internal server error.")
}

// confirmPage is the data of the confirmation page.
type confirmPage struct {
	ID, Action, CSRF, Code       string
	Reauth                       bool
	Network, Name, Hostname      string
	Tags                         []string
	RequesterIP, BrowserIP, User string
	IPDiffers                    bool
}

// oidcCallback is GET /v1/auth/oidc/callback (the confirmation page).
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.oidcCfg == nil {
		writeProblem(w, errOIDCDisabled)
		return
	}
	q := r.URL.Query()
	state, cookie := q.Get("state"), s.stateCookie(r)
	if state == "" || cookie == "" || subtle.ConstantTimeCompare([]byte(state), []byte(cookie)) != 1 {
		s.message(w, http.StatusBadRequest, "Sign-in failed", "This sign-in did not start in this browser, or it was already used. Start again from your terminal.")
		return
	}
	ctx := r.Context()
	l, err := scanLogin(s.db.QueryRowContext(ctx, `SELECT `+loginCols+` WHERE state_hash = ?`, hashSecret(state)))
	if errors.Is(err, sql.ErrNoRows) {
		s.message(w, http.StatusBadRequest, "Sign-in failed", "Unknown or used sign-in. Start again from your terminal.")
		return
	}
	if err != nil {
		s.internalPage(w, err)
		return
	}
	if s.loginExpired(l) {
		s.message(w, http.StatusGone, "Sign-in expired", "This sign-in expired. Start again from your terminal.")
		return
	}
	// Consume the state: one callback per state.
	if ok, err := s.setLoginStatus(ctx, s.db, l.pk, statusPending, statusExchanging, ""); err != nil {
		s.internalPage(w, err)
		return
	} else if !ok {
		s.message(w, http.StatusBadRequest, "Sign-in failed", "This sign-in was already used. Start again from your terminal.")
		return
	}
	fail := func(status int, to, title, msg string) {
		if _, err := s.setLoginStatus(ctx, s.db, l.pk, statusExchanging, to, ""); err != nil {
			s.log.Printf("sso: login %s: %v", l.id, err)
		}
		s.message(w, status, title, msg)
	}
	if e := q.Get("error"); e != "" {
		fail(http.StatusBadRequest, statusDenied, "Sign-in failed", "The identity provider refused the sign-in ("+e+").")
		return
	}
	p, err := s.ssoProvider(ctx)
	if err != nil {
		s.log.Printf("sso: identity provider: %v", err)
		fail(http.StatusServiceUnavailable, statusDenied, "Sign-in unavailable", "The identity provider cannot be reached.")
		return
	}
	verifier, err := s.wh.box.open(l.verifier, loginAD("verifier", l.id))
	if err != nil {
		fail(http.StatusBadRequest, statusDenied, "Sign-in failed", "This sign-in cannot be completed. Start again.")
		return
	}
	// M6: with group refresh on, keep the provider's refresh token too
	// (s.storeRefreshToken in ssoUser's transaction).
	var (
		claims  *oidc.Claims
		refresh string
	)
	if rp, ok := p.(oidc.Refresher); ok && s.oidcCfg.GroupsRefresh > 0 {
		var t *oidc.Tokens
		if t, err = rp.ExchangeTokens(ctx, q.Get("code"), string(verifier), l.nonce.String); err == nil {
			claims, refresh = t.Claims, t.Refresh
		}
	} else {
		claims, err = p.Exchange(ctx, q.Get("code"), string(verifier), l.nonce.String)
	}
	if err != nil {
		s.log.Printf("sso: login %s: %v", l.id, err) // no secrets: errors name claims, never tokens
		fail(http.StatusBadRequest, statusDenied, "Sign-in failed", "The identity provider's answer could not be verified.")
		return
	}
	u, refused := s.ssoUser(ctx, claims, refresh)
	if refused != nil {
		fail(http.StatusForbidden, refused.status, "Sign-in refused", refused.msg)
		return
	}
	switch l.kind {
	case loginAdmin:
		if !s.isOIDCAdmin(u, claims.Groups) { // groups_glue.go (M5: idp: admins, Q27)
			fail(http.StatusForbidden, statusNotAdmin, "Not an admin", u.Email+" is not an admin of this relnet server.")
			return
		}
		var start loginStartReq
		_ = json.Unmarshal([]byte(l.request.String), &start)
		code := oidc.RandomString(32)
		ok, err := s.setLoginStatus(ctx, s.db, l.pk, statusExchanging, statusSignedIn, "user_pk = ?, code = ?",
			u.pk, hex.EncodeToString(hashSecret(code)))
		if err != nil || !ok {
			s.internalPage(w, errors.Join(err, errors.New("admin login changed state")))
			return
		}
		to, _ := url.Parse(start.RedirectURI) // checked at start
		v := to.Query()
		v.Set("code", code)
		if start.State != "" {
			v.Set("state", start.State)
		}
		to.RawQuery = v.Encode()
		s.setStateCookie(w, "", -1)
		http.Redirect(w, r, to.String(), http.StatusFound)
		return
	}
	// register / reauth: check what can be checked now (again at approve).
	page, refused := s.confirmData(ctx, l, u, state, s.observedIP(r))
	if refused != nil {
		fail(http.StatusForbidden, refused.status, "Not allowed", refused.msg)
		return
	}
	ok, err := s.setLoginStatus(ctx, s.db, l.pk, statusExchanging, statusSignedIn, "user_pk = ?", u.pk)
	if err != nil || !ok {
		s.internalPage(w, errors.Join(err, errors.New("login changed state")))
		return
	}
	s.page(w, http.StatusOK, "confirm", page)
}

// refused is why a person may not do what a flow asks: the status the flow
// ends in, and the message of the page.
type refused struct{ status, msg string }

// ssoUser resolves the person of verified claims: the user bound to (iss,
// sub), created on first sign-in (user.created) or updated (email, name,
// last login). The email must be verified (unless -oidc-trust-email), in an
// allowed domain (exact match after "@"), and not belong to another
// (iss, sub) (Q17).
//
// M6: refresh is the provider's refresh token of this sign-in ("" = none),
// kept by s.storeRefreshToken (groups_refresh_glue.go, G).
func (s *Server) ssoUser(ctx context.Context, c *oidc.Claims, refresh string) (*userJSON, *refused) {
	cfg := s.oidcCfg
	email := strings.ToLower(c.Email)
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at == len(email)-1 || len(email) > 254 || strings.Count(email, "@") != 1 ||
		strings.IndexFunc(email, func(r rune) bool { return r <= ' ' || r == 0x7f || r == ',' || r == '"' || r == '|' }) >= 0 {
		return nil, &refused{statusDenied, "Your identity provider did not give a usable email address."}
	}
	if !c.EmailVerified && !cfg.TrustEmail {
		return nil, &refused{statusDenied, "Your identity provider does not say that " + email + " is verified."}
	}
	if len(cfg.AllowedDomains) > 0 {
		ok := false
		for _, d := range cfg.AllowedDomains {
			ok = ok || strings.EqualFold(strings.TrimPrefix(strings.TrimSpace(d), "@"), email[at+1:])
		}
		if !ok {
			return nil, &refused{statusDenied, "Accounts of " + email[at+1:] + " may not sign in to this server."}
		}
	}
	var u *userJSON
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) (err error) {
		now := ms(s.now())
		var other int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE email = ? AND NOT (issuer = ? AND sub = ?)`,
			email, c.Issuer, c.Subject).Scan(&other); err != nil {
			return err
		}
		if other > 0 {
			return errEmailConflict
		}
		res, err := tx.ExecContext(ctx, `UPDATE users SET email = ?, name = ?, last_login_at = ? WHERE issuer = ? AND sub = ?`,
			email, c.Name, now, c.Issuer, c.Subject)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO users (id, issuer, sub, email, name, created_at, last_login_at)
				VALUES (?, ?, ?, ?, ?, ?, ?)`, newID("usr"), c.Issuer, c.Subject, email, c.Name, now, now); err != nil {
				return err
			}
			// Only once the rest succeeded: emitting on a transaction a
			// failed statement aborted (PostgreSQL) turned its 25P02 into
			// ch.err, hiding a retryable 40001.
			defer func() {
				if u != nil && err == nil {
					ch.emit(nil, EventUserCreated, u)
				}
			}()
		}
		u, err = scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` WHERE issuer = ? AND sub = ?`, c.Issuer, c.Subject))
		if err != nil {
			return err
		}
		// M5 (groups_glue.go): the groups the provider sent this time.
		if err := s.userGroupsSeen(ctx, tx, ch, u.pk, c.Groups, GroupsSourceLogin); err != nil {
			return err
		}
		return s.storeRefreshToken(ctx, tx, ch, u.pk, refresh)
	})
	if errors.Is(err, errEmailConflict) {
		return nil, &refused{statusEmailConflict, "Another account already uses " + email + ". An admin of this server must resolve it."}
	}
	if err != nil {
		s.log.Printf("sso: user: %v", err)
		return nil, &refused{statusDenied, "Internal server error."}
	}
	return u, nil
}

var errEmailConflict = errors.New("email conflict")

// confirmData checks that person u may do what flow l asks (membership,
// tags, ownership) and returns the confirmation page.
func (s *Server) confirmData(ctx context.Context, l *loginRow, u *userJSON, state, browserIP string) (*confirmPage, *refused) {
	p := &confirmPage{
		ID: l.id, Code: l.code, CSRF: csrfToken(state, l.id), Action: s.publicURL() + "/v1/auth/login/" + url.PathEscape(l.id),
		Reauth: l.kind == loginReauth, RequesterIP: l.requesterIP.String, BrowserIP: browserIP, User: "user:" + u.Email,
	}
	p.IPDiffers = p.RequesterIP != "" && browserIP != "" && p.RequesterIP != browserIP
	net, err := scanNetwork(s.db.QueryRowContext(ctx, `SELECT `+networkCols+` WHERE pk = ?`, l.networkPK))
	if err != nil {
		return nil, &refused{statusDenied, "The network of this sign-in no longer exists."}
	}
	p.Network = net.Name
	var req interactiveReq
	_ = json.Unmarshal([]byte(l.request.String), &req)
	p.Name, p.Hostname, p.Tags = req.Name, req.Hostname, req.Tags
	if l.kind == loginReauth {
		var owner sql.NullInt64
		if err := s.db.QueryRowContext(ctx, `SELECT name, owner_user_pk FROM nodes WHERE pk = ?`, l.nodePK).Scan(&p.Name, &owner); err != nil {
			return nil, &refused{statusDenied, "This machine no longer exists."}
		}
		if !owner.Valid || owner.Int64 != u.pk {
			return nil, &refused{statusDenied, "This machine belongs to another person: only its owner may sign it in again."}
		}
	}
	if r := s.mayEnroll(ctx, s.db, net, u, p.Tags); r != nil {
		return nil, r
	}
	return p, nil
}

// mayEnroll checks the network's ACL: u must be a member and own every tag.
func (s *Server) mayEnroll(ctx context.Context, q querier, net *networkRow, u *userJSON, tags []string) *refused {
	if err := ssoAllowedIn(net); err != nil {
		return &refused{statusDenied, err.(*apiError).Detail}
	}
	doc, _, err := s.sso.aclDoc(ctx, q, net.pk)
	if err != nil {
		s.log.Printf("sso: acl of %s: %v", net.Name, err)
		return &refused{statusDenied, "Internal server error."}
	}
	who := "user:" + u.Email
	if doc == nil || !s.sso.mayJoin(doc, who) {
		return &refused{statusNotMember, who + " may not enroll machines in network " + net.Name + " (not in the ACL's members)."}
	}
	for _, t := range tags {
		if !s.sso.ownsTag(doc, who, "tag:"+t) {
			return &refused{statusTagNotOwned, who + " may not put tag:" + t + " on a machine (ACL tag_owners)."}
		}
	}
	return nil
}

// loginForm checks a confirmation form post: the flow, the state cookie
// bound to it and the CSRF token. It writes the error page and returns nil
// when the post must go no further.
func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) *loginRow {
	if s.oidcCfg == nil {
		writeProblem(w, errOIDCDisabled)
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		s.message(w, http.StatusBadRequest, "Bad request", "Malformed form.")
		return nil
	}
	ctx := r.Context()
	l, err := s.loginByID(ctx, s.db, r.PathValue("id"))
	if errors.Is(err, sql.ErrNoRows) {
		s.message(w, http.StatusNotFound, "Unknown sign-in", "This sign-in is not valid.")
		return nil
	}
	if err != nil {
		s.internalPage(w, err)
		return nil
	}
	cookie := s.stateCookie(r)
	if cookie == "" || l.stateHash == nil || subtle.ConstantTimeCompare(hashSecret(cookie), l.stateHash) != 1 ||
		subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(csrfToken(cookie, l.id))) != 1 || l.kind == loginAdmin {
		s.message(w, http.StatusForbidden, "Forbidden", "This confirmation did not come from the sign-in page of this browser.")
		return nil
	}
	if l.status != statusSignedIn || s.loginExpired(l) {
		s.message(w, http.StatusGone, "Sign-in expired", "This sign-in expired or was already answered. Start again from your terminal.")
		return nil
	}
	return l
}

// loginApprove is POST /v1/auth/login/{id}/approve (session cookie + CSRF).
func (s *Server) loginApprove(w http.ResponseWriter, r *http.Request) {
	l := s.loginForm(w, r)
	if l == nil {
		return
	}
	ctx := r.Context()
	var (
		name string
		ref  *refused
	)
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		u, err := s.userByPK(ctx, tx, l.userPK.Int64)
		if err != nil {
			return err
		}
		net, err := scanNetwork(tx.QueryRowContext(ctx, `SELECT `+networkCols+` WHERE pk = ?`, l.networkPK))
		if err != nil {
			return err
		}
		var req interactiveReq
		_ = json.Unmarshal([]byte(l.request.String), &req)
		if ref = s.mayEnroll(ctx, tx, net, u, req.Tags); ref != nil {
			return nil
		}
		now := fromMS(ms(s.now()))
		if l.kind == loginReauth {
			n, err := s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, l.nodePK))
			if err != nil {
				return err
			}
			if !n.ownerUserPK.Valid || n.ownerUserPK.Int64 != u.pk {
				ref = &refused{statusDenied, "This machine belongs to another person."}
				return nil
			}
			if _, err := tx.ExecContext(ctx, `UPDATE nodes SET key_expires_at = ?, key_renewed_at = ? WHERE pk = ?`,
				nullMS(s.keyExpiresAt(net, now, true)), ms(now), n.pk); err != nil {
				return err
			}
			out, err := s.scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` WHERE n.pk = ?`, l.nodePK))
			if err != nil {
				return err
			}
			ch.bump(net.pk)
			ch.emit(&out.NetworkID, EventNodeUpdated, out.nodeJSON)
			name = out.Name
			ok, err := s.setLoginStatus(ctx, tx, l.pk, statusSignedIn, statusApproved, "expires_at = ?", ms(now.Add(loginTTL)))
			ch.publish(topicLogin + strconv.FormatInt(l.pk, 10))
			if err == nil && !ok {
				err = errLoginExpired
			}
			return err
		}
		var observed sql.NullString
		if l.requesterIP.Valid {
			observed = l.requesterIP
		}
		var probe sql.NullString
		if req.ProbeKey != nil {
			probe = sql.NullString{String: *req.ProbeKey, Valid: true}
		}
		out, secret, err := s.createNode(ctx, tx, ch, nodeParams{
			networkPK: net.pk, name: req.Name, nameExplicit: req.Name != "", publicKey: req.PublicKey, tags: req.Tags,
			ownerUserPK: sql.NullInt64{Int64: u.pk, Valid: true}, listenPort: req.ListenPort,
			endpoints: req.Endpoints, discovered: req.DiscoveredEndpoints, observed: observed, probe: probe,
		})
		if err != nil {
			return err
		}
		name = out.Name
		body, err := json.Marshal(struct {
			Node    nodeJSON `json:"node"`
			NodeKey string   `json:"node_key"`
		}{out.nodeJSON, secret})
		if err != nil {
			return err
		}
		ok, err := s.setLoginStatus(ctx, tx, l.pk, statusSignedIn, statusApproved, "result = ?, expires_at = ?",
			s.wh.box.seal(body, loginAD(l.kind, l.id)), ms(now.Add(loginTTL)))
		ch.publish(topicLogin + strconv.FormatInt(l.pk, 10))
		if err == nil && !ok {
			err = errLoginExpired
		}
		return err
	})
	var ae *apiError
	switch {
	case errors.Is(err, errLoginExpired):
		s.message(w, http.StatusGone, "Sign-in expired", "This sign-in was already answered.")
		return
	case errors.As(err, &ae):
		if _, err := s.setLoginStatus(ctx, s.db, l.pk, statusSignedIn, statusDenied, ""); err != nil {
			s.log.Printf("sso: login %s: %v", l.id, err)
		}
		s.message(w, ae.Status, "Not added", "The machine could not be added: "+ae.Detail)
		return
	case err != nil:
		s.internalPage(w, err)
		return
	case ref != nil:
		if _, err := s.setLoginStatus(ctx, s.db, l.pk, statusSignedIn, ref.status, ""); err != nil {
			s.log.Printf("sso: login %s: %v", l.id, err)
		}
		s.message(w, http.StatusForbidden, "Not allowed", ref.msg)
		return
	}
	s.setStateCookie(w, "", -1)
	if l.kind == loginReauth {
		s.message(w, http.StatusOK, "Signed in again", "Machine "+name+" is back in the network. You can close this page.")
		return
	}
	s.message(w, http.StatusOK, "Machine added", "Machine "+name+" joined the network. You can close this page.")
}

// loginDeny is POST /v1/auth/login/{id}/deny (session cookie + CSRF).
func (s *Server) loginDeny(w http.ResponseWriter, r *http.Request) {
	l := s.loginForm(w, r)
	if l == nil {
		return
	}
	if ok, err := s.setLoginStatus(r.Context(), s.db, l.pk, statusSignedIn, statusDenied, ""); err != nil {
		s.internalPage(w, err)
		return
	} else if !ok {
		s.message(w, http.StatusGone, "Sign-in expired", "This sign-in was already answered.")
		return
	}
	s.setStateCookie(w, "", -1)
	s.message(w, http.StatusOK, "Refused", "Nothing was added. If you did not start this from your own terminal, someone may have sent you their link.")
}

// sweepLogins deletes login flows past their expiry (with their sealed
// verifier and results).
func (s *Server) sweepLogins(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM logins WHERE expires_at <= ?`, ms(s.now()))
	return err
}
