package control

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"relnet/internal/acl"
)

// Self-hosted login: local accounts with an email and a password, signed in
// to the web panel with a session cookie.
//
//   - The first account is created by whoever holds the setup code (printed
//     by relnet control at start and by relnet control setup-url) and is an
//     admin of the whole server. Later accounts come from invitation links an
//     admin creates for a network (no email is sent: the admin passes the
//     link on) and are users: they see and enroll only their own machines
//     (/v1/me).
//   - A session is an API token of the account (api_tokens.user_pk, 12 h, as
//     relnet login's) carried in an HttpOnly cookie, never readable by the
//     page. Requests that change something with the cookie must come from the
//     panel's own origin (Origin header): the cookie is SameSite=Strict too.
//   - Passwords: PBKDF2-SHA256 (stdlib), 600k iterations, 16-byte salt.
//     Unknown emails cost the same as wrong passwords. Sign-ins are rate
//     limited per IP and per email from each client network.
//   - Two-factor sign-in (TOTP) is optional per account: totp.go.
//   - No email recovery: relnet control reset-password runs on the server.

const (
	roleAdmin = "admin"
	roleUser  = "user"

	localIssuer = "local"
	sessionTTL  = 12 * time.Hour
	inviteTTL   = 7 * 24 * time.Hour
	keyTTL      = time.Hour // personal auth keys (POST /v1/me/auth-keys)

	minPassword = 10
	maxPassword = 256

	sessionCookieName       = "relnet_session"
	secureSessionCookieName = "__Host-relnet_session"

	metaSetupCode = "setup_code_hash"
)

// pbkdf2Iterations is a variable so tests can lower it (export_test.go).
var pbkdf2Iterations = 600_000

var (
	errCrossOrigin = errf(http.StatusForbidden, "cross_origin",
		"this request must come from the panel itself (Origin)")
	errBadCredentials = errf(http.StatusUnauthorized, "invalid_credentials", "wrong email or password")
	errInviteInvalid  = errf(http.StatusNotFound, "invite_invalid", "this invitation does not exist, was used, revoked or expired")
	errSetupDone      = errf(http.StatusConflict, "setup_done", "this server already has an admin account; sign in instead")
	errSetupCode      = errf(http.StatusForbidden, "setup_code_invalid", "wrong setup code; run relnet control setup-url on the server for a new one")
)

type localState struct {
	limit      ipLimiter // per IP: setup, sign-in, invitations
	emailLimit ipLimiter // per email and client network (emailLimitKey): sign-in
	// per account: changing the password (account.go)
	changeLimit ipLimiter
	totpLimit   ipLimiter // per account: two-factor codes

	dummyOnce sync.Once
	dummy     string // a hash to check unknown emails against
}

func (s *Server) initLocal() {
	s.local = &localState{
		limit:       ipLimiter{burst: 10, every: 6 * time.Second},
		emailLimit:  ipLimiter{burst: 10, every: 30 * time.Second},
		changeLimit: ipLimiter{burst: 5, every: time.Minute},
		totpLimit:   ipLimiter{burst: 10, every: 5 * time.Minute},
	}
	if s.basePublicURL == "" && s.oidcCfg != nil {
		s.basePublicURL = strings.TrimSuffix(s.oidcCfg.PublicURL, "/")
	}
}

func (s *Server) limitLocal(r *http.Request) error {
	if d := s.local.limit.take(s.observedIP(r), time.Now()); d > 0 {
		return tooManyLogins(d)
	}
	return nil
}

// emailLimitKey is the bucket of a sign-in to email from ip: per email AND
// client network (the address, a /64 for IPv6), so failed attempts from
// elsewhere cannot lock the owner out (S4/B12); the per-IP limit still
// caps each client.
func emailLimitKey(email, ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil && a.Is6() && !a.Is4In6() {
		ip = netip.PrefixFrom(a, 64).Masked().String()
	}
	return email + "\x00" + ip
}

// ---- passwords ----

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, 32)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iterations, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// checkPassword reports whether password matches stored (hashPassword).
func checkPassword(stored, password string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > 10_000_000 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[2])
	want, err2 := enc.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func (s *Server) dummyHash() string {
	s.local.dummyOnce.Do(func() { s.local.dummy, _ = hashPassword(randString(16)) })
	return s.local.dummy
}

// account is the body of setup and invitation acceptance.
type account struct {
	Email    string `json:"email"`
	Name     string `json:"name"`
	Password string `json:"password"`
}

func normEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

func validEmail(e string) bool {
	at := strings.IndexByte(e, '@')
	return at >= 1 && at < len(e)-1 && len(e) <= 254 &&
		!strings.ContainsAny(e, " \t\r\n,;<>\"") && subjectRe.MatchString("user:"+e)
}

// ssoEmail reports whether single sign-on owns email: an -oidc-admin names
// it or it falls in an -oidc-allowed-domain. A local account must not take
// it (the person would then be locked out of their SSO sign-in).
func (s *Server) ssoEmail(email string) bool {
	if s.oidcCfg == nil {
		return false
	}
	for _, a := range s.oidcCfg.Admins {
		if strings.EqualFold(a, email) {
			return true
		}
	}
	_, domain, _ := strings.Cut(email, "@")
	for _, d := range s.oidcCfg.AllowedDomains {
		if strings.EqualFold(strings.TrimPrefix(d, "@"), domain) {
			return true
		}
	}
	return false
}

func (a *account) check(v *validation) {
	a.Email = normEmail(a.Email)
	a.Name = strings.TrimSpace(a.Name)
	if !validEmail(a.Email) {
		v.add("email", "must be an email address")
	}
	if len(a.Name) > 100 {
		v.add("name", "at most 100 characters")
	}
	checkNewPassword(v, "password", a.Password)
}

func checkNewPassword(v *validation, field, p string) {
	switch {
	case len(p) < minPassword:
		v.add(field, "at least %d characters", minPassword)
	case len(p) > maxPassword:
		v.add(field, "at most %d characters", maxPassword)
	}
}

// emailTaken reports whether any account, local or SSO, uses email: in an
// ACL user:<email> must name one person.
func emailTaken(ctx context.Context, q querier, email string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE email = ?`, email).Scan(&n)
	return n > 0, err
}

var errEmailTaken = errf(http.StatusConflict, "user_email_conflict", "another account already uses this email")

var errInviteEmail = errf(http.StatusConflict, "invite_email_mismatch",
	"this invitation is for another email address")

var errEmailNamed = errf(http.StatusConflict, "user_email_named",
	"the network already gives access to this email: ask an admin for the invitation, or use another email")

// createLocalUser inserts a local account in tx and emits user.created.
func (s *Server) createLocalUser(ctx context.Context, tx *sql.Tx, ch *txState, a account, hash, role string) (*userJSON, error) {
	taken, err := emailTaken(ctx, tx, a.Email)
	if err != nil {
		return nil, err
	}
	if taken {
		return nil, errEmailTaken
	}
	id, now := newID("usr"), ms(s.now())
	if _, err := tx.ExecContext(ctx, `INSERT INTO users (id, issuer, sub, email, name, created_at, last_login_at, password_hash, role)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, localIssuer, id, a.Email, a.Name, now, now, hash, role); err != nil {
		return nil, err
	}
	u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` WHERE id = ?`, id))
	if err != nil {
		return nil, err
	}
	ch.emit(nil, EventUserCreated, u)
	return u, nil
}

// ---- sessions ----

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// sameOrigin reports whether r comes from the panel's origin: its Origin
// header names the host r was sent to (or the public URL's).
func (s *Server) sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" || o == "null" {
		return false
	}
	u, err := url.Parse(o)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	if s.basePublicURL != "" {
		if p, err := url.Parse(s.basePublicURL); err == nil && strings.EqualFold(p.Host, u.Host) && p.Scheme == u.Scheme {
			return true
		}
	}
	return false
}

// secureCookie: https (direct, or the public URL behind a proxy).
func (s *Server) secureCookie(r *http.Request) bool {
	return r.TLS != nil || strings.HasPrefix(s.basePublicURL, "https://")
}

func (s *Server) sessionCookie(r *http.Request) string {
	for _, name := range []string{secureSessionCookieName, sessionCookieName} {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	name, secure := sessionCookieName, false
	if s.secureCookie(r) {
		name, secure = secureSessionCookieName, true
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode,
	})
}

// newSession creates a session token for u in tx, with the address and the
// browser it comes from (only its owner sees them: /v1/me/sessions).
func (s *Server) newSession(r *http.Request, tx *sql.Tx, u *userJSON) (secret string, expires time.Time, err error) {
	secret, hash := newSecret("rlt")
	now := fromMS(ms(s.now()))
	expires = now.Add(sessionTTL)
	agent := strings.ToValidUTF8(strings.ReplaceAll(r.UserAgent(), "\x00", ""), "")
	if len(agent) > 300 {
		agent = strings.ToValidUTF8(agent[:300], "")
	}
	_, err = tx.ExecContext(r.Context(), `INSERT INTO api_tokens (id, description, hash, created_at, expires_at, user_pk, session_ip, session_agent)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, newID("tok"), "panel "+u.Email, hash, ms(now), ms(expires), u.pk, s.observedIP(r), agent)
	return secret, expires, err
}

type sessionJSON struct {
	User      userJSON  `json:"user"`
	ExpiresAt time.Time `json:"expires_at"`
}

var errNotJSON = errf(http.StatusUnsupportedMediaType, "unsupported_media_type", "the body must be JSON (Content-Type: application/json)")

// public runs an unauthenticated handler that may set cookies on w. What
// changes something must come from the panel itself or from a client that
// is not a browser (no Origin), with a JSON body: a cross-site HTML form
// (text/plain, no preflight) cannot sign the browser in to another
// account (login CSRF, S5).
func (s *Server) public(h func(w http.ResponseWriter, r *http.Request) (int, any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.checkPublic(r); err != nil {
			s.writeResult(w, 0, nil, err)
			return
		}
		status, body, err := h(w, r)
		s.writeResult(w, status, body, err)
	}
}

func (s *Server) checkPublic(r *http.Request) error {
	if safeMethod(r.Method) {
		return nil
	}
	if _, ok := r.Header["Origin"]; ok && !s.sameOrigin(r) {
		return errCrossOrigin
	}
	if r.ContentLength == 0 {
		return nil
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return errNotJSON
	}
	return nil
}

// createSession is POST /v1/auth/session: sign in with email and
// password, and a code if the account has two-factor on (401 totp_required
// without one: the panel asks for it and sends everything again).
func (s *Server) createSession(w http.ResponseWriter, r *http.Request) (int, any, error) {
	if err := s.limitLocal(r); err != nil {
		return 0, nil, err
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if d := s.local.emailLimit.take(emailLimitKey(email, s.observedIP(r)), time.Now()); d > 0 {
		return 0, nil, tooManyLogins(d)
	}
	ctx := r.Context()
	var (
		pk   int64
		hash sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `SELECT pk, password_hash FROM users WHERE email = ? AND password_hash IS NOT NULL`, email).Scan(&pk, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		checkPassword(s.dummyHash(), req.Password) // same cost as a wrong password
		return 0, nil, errBadCredentials
	}
	if err != nil {
		return 0, nil, err
	}
	if len(req.Password) > maxPassword || !checkPassword(hash.String, req.Password) {
		return 0, nil, errBadCredentials
	}
	if normCode(req.Code) != "" {
		if err := s.limitTOTP(pk); err != nil {
			return 0, nil, err
		}
	}
	var (
		out    sessionJSON
		secret string
	)
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE pk = ?`, ms(s.now()), pk); err != nil {
			return err
		}
		if err := s.useTOTP(ctx, tx, pk, req.Code); err != nil {
			return err
		}
		u, err := s.userByPK(ctx, tx, pk)
		if err != nil {
			return err
		}
		secret, out.ExpiresAt, err = s.newSession(r, tx, u)
		out.User = *u
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, errBadCredentials // deleted meanwhile
	}
	if err != nil {
		return 0, nil, err
	}
	s.setSessionCookie(w, r, secret, int(sessionTTL/time.Second))
	return http.StatusCreated, out, nil
}

// deleteSession is DELETE /v1/auth/session: sign out (the session's token
// is deleted, the cookie cleared).
func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request) (int, any, error) {
	secret := s.sessionCookie(r)
	if secret != "" {
		if !s.sameOrigin(r) {
			return 0, nil, errCrossOrigin
		}
		if _, err := s.execRetry(r.Context(), `DELETE FROM api_tokens WHERE hash = ? AND user_pk IS NOT NULL`,
			hashSecret(secret)); err != nil {
			return 0, nil, err
		}
	}
	s.setSessionCookie(w, r, "", -1)
	return http.StatusNoContent, nil, nil
}

// ---- first admin (setup) ----

// NeedsSetup reports whether the server has no admin account yet.
func (s *Server) NeedsSetup(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role = ?`, roleAdmin).Scan(&n)
	return n == 0, err
}

// SetupCode returns a new setup code (the previous one stops working), or
// "" if the server already has an admin account. Whoever has it creates the
// first admin account at <public URL>/setup#code=<code>.
func (s *Server) SetupCode(ctx context.Context) (string, error) {
	need, err := s.NeedsSetup(ctx)
	if err != nil || !need {
		return "", err
	}
	code := randString(15) // 24 base32 characters, 120 bits
	_, err = s.execRetry(ctx, `INSERT INTO meta (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, metaSetupCode, hex.EncodeToString(hashSecret(code)))
	return code, err
}

// SetupCodeFor is SetupCode on a database opened with OpenDB, without a
// running control (relnet control setup-url).
func SetupCodeFor(ctx context.Context, db *sql.DB) (string, error) {
	s := offlineServer(ctx, db)
	return s.SetupCode(ctx)
}

// SetupURL is where the setup code is used: <base>/setup#code=<code>.
func SetupURL(base, code string) string {
	return strings.TrimSuffix(base, "/") + "/setup#code=" + url.QueryEscape(code)
}

func (s *Server) getSetup(w http.ResponseWriter, r *http.Request) (int, any, error) {
	need, err := s.NeedsSetup(r.Context())
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, struct {
		NeedsSetup bool `json:"needs_setup"`
		SSO        bool `json:"sso"` // single sign-on configured: machines can join with relnet up -login
	}{need, s.oidcCfg != nil}, nil
}

// postSetup is POST /v1/setup: the first admin account, with the setup code.
func (s *Server) postSetup(w http.ResponseWriter, r *http.Request) (int, any, error) {
	if err := s.limitLocal(r); err != nil {
		return 0, nil, err
	}
	var req struct {
		Code string `json:"code"`
		account
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var v validation
	req.account.check(&v)
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	if need, err := s.NeedsSetup(ctx); err != nil {
		return 0, nil, err
	} else if !need {
		return 0, nil, errSetupDone
	}
	hash, err := hashPassword(req.Password)
	if err != nil {
		return 0, nil, err
	}
	var (
		out    sessionJSON
		secret string
	)
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		// The DELETE first (SQLite takes the write lock with it): a
		// concurrent setup with the same code finds it gone.
		var stored string
		err := tx.QueryRowContext(ctx, `DELETE FROM meta WHERE key = ? RETURNING value`, metaSetupCode).Scan(&stored)
		if errors.Is(err, sql.ErrNoRows) {
			return errSetupCode
		}
		if err != nil {
			return err
		}
		want, _ := hex.DecodeString(stored)
		if req.Code == "" || subtle.ConstantTimeCompare(hashSecret(req.Code), want) != 1 {
			return errSetupCode
		}
		var admins int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role = ?`, roleAdmin).Scan(&admins); err != nil {
			return err
		}
		if admins > 0 {
			return errSetupDone
		}
		u, err := s.createLocalUser(ctx, tx, ch, req.account, hash, roleAdmin)
		if err != nil {
			return err
		}
		secret, out.ExpiresAt, err = s.newSession(r, tx, u)
		out.User = *u
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	s.log.Printf("setup: admin account %s created", out.User.Email)
	s.setSessionCookie(w, r, secret, int(sessionTTL/time.Second))
	return http.StatusCreated, out, nil
}

// ---- invitations ----

type inviteJSON struct {
	pk        int64
	ID        string `json:"id"`
	NetworkID string `json:"network_id"`
	Role      string `json:"role"`
	RoleName  string `json:"role_name"`
	// Email is who the invitation is for (fixed: the invited person cannot
	// change it); nil for an open invitation, where they pick theirs.
	Email     *string    `json:"email"`
	CreatedBy string     `json:"created_by"`
	Status    string     `json:"status"` // pending | used | expired | revoked
	UsedBy    *string    `json:"used_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at"`
	RevokedAt *time.Time `json:"revoked_at"`
	// Only when created: the secret and, with a public URL, the link
	// (<public URL>/invite#<secret>).
	Secret string `json:"secret,omitempty"`
	URL    string `json:"url,omitempty"`
}

const inviteCols = `i.pk, i.id, net.id, i.role, i.email, i.created_by, u.email, i.created_at, i.expires_at, i.used_at, i.revoked_at,
	(SELECT name FROM roles WHERE roles.id = i.role)
	FROM invites i JOIN networks net ON net.pk = i.network_pk LEFT JOIN users u ON u.pk = i.used_by_pk`

func scanInvite(sc interface{ Scan(...any) error }, now time.Time) (*inviteJSON, error) {
	var (
		in               inviteJSON
		email, usedBy    sql.NullString
		created, expires int64
		used, revoked    sql.NullInt64
		roleName         sql.NullString
	)
	if err := sc.Scan(&in.pk, &in.ID, &in.NetworkID, &in.Role, &email, &in.CreatedBy, &usedBy, &created, &expires, &used, &revoked, &roleName); err != nil {
		return nil, err
	}
	in.RoleName = roleLabel(in.Role, roleName.String)
	in.Email = optString(email)
	in.UsedBy, in.CreatedAt, in.ExpiresAt, in.UsedAt, in.RevokedAt = optString(usedBy), fromMS(created), fromMS(expires), optTime(used), optTime(revoked)
	switch {
	case in.UsedAt != nil:
		in.Status = "used"
	case in.RevokedAt != nil:
		in.Status = "revoked"
	case !in.ExpiresAt.After(now):
		in.Status = "expired"
	default:
		in.Status = "pending"
	}
	return &in, nil
}

// createInvite is POST /v1/networks/{network}/invites.
func (s *Server) createInvite(r *http.Request, c *caller) (int, any, error) {
	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	var req struct {
		TTL   string `json:"ttl"`
		Role  string `json:"role"`
		Email string `json:"email"`
	}
	if body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<16)); err != nil {
		return 0, nil, errf(http.StatusBadRequest, "invalid_request", "cannot read body: %v", err)
	} else if len(strings.TrimSpace(string(body))) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			return 0, nil, errf(http.StatusBadRequest, "invalid_request", "invalid JSON body: %v", err)
		}
	}
	ttl := inviteTTL
	var v validation
	if req.TTL != "" {
		if ttl, err = parseTTL(req.TTL); err != nil {
			v.add("ttl", "%v", err)
		} else if ttl > 30*24*time.Hour {
			v.add("ttl", "at most 30d")
		}
	}
	var email any // NULL: an open invitation
	if req.Email != "" {
		req.Email = normEmail(req.Email)
		if !validEmail(req.Email) {
			v.add("email", "must be an email address")
		}
		email = req.Email
	}
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	if req.Role == "" {
		req.Role = roleUser
	}
	secret, hash := newSecret("rli")
	now := fromMS(ms(s.now()))
	id := newID("inv")
	err = s.tx(r.Context(), func(tx *sql.Tx, ch *txState) error {
		if _, err := assignableRole(r.Context(), tx, c, req.Role); err != nil {
			return err
		}
		_, err := tx.ExecContext(r.Context(), `INSERT INTO invites (id, hash, network_pk, role, email, created_by, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, id, hash, n.pk, req.Role, email, c.aclAuthor(), ms(now), ms(now.Add(ttl)))
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	in, err := scanInvite(s.db.QueryRowContext(r.Context(), `SELECT `+inviteCols+` WHERE i.id = ?`, id), now)
	if err != nil {
		return 0, nil, err
	}
	in.Secret = secret
	if s.basePublicURL != "" {
		in.URL = s.basePublicURL + "/invite#" + secret
	}
	return http.StatusCreated, in, nil
}

// listInvites is GET /v1/networks/{network}/invites (newest first).
func (s *Server) listInvites(r *http.Request, c *caller) (int, any, error) {
	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT `+inviteCols+` WHERE i.network_pk = ? ORDER BY i.pk DESC LIMIT 200`, n.pk)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	now := s.now()
	items := []inviteJSON{}
	for rows.Next() {
		in, err := scanInvite(rows, now)
		if err != nil {
			return 0, nil, err
		}
		items = append(items, *in)
	}
	return http.StatusOK, list[inviteJSON]{Data: items}, rows.Err()
}

// revokeInvite is DELETE /v1/networks/{network}/invites/{id}.
func (s *Server) revokeInvite(r *http.Request, c *caller) (int, any, error) {
	n, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	res, err := s.execRetry(r.Context(), `UPDATE invites SET revoked_at = ? WHERE network_pk = ? AND id = ? AND used_at IS NULL AND revoked_at IS NULL`,
		ms(s.now()), n.pk, r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	if k, _ := res.RowsAffected(); k == 0 {
		var exists int
		if err := s.db.QueryRowContext(r.Context(), `SELECT count(*) FROM invites WHERE network_pk = ? AND id = ?`, n.pk, r.PathValue("id")).Scan(&exists); err != nil {
			return 0, nil, err
		}
		if exists == 0 {
			return 0, nil, notFound("invite")
		}
	}
	return http.StatusNoContent, nil, nil
}

// pendingInvite is the invitation secret opens in q (errInviteInvalid if
// none is pending).
func (s *Server) pendingInvite(ctx context.Context, q querier, secret string) (*inviteJSON, int64, string, error) {
	var netPK int64
	var netName string
	row := q.QueryRowContext(ctx, `SELECT `+strings.Replace(inviteCols, "i.pk,", "i.pk, i.network_pk, net.name,", 1)+` WHERE i.hash = ?`, hashSecret(secret))
	var (
		in               inviteJSON
		email, usedBy    sql.NullString
		created, expires int64
		used, revoked    sql.NullInt64
		roleName         sql.NullString
	)
	err := row.Scan(&in.pk, &netPK, &netName, &in.ID, &in.NetworkID, &in.Role, &email, &in.CreatedBy, &usedBy, &created, &expires, &used, &revoked, &roleName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, "", errInviteInvalid
	}
	if err != nil {
		return nil, 0, "", err
	}
	if used.Valid || revoked.Valid || expires <= ms(s.now()) {
		return nil, 0, "", errInviteInvalid
	}
	in.Email = optString(email)
	in.CreatedAt, in.ExpiresAt, in.Status = fromMS(created), fromMS(expires), "pending"
	return &in, netPK, netName, nil
}

type networkRefJSON struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// lookupInvite is POST /v1/invites/lookup: what an invitation link opens,
// for the panel's acceptance page.
func (s *Server) lookupInvite(w http.ResponseWriter, r *http.Request) (int, any, error) {
	if err := s.limitLocal(r); err != nil {
		return 0, nil, err
	}
	var req struct {
		Secret string `json:"secret"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	in, _, name, err := s.pendingInvite(r.Context(), s.db, req.Secret)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, struct {
		Network   networkRefJSON `json:"network"`
		Email     *string        `json:"email"` // fixed by the invitation; nil: pick one
		ExpiresAt time.Time      `json:"expires_at"`
	}{networkRefJSON{in.NetworkID, name}, in.Email, in.ExpiresAt}, nil
}

// acceptInvite is POST /v1/invites/accept: a new account (role user) in the
// invitation's network, signed in.
func (s *Server) acceptInvite(w http.ResponseWriter, r *http.Request) (int, any, error) {
	if err := s.limitLocal(r); err != nil {
		return 0, nil, err
	}
	var req struct {
		Secret string `json:"secret"`
		account
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	in, _, _, err := s.pendingInvite(ctx, s.db, req.Secret)
	if err != nil {
		return 0, nil, err
	}
	if in.Email != nil {
		// The invitation names its person: their email, not one they pick.
		if req.Email != "" && normEmail(req.Email) != *in.Email {
			return 0, nil, errInviteEmail
		}
		req.Email = *in.Email
	}
	var v validation
	req.account.check(&v)
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	hash, err := hashPassword(req.Password)
	if err != nil {
		return 0, nil, err
	}
	var (
		out    sessionJSON
		secret string
	)
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		// Claim the invitation first: a second acceptance finds it used.
		now := ms(s.now())
		res, err := tx.ExecContext(ctx, `UPDATE invites SET used_at = ? WHERE hash = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?`,
			now, hashSecret(req.Secret), now)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			return errInviteInvalid
		}
		var invPK, netPK int64
		var role string
		var fixed sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT pk, network_pk, role, email FROM invites WHERE hash = ?`, hashSecret(req.Secret)).Scan(&invPK, &netPK, &role, &fixed); err != nil {
			return err
		}
		if fixed.Valid && fixed.String != req.Email {
			return errInviteEmail
		}
		if err := s.inviteStands(ctx, tx, invPK, netPK, role, req.Email, fixed.Valid); err != nil {
			return err
		}
		u, err := s.createLocalUser(ctx, tx, ch, req.account, hash, role)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE invites SET used_by_pk = ? WHERE pk = ?`, u.pk, invPK); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO memberships (user_pk, network_pk, created_at) VALUES (?, ?, ?)`, u.pk, netPK, now); err != nil {
			return err
		}
		secret, out.ExpiresAt, err = s.newSession(r, tx, u)
		out.User = *u
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	s.setSessionCookie(w, r, secret, int(sessionTTL/time.Second))
	return http.StatusCreated, out, nil
}

// inviteStands checks an invitation when it is accepted. Access grants and
// the ACL identify people by email, so the email must not be one they
// already name (nor one single sign-on owns: an -oidc-admin or an
// -oidc-allowed-domain) unless an admin (or a server token) chose it: an
// invitation with a fixed email from an admin. One made by a person who is
// not an admin (any more) only gives role user.
func (s *Server) inviteStands(ctx context.Context, tx *sql.Tx, invPK, netPK int64, role, email string, fixed bool) error {
	var by string
	if err := tx.QueryRowContext(ctx, `SELECT created_by FROM invites WHERE pk = ?`, invPK).Scan(&by); err != nil {
		return err
	}
	admin := true
	if creator, person := strings.CutPrefix(by, "user:"); person {
		var admins int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE email = ? AND (role IS NULL OR role = ?)`, creator, roleAdmin).Scan(&admins); err != nil {
			return err
		}
		admin = admins > 0
	}
	if !admin && role != roleUser {
		return errInviteInvalid
	}
	if admin && fixed {
		return nil
	}
	if s.ssoEmail(email) {
		return errEmailNamed
	}
	ref := "user:" + email
	var named int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM access WHERE network_pk = ? AND (subject = ? OR target = ?) AND revoked_at IS NULL AND expires_at > ?`,
		netPK, ref, ref, ms(s.now())).Scan(&named); err != nil {
		return err
	}
	if named > 0 {
		return errEmailNamed
	}
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT doc FROM acls WHERE network_pk = ? ORDER BY version DESC LIMIT 1`, netPK).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	doc, _ := acl.Parse([]byte(raw))
	if doc == nil {
		return errEmailNamed // cannot tell: an admin can invite them
	}
	// Both sides through encoding/json, so they escape alike.
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	needle, err := json.Marshal(ref)
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(string(b)), strings.ToLower(string(needle))) {
		return errEmailNamed
	}
	return nil
}

// ---- the signed-in person (/v1/me) ----

// myNetworks are the networks c's person may enroll machines in: every
// network for an admin, its memberships for a user.
func (s *Server) myNetworks(ctx context.Context, q querier, c *caller) ([]networkRefJSON, []int64, error) {
	query := `SELECT pk, id, name FROM networks ORDER BY name`
	var args []any
	if c.user.role != roleAdmin {
		query = `SELECT n.pk, n.id, n.name FROM networks n JOIN memberships m ON m.network_pk = n.pk WHERE m.user_pk = ? ORDER BY n.name`
		args = append(args, c.user.pk)
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out, pks := []networkRefJSON{}, []int64{}
	for rows.Next() {
		var n networkRefJSON
		var pk int64
		if err := rows.Scan(&pk, &n.ID, &n.Name); err != nil {
			return nil, nil, err
		}
		out, pks = append(out, n), append(pks, pk)
	}
	return out, pks, rows.Err()
}

// getMe is GET /v1/me.
func (s *Server) getMe(r *http.Request, c *caller) (int, any, error) {
	u, err := s.userByPK(r.Context(), s.db, c.user.pk)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, errUnauthorized
	}
	if err != nil {
		return 0, nil, err
	}
	nets, _, err := s.myNetworks(r.Context(), s.db, c)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, struct {
		User     userJSON         `json:"user"`
		Networks []networkRefJSON `json:"networks"`
	}{*u, nets}, nil
}

func (s *Server) myNodes(ctx context.Context, c *caller, extra string, args ...any) ([]*nodeRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+nodeCols+` WHERE n.owner_user_pk = ? AND `+liveNodes+extra+` ORDER BY n.pk`,
		append(append([]any{c.user.pk}, s.liveArgs()...), args...)...)
	if err != nil {
		return nil, err
	}
	var ns []*nodeRow
	for rows.Next() {
		n, err := s.scanNode(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		ns = append(ns, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ns, s.fillNodeRoutes(ctx, s.db, ns...)
}

// listMyMachines is GET /v1/me/machines: the person's own nodes.
func (s *Server) listMyMachines(r *http.Request, c *caller) (int, any, error) {
	ns, err := s.myNodes(r.Context(), c, "")
	if err != nil {
		return 0, nil, err
	}
	items := []nodeJSON{}
	for _, n := range ns {
		items = append(items, n.nodeJSON)
	}
	return http.StatusOK, list[nodeJSON]{Data: items}, nil
}

// deleteMyMachine is DELETE /v1/me/machines/{id} (a node id).
func (s *Server) deleteMyMachine(r *http.Request, c *caller) (int, any, error) {
	ns, err := s.myNodes(r.Context(), c, " AND n.id = ?", r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	if len(ns) == 0 {
		return 0, nil, notFound("node")
	}
	return http.StatusNoContent, nil, s.removeNode(r.Context(), ns[0], ReasonDeleted)
}

// createMyAuthKey is POST /v1/me/auth-keys {network}: a single-use auth key,
// valid one hour, whose node belongs to the person.
func (s *Server) createMyAuthKey(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Network string `json:"network"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	nets, pks, err := s.myNetworks(ctx, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	idx := -1
	for i, n := range nets {
		if req.Network != "" && (n.ID == req.Network || n.Name == req.Network) {
			idx = i
		}
	}
	if idx < 0 {
		return 0, nil, notFound("network")
	}
	now := fromMS(ms(s.now()))
	k := &authKeyRow{
		ID: newID("ak"), networkPK: pks[idx], networkID: nets[idx].ID, Description: c.user.Email + " (personal)",
		Tags: []string{}, CreatedAt: now, ExpiresAt: now.Add(keyTTL),
	}
	secret, hash := newSecret("rla")
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO auth_keys
			(id, network_pk, description, hash, reusable, ephemeral, tags, created_at, expires_at, owner_user_pk, created_by)
			VALUES (?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?)`,
			k.ID, k.networkPK, k.Description, hash, false, false, ms(now), ms(k.ExpiresAt), c.user.pk, c.aclAuthor()) // M7: created_by
		if err != nil {
			return err
		}
		ch.emit(&k.networkID, EventAuthKeyCreated, k.json(now))
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	out := k.json(now)
	out.Key = secret
	return http.StatusCreated, out, nil
}

// listMyAccess is GET /v1/me/access: the active access grants that name the
// person (user:<email>) or one of their machines (node:<name>), as subject
// or target, in the networks they belong to. For an agent token, those whose
// subject is its own.
func (s *Server) listMyAccess(r *http.Request, c *caller) (int, any, error) {
	var (
		ctx   = r.Context()
		self  = c.subject
		pks   []int64
		names = map[int64][]string{}
	)
	if self != "" {
		pks = []int64{*c.tokenNetwork}
	} else {
		self = "user:" + c.user.Email
		var err error
		if _, pks, err = s.myNetworks(ctx, s.db, c); err != nil {
			return 0, nil, err
		}
		ns, err := s.myNodes(ctx, c, "")
		if err != nil {
			return 0, nil, err
		}
		for _, n := range ns {
			names[n.networkPK] = append(names[n.networkPK], "node:"+n.Name, "node:"+n.ID)
		}
	}
	var got []*accessRow
	for _, pk := range pks {
		refs := append([]string{self}, names[pk]...)
		ph := strings.TrimSuffix(strings.Repeat("?, ", len(refs)), ", ")
		args := []any{pk, ms(s.now())}
		for range 2 {
			for _, ref := range refs {
				args = append(args, ref)
			}
		}
		rows, err := s.db.QueryContext(ctx, `SELECT `+accessCols+` WHERE a.network_pk = ? AND a.revoked_at IS NULL AND a.expires_at > ?
			AND (a.subject IN (`+ph+`) OR a.target IN (`+ph+`)) ORDER BY a.pk`, args...)
		if err != nil {
			return 0, nil, err
		}
		for rows.Next() {
			a, err := s.scanAccess(rows)
			if err != nil {
				rows.Close()
				return 0, nil, err
			}
			got = append(got, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, nil, err
		}
	}
	if err := s.fillTargetIPs(ctx, s.db, got...); err != nil {
		return 0, nil, err
	}
	items := []accessJSON{}
	for _, a := range got {
		items = append(items, a.accessJSON)
	}
	return http.StatusOK, list[accessJSON]{Data: items}, nil
}

// ---- recovery (relnet control reset-password) ----

// ResetPassword sets a new random password for the local account email of
// db (opened with OpenDB) and ends its sessions; it returns the password
// (shown once). It does not start a control.
func ResetPassword(ctx context.Context, db *sql.DB, email string) (string, error) {
	s := offlineServer(ctx, db)
	email = strings.ToLower(strings.TrimSpace(email))
	password := randString(10) // 16 base32 characters
	hash, err := hashPassword(password)
	if err != nil {
		return "", err
	}
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		var pk int64
		err := tx.QueryRowContext(ctx, `UPDATE users SET password_hash = ? WHERE email = ? AND role IS NOT NULL RETURNING pk`, hash, email).Scan(&pk)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("no local account with email %s", email)
		}
		if err != nil {
			return err
		}
		return s.passwordChanged(ctx, tx, ch, pk, "server", viaServer)
	})
	return password, err
}
