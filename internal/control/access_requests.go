package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"relnet/internal/acl"
)

// Access requests (api/openapi.yaml 0.13.0): a person or an agent asks for a
// temporary access grant for themselves, and somebody with access:write (or
// the ACL's auto_approvers.access) decides.
//
// A request belongs to an account or to an agent token (requester_user_pk,
// requester_token_pk), not to its subject: two tokens may share a name and
// do not see each other's. It leaves pending once, in settleRequest, in the
// transaction that creates the grant if there is one. A pending request past
// expires_at is expired for every reader, swept or not.

const (
	requestPending   = "pending"
	requestApproved  = "approved"
	requestDenied    = "denied"
	requestCancelled = "cancelled"
	requestExpired   = "expired"

	requestTTL        = 24 * time.Hour // to decide it
	maxPendingRequest = 20             // per requester
	maxHourlyRequests = 60             // per requester, whatever became of them
	maxRequestReason  = 200            // characters

	autoPolicy = "auto:policy"
	// accessPage is the panel's page of grants and requests.
	accessPage = "/#/access"
)

var (
	errRequestNotPending = errf(http.StatusConflict, "request_not_pending",
		"this request is not pending any more: it was decided, cancelled or expired")
	errRequestNotApproved = errf(http.StatusConflict, "request_not_approved", "this request is not approved")
	errRequestClaimed     = errf(http.StatusConflict, "request_claimed", "the join key of this request was already handed out")
	errRequestLimit       = errf(http.StatusConflict, "request_limit",
		"%d requests are pending already: wait for a decision or cancel one", maxPendingRequest)
	errRequesterGone = errf(http.StatusConflict, "requester_gone",
		"whoever asked can no longer use it: the agent token expired or the account is gone")
)

// tooManyRequests is the 429 of a requester over maxHourlyRequests.
func tooManyRequests(retry time.Duration) *apiError {
	e := errf(http.StatusTooManyRequests, "rate_limited", "at most %d access requests an hour; try again later", maxHourlyRequests)
	e.headers = http.Header{"Retry-After": {strconv.Itoa(max(1, int(math.Ceil(retry.Seconds()))))}}
	return e
}

// accessRequestJSON is the AccessRequest schema.
type accessRequestJSON struct {
	ID             string             `json:"id"`
	NetworkID      string             `json:"network_id"`
	Subject        string             `json:"subject"`
	Target         string             `json:"target"`
	Ports          []int              `json:"ports"`
	TTL            string             `json:"ttl"`
	Reason         string             `json:"reason"`
	Status         string             `json:"status"`
	CreatedAt      time.Time          `json:"created_at"`
	ExpiresAt      time.Time          `json:"expires_at"`
	DecidedAt      *time.Time         `json:"decided_at"`
	DecidedBy      *string            `json:"decided_by"`
	DecisionReason string             `json:"decision_reason"`
	Access         *requestAccessJSON `json:"access"`
	ClaimedAt      *time.Time         `json:"claimed_at"`
}

// requestAccessJSON is the AccessRequestAccess schema.
type requestAccessJSON struct {
	ID        string    `json:"id"`
	Ports     []int     `json:"ports"`
	Status    string    `json:"status"`
	ExpiresAt time.Time `json:"expires_at"`
}

type accessRequestRow struct {
	pk, networkPK   int64
	userPK, tokenPK sql.NullInt64 // who asked: one of the two
	accessPK        sql.NullInt64
	ttl             time.Duration
	accessRequestJSON
}

const accessRequestCols = `q.pk, q.network_pk, q.requester_user_pk, q.requester_token_pk, q.access_pk, q.id, net.id,
	q.subject, q.target, q.ports, q.ttl_ms, q.reason, q.status, q.created_at, q.expires_at, q.decided_at, q.decided_by,
	q.decision_reason, q.claimed_at, a.id, a.ports, a.expires_at, a.revoked_at
	FROM access_requests q JOIN networks net ON net.pk = q.network_pk LEFT JOIN access a ON a.pk = q.access_pk`

func (s *Server) scanAccessRequest(sc interface{ Scan(...any) error }) (*accessRequestRow, error) {
	var (
		q                              accessRequestRow
		ports                          string
		ttlMS, created, expires        int64
		decided, claimed               sql.NullInt64
		by, accessID, accessPorts      sql.NullString
		accessExpires, accessRevokedAt sql.NullInt64
	)
	if err := sc.Scan(&q.pk, &q.networkPK, &q.userPK, &q.tokenPK, &q.accessPK, &q.ID, &q.NetworkID,
		&q.Subject, &q.Target, &ports, &ttlMS, &q.Reason, &q.Status, &created, &expires, &decided, &by,
		&q.DecisionReason, &claimed, &accessID, &accessPorts, &accessExpires, &accessRevokedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(ports), &q.Ports); err != nil {
		return nil, err
	}
	q.ttl = time.Duration(ttlMS) * time.Millisecond
	q.TTL, q.CreatedAt, q.ExpiresAt = formatTTL(q.ttl), fromMS(created), fromMS(expires)
	q.DecidedAt, q.DecidedBy, q.ClaimedAt = optTime(decided), optString(by), optTime(claimed)
	now := s.now()
	if q.Status == requestPending && !q.ExpiresAt.After(now) { // not swept yet
		q.Status, q.DecidedAt = requestExpired, &q.ExpiresAt
	}
	if accessID.Valid {
		a := &requestAccessJSON{ID: accessID.String, ExpiresAt: fromMS(accessExpires.Int64)}
		if err := json.Unmarshal([]byte(accessPorts.String), &a.Ports); err != nil {
			return nil, err
		}
		a.Status = accessStatus(optTime(accessRevokedAt), a.ExpiresAt, now)
		q.Access = a
	}
	return &q, nil
}

func (s *Server) loadAccessRequest(ctx context.Context, q querier, where string, args ...any) (*accessRequestRow, error) {
	a, err := s.scanAccessRequest(q.QueryRowContext(ctx, `SELECT `+accessRequestCols+` WHERE `+where, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFound("access request")
	}
	return a, err
}

// panelURL is a page of the panel; nil when the server does not know its
// public URL.
func (s *Server) panelURL(page string) *string {
	if s.basePublicURL == "" {
		return nil
	}
	return strPtr(s.basePublicURL + page)
}

// emitRequest emits typ about request pk as it is now.
func (s *Server) emitRequest(ctx context.Context, tx *sql.Tx, ch *txState, typ string, pk int64) (*accessRequestRow, error) {
	q, err := s.loadAccessRequest(ctx, tx, `q.pk = ?`, pk)
	if err != nil {
		return nil, err
	}
	ch.emit(&q.NetworkID, typ, struct {
		accessRequestJSON
		URL *string `json:"url"`
	}{q.accessRequestJSON, s.panelURL(accessPage)})
	return q, nil
}

// settleRequest takes request pk out of pending, once, and emits
// access_request.<status>. by "" is nobody (it expired).
func (s *Server) settleRequest(ctx context.Context, tx *sql.Tx, ch *txState, pk int64, status string, at time.Time, by, reason string,
	accessPK sql.NullInt64) (*accessRequestRow, error) {
	res, err := tx.ExecContext(ctx, `UPDATE access_requests SET status = ?, decided_at = ?, decided_by = ?, decision_reason = ?, access_pk = ?
		WHERE pk = ? AND status = 'pending'`,
		status, ms(at), sql.NullString{String: by, Valid: by != ""}, reason, accessPK, pk)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, errRequestNotPending
	}
	return s.emitRequest(ctx, tx, ch, "access_request."+status, pk)
}

// approveRequest turns pending request q into a grant for ports and ttl.
// The caller checked them, the target and the requester.
func (s *Server) approveRequest(ctx context.Context, tx *sql.Tx, ch *txState, q *accessRequestRow, ports []int, ttl time.Duration, by string) (*accessRequestRow, error) {
	a, err := s.insertAccess(ctx, tx, ch, newGrant{networkPK: q.networkPK, subject: q.Subject, target: q.Target, ports: ports, ttl: ttl,
		description: "Access request " + q.ID})
	if err != nil {
		return nil, err
	}
	return s.settleRequest(ctx, tx, ch, q.pk, requestApproved, s.now(), by, "", sql.NullInt64{Int64: a.pk, Valid: true})
}

// cancelRequestsOf cancels what a requester about to be deleted has pending.
// col is requester_user_pk or requester_token_pk.
func (s *Server) cancelRequestsOf(ctx context.Context, tx *sql.Tx, ch *txState, col string, requesterPK int64, by string) error {
	pks, err := requestPKs(ctx, tx, col+` = ? AND status = 'pending' AND expires_at > ?`, requesterPK, ms(s.now()))
	if err != nil {
		return err
	}
	for _, pk := range pks {
		if _, err := s.settleRequest(ctx, tx, ch, pk, requestCancelled, s.now(), by, "", sql.NullInt64{}); err != nil {
			return err
		}
	}
	return nil
}

// revokeGrantsOf revokes the active grants that agent token tokenPK got with
// its requests, with their join keys and nodes. What an admin gave its
// subject with createAccess stays.
func (s *Server) revokeGrantsOf(ctx context.Context, tx *sql.Tx, ch *txState, tokenPK int64) error {
	pks, err := requestPKs(ctx, tx, `requester_token_pk = ? AND status = 'approved'
		AND access_pk IN (SELECT pk FROM access WHERE revoked_at IS NULL AND expires_at > ?)`, tokenPK, ms(s.now()))
	if err != nil {
		return err
	}
	for _, pk := range pks {
		a, err := s.loadAccess(ctx, tx, `a.pk = (SELECT access_pk FROM access_requests WHERE pk = ?)`, pk)
		if err != nil {
			return err
		}
		if err := s.endAccess(ctx, tx, ch, a); err != nil {
			return err
		}
	}
	return nil
}

// sweepAccessRequests expires the pending requests nobody decided in time.
func (s *Server) sweepAccessRequests(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		pks, err := requestPKs(ctx, tx, `status = 'pending' AND expires_at <= ?`, ms(s.now()))
		if err != nil {
			return err
		}
		for _, pk := range pks {
			q, err := s.loadAccessRequest(ctx, tx, `q.pk = ?`, pk)
			if err != nil {
				return err
			}
			if _, err := s.settleRequest(ctx, tx, ch, pk, requestExpired, q.ExpiresAt, "", "", sql.NullInt64{}); err != nil {
				return err
			}
		}
		return nil
	})
}

func requestPKs(ctx context.Context, q querier, where string, args ...any) ([]int64, error) {
	rows, err := q.QueryContext(ctx, `SELECT pk FROM access_requests WHERE `+where+` ORDER BY pk`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pks []int64
	for rows.Next() {
		var pk int64
		if err := rows.Scan(&pk); err != nil {
			return nil, err
		}
		pks = append(pks, pk)
	}
	return pks, rows.Err()
}

// requesterCanUse reports whether whoever made a request is still there: an
// expired agent token keeps its row, but could not claim the join key.
func (s *Server) requesterCanUse(ctx context.Context, q querier, userPK, tokenPK sql.NullInt64) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM users WHERE pk = ? AND role IS NOT NULL) +
		(SELECT count(*) FROM api_tokens WHERE pk = ? AND (expires_at IS NULL OR expires_at > ?))`, userPK, tokenPK, ms(s.now())).Scan(&n)
	return n > 0, err
}

// listRequests is a page of the requests that match where.
func (s *Server) listRequests(r *http.Request, where string, arg int64) (int, any, error) {
	p, err := parsePage(r)
	if err != nil {
		return 0, nil, err
	}
	q := `SELECT ` + accessRequestCols + ` WHERE ` + where + ` = ? AND q.pk > ?`
	args := []any{arg, p.after}
	switch st := r.URL.Query().Get("status"); st {
	case "":
	case requestPending:
		q += ` AND q.status = 'pending' AND q.expires_at > ?`
		args = append(args, ms(s.now()))
	case requestExpired:
		q += ` AND (q.status = 'expired' OR (q.status = 'pending' AND q.expires_at <= ?))`
		args = append(args, ms(s.now()))
	case requestApproved, requestDenied, requestCancelled:
		q += ` AND q.status = ?`
		args = append(args, st)
	default:
		return 0, nil, errf(http.StatusBadRequest, "invalid_request", "status must be pending, approved, denied, cancelled or expired")
	}
	rows, err := s.db.QueryContext(r.Context(), q+` ORDER BY q.pk LIMIT ?`, append(args, p.limit+1)...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	var (
		items []accessRequestJSON
		pks   []int64
	)
	for rows.Next() {
		a, err := s.scanAccessRequest(rows)
		if err != nil {
			return 0, nil, err
		}
		items, pks = append(items, a.accessRequestJSON), append(pks, a.pk)
	}
	return http.StatusOK, makeList(items, pks, p), rows.Err()
}

// ---- whoever asks ----

// identity is the grant subject c may ask for: its own.
func (c *caller) identity() string {
	if c.subject != "" {
		return c.subject
	}
	return "user:" + c.user.Email
}

// requesterKey is the column and pk that make a request c's own.
func (c *caller) requesterKey() (col string, pk int64) {
	if c.subject != "" {
		return "q.requester_token_pk", c.tokenPK
	}
	return "q.requester_user_pk", c.user.pk
}

func (s *Server) myRequest(r *http.Request, q querier, c *caller) (*accessRequestRow, error) {
	col, pk := c.requesterKey()
	return s.loadAccessRequest(r.Context(), q, `q.id = ? AND `+col+` = ?`, r.PathValue("id"), pk)
}

// requesterNetwork is the network ref (name or ID) of those c belongs to;
// "" is the only one.
func (s *Server) requesterNetwork(ctx context.Context, q querier, c *caller, ref string) (networkRefJSON, int64, error) {
	var (
		nets []networkRefJSON
		pks  []int64
	)
	if c.subject != "" {
		var n networkRefJSON
		if err := q.QueryRowContext(ctx, `SELECT id, name FROM networks WHERE pk = ?`, *c.tokenNetwork).Scan(&n.ID, &n.Name); err != nil {
			return n, 0, err
		}
		nets, pks = []networkRefJSON{n}, []int64{*c.tokenNetwork}
	} else {
		var err error
		if nets, pks, err = s.myNetworks(ctx, q, c); err != nil {
			return networkRefJSON{}, 0, err
		}
	}
	if ref == "" && len(nets) > 1 {
		var v validation
		v.add("network", "you have several networks: say which one")
		return networkRefJSON{}, 0, v.err()
	}
	for i, n := range nets {
		if ref == "" || n.ID == ref || n.Name == ref {
			return n, pks[i], nil
		}
	}
	return networkRefJSON{}, 0, notFound("network")
}

// checkRequestTarget is checkAccessTarget for whoever asks. A machine that
// joined with a join key does not exist for them: listMyTargets leaves it
// out, and neither the check nor the request may tell.
func (s *Server) checkRequestTarget(ctx context.Context, q querier, networkPK int64, target string, v *validation) error {
	if name, ok := strings.CutPrefix(target, "node:"); ok {
		if _, ident, err := s.accessNodeExists(ctx, q, networkPK, name); err != nil {
			return err
		} else if ident {
			v.add("target", "no live node named %q", name)
			return nil
		}
	}
	return s.checkAccessTarget(ctx, q, networkPK, target, v)
}

// requestReason is text of a person or an agent as it is kept: one line,
// without the characters that would let it hide or pose as something else
// in a terminal or a chat. "" if there is nothing to see in it.
func requestReason(in string, v *validation) string {
	out := strings.Join(strings.Fields(in), " ")
	if utf8.RuneCountInString(out) > maxRequestReason {
		v.add("reason", "at most %d characters", maxRequestReason)
	}
	if strings.ContainsFunc(out, hiddenRune) {
		v.add("reason", "no control or invisible characters")
	}
	if !strings.ContainsFunc(out, func(r rune) bool {
		return r != '\u2800' && unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S) // U+2800: a blank symbol
	}) {
		return ""
	}
	return out
}

// hiddenRune reports whether r shows nothing itself. The joiners and the
// variation selectors of emoji and of some scripts are let through.
func hiddenRune(r rune) bool {
	switch r {
	case '\u200c', '\u200d', '\ufe0e', '\ufe0f':
		return false
	}
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// myTargetsJSON is the MyTargets schema.
type myTargetsJSON struct {
	Network  networkRefJSON      `json:"network"`
	Machines []targetMachineJSON `json:"machines"`
}

type targetMachineJSON struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

// listMyTargets is GET /v1/me/targets?network= (MyTargets).
func (s *Server) listMyTargets(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	net, pk, err := s.requesterNetwork(ctx, s.db, c, r.URL.Query().Get("network"))
	if err != nil {
		return 0, nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT n.name, n.tags FROM nodes n WHERE n.network_pk = ? AND n.subject IS NULL AND `+liveNodes+
		` ORDER BY n.name`, append([]any{pk}, s.liveArgs()...)...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := myTargetsJSON{Network: net, Machines: []targetMachineJSON{}}
	for rows.Next() {
		var (
			m    targetMachineJSON
			tags string
		)
		if err := rows.Scan(&m.Name, &tags); err != nil {
			return 0, nil, err
		}
		if err := json.Unmarshal([]byte(tags), &m.Tags); err != nil {
			return 0, nil, err
		}
		if m.Tags == nil {
			m.Tags = []string{}
		}
		out.Machines = append(out.Machines, m)
	}
	return http.StatusOK, out, rows.Err()
}

// checkMyAccess is POST /v1/me/access/check (MyAccessCheck →
// MyAccessCheckResult): checkAccess from the caller's own subject, saying
// less.
func (s *Server) checkMyAccess(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Network string `json:"network"`
		Target  string `json:"target"`
		Port    int    `json:"port"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	kind, name, _ := strings.Cut(req.Target, ":")
	if (kind != "node" && kind != "host") || !dnsLabel.MatchString(name) {
		var v validation
		v.add("target", "must be node:<name> or host:<name>")
		return 0, nil, v.err()
	}
	ctx := r.Context()
	res, err := s.accessCheck(ctx, c.identity(), req.Target, req.Port, func(q querier) (int64, error) {
		_, pk, err := s.requesterNetwork(ctx, q, c, req.Network)
		if err != nil {
			return 0, err
		}
		var v validation
		if err := s.checkRequestTarget(ctx, q, pk, req.Target, &v); err != nil {
			return 0, err
		}
		return pk, v.err()
	})
	var ae *apiError
	if errors.As(err, &ae) { // the names of this route's body
		for i, f := range ae.Errors {
			switch f.Field {
			case "to":
				ae.Errors[i].Field = "target"
			case "from":
				ae.Errors[i].Field = "subject"
			}
		}
	}
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, struct {
		Allowed   bool     `json:"allowed"`
		Reason    string   `json:"reason"`
		AccessIDs []string `json:"access_ids"`
	}{res.Allowed, res.Reason, res.AccessIDs}, nil
}

// listMyAccessRequests is GET /v1/me/access-requests?status=
// (AccessRequestList).
func (s *Server) listMyAccessRequests(r *http.Request, c *caller) (int, any, error) {
	col, pk := c.requesterKey()
	return s.listRequests(r, col, pk)
}

// createAccessRequest is POST /v1/me/access-requests (AccessRequestCreate →
// 201 AccessRequest). What the ACL's auto_approvers.access covers is
// approved in the same transaction.
func (s *Server) createAccessRequest(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Network string `json:"network"`
		Target  string `json:"target"`
		Ports   []int  `json:"ports"`
		TTL     string `json:"ttl"`
		Reason  string `json:"reason"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	var fields validation
	subject := c.identity()
	if !subjectRe.MatchString(subject) {
		fields.add("subject", "%q cannot be the subject of a grant", subject)
	}
	ports := accessPorts(req.Ports, &fields)
	ttl := accessTTL(req.TTL, &fields)
	reason := requestReason(req.Reason, &fields)
	if reason == "" {
		fields.add("reason", "say what the access is for")
	}
	portsJSON, _ := json.Marshal(ports)
	var userPK, tokenPK sql.NullInt64
	col, requester := c.requesterKey()
	if c.subject != "" {
		tokenPK = sql.NullInt64{Int64: requester, Valid: true}
	} else {
		userPK = sql.NullInt64{Int64: requester, Valid: true}
	}

	ctx := r.Context()
	var out *accessRequestRow
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		if ok, err := s.requesterCanUse(ctx, tx, userPK, tokenPK); err != nil {
			return err
		} else if !ok {
			return errUnauthorized // deleted since it signed in
		}
		_, netPK, err := s.requesterNetwork(ctx, tx, c, req.Network)
		if err != nil {
			return err
		}
		v := slices.Clone(fields)
		if err := s.checkRequestTarget(ctx, tx, netPK, req.Target, &v); err != nil {
			return err
		}
		if err := v.err(); err != nil {
			return err
		}
		now := fromMS(ms(s.now()))
		var pending int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM access_requests q WHERE `+col+` = ? AND q.status = 'pending' AND q.expires_at > ?`,
			requester, ms(now)).Scan(&pending); err != nil {
			return err
		}
		if pending >= maxPendingRequest {
			return errRequestLimit
		}
		// Cancelled and auto-approved ones are not pending, but each costs
		// a row, events and maybe a grant.
		var oldest int64
		err = tx.QueryRowContext(ctx, `SELECT q.created_at FROM access_requests q WHERE `+col+` = ? ORDER BY q.pk DESC LIMIT 1 OFFSET ?`,
			requester, maxHourlyRequests-1).Scan(&oldest)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if wait := fromMS(oldest).Add(time.Hour).Sub(now); err == nil && wait > 0 {
			return tooManyRequests(wait)
		}
		var pk int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO access_requests
			(id, network_pk, requester_user_pk, requester_token_pk, subject, target, ports, ttl_ms, reason, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING pk`,
			newID("areq"), netPK, userPK, tokenPK, subject, req.Target, string(portsJSON), ttl.Milliseconds(), reason,
			ms(now), ms(now.Add(requestTTL))).Scan(&pk); err != nil {
			return err
		}
		if out, err = s.emitRequest(ctx, tx, ch, EventAccessRequestCreated, pk); err != nil {
			return err
		}
		auto, err := s.autoApproved(ctx, tx, out)
		if err != nil || !auto {
			return err
		}
		out, err = s.approveRequest(ctx, tx, ch, out, out.Ports, out.ttl, autoPolicy)
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, out.accessRequestJSON, nil
}

// autoApproved reports whether the ACL in force approves q without anybody
// (auto_approvers.access), with the tags its machine carries now.
func (s *Server) autoApproved(ctx context.Context, q querier, req *accessRequestRow) (bool, error) {
	doc, _, err := s.currentACL(ctx, q, req.networkPK)
	if err != nil || doc == nil || doc.AutoApprovers == nil || len(doc.AutoApprovers.Access) == 0 {
		return false, err
	}
	var tags []string
	if name, ok := strings.CutPrefix(req.Target, "node:"); ok {
		var b string
		if err := q.QueryRowContext(ctx, `SELECT n.tags FROM nodes n WHERE n.network_pk = ? AND n.name = ? AND n.subject IS NULL AND `+liveNodes,
			append([]any{req.networkPK, name}, s.liveArgs()...)...).Scan(&b); err != nil {
			return false, err
		}
		if err := json.Unmarshal([]byte(b), &tags); err != nil {
			return false, err
		}
	}
	return acl.ApprovesAccess(doc, req.Subject, req.Target, tags, req.Ports, req.ttl), nil
}

// getMyAccessRequest is GET /v1/me/access-requests/{id} (AccessRequest).
func (s *Server) getMyAccessRequest(r *http.Request, c *caller) (int, any, error) {
	q, err := s.myRequest(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, q.accessRequestJSON, nil
}

// cancelAccessRequest is DELETE /v1/me/access-requests/{id} (204).
func (s *Server) cancelAccessRequest(r *http.Request, c *caller) (int, any, error) {
	err := s.tx(r.Context(), func(tx *sql.Tx, ch *txState) error {
		q, err := s.myRequest(r, tx, c)
		if err != nil {
			return err
		}
		if q.Status != requestPending {
			return errRequestNotPending
		}
		_, err = s.settleRequest(r.Context(), tx, ch, q.pk, requestCancelled, s.now(), c.aclAuthor(), "", sql.NullInt64{})
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

// claimAccessRequest is POST /v1/me/access-requests/{id}/claim (201
// AccessRequestClaim, with the join key). The key is minted here, so it
// never exists before the agent asks for it.
func (s *Server) claimAccessRequest(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	var out struct {
		AccessID  string    `json:"access_id"`
		JoinKey   string    `json:"join_key"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	err := s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		q, err := s.myRequest(r, tx, c)
		switch {
		case err != nil:
			return err
		case q.Status != requestApproved:
			return errRequestNotApproved
		case q.ClaimedAt != nil:
			return errRequestClaimed
		case q.Access == nil || q.Access.Status != "active":
			return errAccessNotActive
		}
		res, err := tx.ExecContext(ctx, `UPDATE access_requests SET claimed_at = ? WHERE pk = ? AND claimed_at IS NULL`, ms(s.now()), q.pk)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errRequestClaimed
		}
		a, err := s.loadAccess(ctx, tx, `a.pk = ?`, q.accessPK.Int64)
		if err != nil {
			return err
		}
		out.AccessID, out.ExpiresAt = a.ID, a.ExpiresAt
		out.JoinKey, err = s.mintJoinKey(ctx, tx, a, c.aclAuthor())
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, out, nil
}

// ---- whoever decides ----

func (s *Server) pathRequest(r *http.Request, q querier, c *caller) (*accessRequestRow, error) {
	net, err := s.pathNetwork(r, q, c)
	if err != nil {
		return nil, err
	}
	return s.loadAccessRequest(r.Context(), q, `q.network_pk = ? AND q.id = ?`, net.pk, r.PathValue("id"))
}

// listAccessRequests is GET /v1/networks/{network}/access-requests?status=
// (AccessRequestList).
func (s *Server) listAccessRequests(r *http.Request, c *caller) (int, any, error) {
	net, err := s.pathNetwork(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	return s.listRequests(r, "q.network_pk", net.pk)
}

// getAccessRequest is GET /v1/networks/{network}/access-requests/{id}
// (AccessRequest).
func (s *Server) getAccessRequest(r *http.Request, c *caller) (int, any, error) {
	q, err := s.pathRequest(r, s.db, c)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, q.accessRequestJSON, nil
}

// decideRequest runs decide on the path's request, which is pending, in a
// transaction. Of two decisions at once the second finds it settled.
func (s *Server) decideRequest(r *http.Request, c *caller, decide func(tx *sql.Tx, ch *txState, q *accessRequestRow) (*accessRequestRow, error)) (int, any, error) {
	var out *accessRequestRow
	err := s.tx(r.Context(), func(tx *sql.Tx, ch *txState) error {
		q, err := s.pathRequest(r, tx, c)
		if err != nil {
			return err
		}
		if q.Status != requestPending {
			return errRequestNotPending
		}
		out, err = decide(tx, ch, q)
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out.accessRequestJSON, nil
}

// approveAccessRequest is POST /v1/networks/{network}/access-requests/{id}/approve
// (AccessRequestApprove, may be empty → AccessRequest): the grant asked for
// or less, never more.
func (s *Server) approveAccessRequest(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Ports []int  `json:"ports"`
		TTL   string `json:"ttl"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, err
		}
	}
	ctx := r.Context()
	return s.decideRequest(r, c, func(tx *sql.Tx, ch *txState, q *accessRequestRow) (*accessRequestRow, error) {
		if ok, err := s.requesterCanUse(ctx, tx, q.userPK, q.tokenPK); err != nil {
			return nil, err
		} else if !ok {
			return nil, errRequesterGone
		}
		var v validation
		ports, ttl := q.Ports, q.ttl
		if req.Ports != nil {
			ports = accessPorts(req.Ports, &v)
			for _, p := range ports {
				if !slices.Contains(q.Ports, p) {
					v.add("ports", "port %d was not asked for", p)
				}
			}
		}
		if req.TTL != "" {
			if ttl = accessTTL(req.TTL, &v); ttl > q.ttl {
				v.add("ttl", "at most %s, what was asked for", q.TTL)
			}
		}
		if err := s.checkAccessTarget(ctx, tx, q.networkPK, q.Target, &v); err != nil {
			return nil, err
		}
		if err := v.err(); err != nil {
			return nil, err
		}
		return s.approveRequest(ctx, tx, ch, q, ports, ttl, c.aclAuthor())
	})
}

// denyAccessRequest is POST /v1/networks/{network}/access-requests/{id}/deny
// (AccessRequestDeny, may be empty → AccessRequest).
func (s *Server) denyAccessRequest(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, err
		}
	}
	var v validation
	reason := requestReason(req.Reason, &v)
	if err := v.err(); err != nil {
		return 0, nil, err
	}
	return s.decideRequest(r, c, func(tx *sql.Tx, ch *txState, q *accessRequestRow) (*accessRequestRow, error) {
		return s.settleRequest(r.Context(), tx, ch, q.pk, requestDenied, s.now(), c.aclAuthor(), reason, sql.NullInt64{})
	})
}
