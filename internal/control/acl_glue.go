package control

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"relnet/internal/acl"
	"relnet/internal/policy"
)

// ACL policy (stream A): versioned ACL documents of a network.
// Signatures frozen in server.go; bodies are A's.
//
// Every version is an immutable row of acls; networks.acl_version is the
// one in force (0 = none). The compiled grants of the version in force are
// cached by (network ID, version, row), so loadPolicyInput, which runs for
// every network map, access/check and relay recomputation, does one small
// query instead of parsing and compiling the document each time.

// aclHistory is how many versions GET .../acl/versions lists.
const aclHistory = 100

// aclState is stream A's runtime state (initACL).
type aclState struct {
	mu    sync.Mutex
	cache map[int64]*aclCached // by network pk
}

// aclCached is a parsed and compiled version of a network's ACL. Shared
// between goroutines: read-only.
type aclCached struct {
	key    aclKey
	doc    *acl.Doc
	grants []policy.Grant
}

// aclKey identifies a stored version beyond (network pk, version), which a
// deleted and recreated network could repeat: the network's random ID and
// the row itself.
type aclKey struct {
	netID   string
	version int64
	rowPK   int64
	created int64
	// groups is meta idp_groups_version (M5): the document is resolved
	// against everyone's IdP groups (s.aclResolve) before compiling.
	groups int64
}

// aclCacheMax bounds the cache (one entry per network); past it, it starts
// over.
const aclCacheMax = 1024

func (s *Server) initACL() { s.acl = &aclState{cache: map[int64]*aclCached{}} }

// aclJSON is the Acl schema.
type aclJSON struct {
	Version   int64           `json:"version"`
	Document  json.RawMessage `json:"document"`
	Author    string          `json:"author"`
	CreatedAt *time.Time      `json:"created_at"`
	Warnings  []warning       `json:"warnings"`
	current   bool            // the version in force: answer with its ETag
}

func (a *aclJSON) setHeaders(h http.Header) {
	if a.current {
		h.Set("ETag", aclETag(a.Version))
	}
}

func aclETag(v int64) string { return `"v` + strconv.FormatInt(v, 10) + `"` }

// aclValidationJSON is the AclValidation schema.
type aclValidationJSON struct {
	Valid  bool             `json:"valid"`
	Errors []acl.Problem    `json:"errors"`
	Tests  []acl.TestResult `json:"tests"`
	Diff   struct {
		Added   []acl.Pair `json:"added"`
		Removed []acl.Pair `json:"removed"`
	} `json:"diff"`
	IsolatedNodes []string `json:"isolated_nodes"`
	// M5: what aclWarnings would say of this document once in force
	// (POST …/acl/validate only; [] elsewhere).
	Warnings []warning `json:"warnings"`
	// M5.1: the people who would stop being members and their nodes,
	// which applying it (with ?disable_nodes=true) disables (POST
	// …/acl/validate only; [] elsewhere).
	NodesToDisable []*memberNodesJSON `json:"nodes_to_disable"`
}

func newACLValidation() *aclValidationJSON {
	v := &aclValidationJSON{Errors: []acl.Problem{}, Tests: []acl.TestResult{}, IsolatedNodes: []string{}, Warnings: []warning{},
		NodesToDisable: []*memberNodesJSON{}}
	v.Diff.Added, v.Diff.Removed = []acl.Pair{}, []acl.Pair{}
	return v
}

// aclWarnings are the warnings of ACL document doc (JSON) as version
// version of network net: rules not enforced by an open policy, and (M5,
// Q9) idp: groups with a long human_key_expiry and no periodic group
// refresh (refresh: GroupsRefresh > 0, M6; groups_glue.go).
func aclWarnings(net *networkRow, version int64, doc []byte, refresh bool) []warning {
	out := []warning{}
	if net.Policy == policy.Open && version > 0 {
		out = append(out, warning{Code: "acl_not_enforced", Message: "the network policy is open: its mesh already allows " +
			"all traffic between regular nodes, so the ACL's rules apply only once the policy is grants " +
			"(members and tag_owners do apply)"})
	}
	if d, ps := acl.Parse(doc); len(ps) == 0 && d != nil {
		out = append(out, idpExpiryWarnings(d, net.humanKeyExpiry, refresh)...)
	}
	return out
}

// ---- cache ----

// loadACL returns the version in force of network netPK, parsed and
// compiled (nil without an ACL).
func (s *Server) loadACL(ctx context.Context, q querier, netPK int64) (*aclCached, error) {
	var (
		k       aclKey
		rowPK   sql.NullInt64
		created sql.NullInt64
	)
	err := q.QueryRowContext(ctx, `SELECT n.id, n.acl_version, a.pk, a.created_at FROM networks n
		LEFT JOIN acls a ON a.network_pk = n.pk AND a.version = n.acl_version WHERE n.pk = ?`, netPK).
		Scan(&k.netID, &k.version, &rowPK, &created)
	if err != nil {
		return nil, err
	}
	if k.version == 0 {
		return nil, nil
	}
	if !rowPK.Valid {
		return nil, errors.New("acl: the version in force is missing")
	}
	k.rowPK, k.created = rowPK.Int64, created.Int64
	if k.groups, err = s.idpGroupsVersion(ctx, q); err != nil {
		return nil, err
	}
	st := s.acl
	st.mu.Lock()
	c := st.cache[netPK]
	st.mu.Unlock()
	if c != nil && c.key == k {
		return c, nil
	}
	var doc string
	if err := q.QueryRowContext(ctx, `SELECT doc FROM acls WHERE pk = ?`, k.rowPK).Scan(&doc); err != nil {
		return nil, err
	}
	d, ps := acl.Parse([]byte(doc))
	if len(ps) > 0 {
		return nil, errors.New("acl: stored version does not parse: " + ps[0].Path + ": " + ps[0].Message)
	}
	// M5: idp: members become the people in those groups (stream G).
	if d, err = s.aclResolve(ctx, q, d); err != nil {
		return nil, err
	}
	c = &aclCached{key: k, doc: d, grants: acl.Compile(d, k.version)}
	st.mu.Lock()
	if len(st.cache) >= aclCacheMax {
		clear(st.cache)
	}
	st.cache[netPK] = c
	st.mu.Unlock()
	return c, nil
}

// aclGrants returns the current ACL of network netPK compiled to permanent
// grants (acl.Compile); nil without an ACL. The slice is shared: callers
// copy it (loadPolicyInput appends it to its own) and never modify it.
func (s *Server) aclGrants(ctx context.Context, q querier, netPK int64) ([]policy.Grant, error) {
	c, err := s.loadACL(ctx, q, netPK)
	if c == nil || err != nil {
		return nil, err
	}
	return c.grants[:len(c.grants):len(c.grants)], nil
}

// currentACL returns the current ACL document of network netPK and its
// version (nil, 0 without one). Stream S uses it for members/tag_owners.
// The document is shared: read-only. M5: idp: members are already
// resolved (s.aclResolve).
func (s *Server) currentACL(ctx context.Context, q querier, netPK int64) (*acl.Doc, int64, error) {
	c, err := s.loadACL(ctx, q, netPK)
	if c == nil || err != nil {
		return nil, 0, err
	}
	return c.doc, c.key.version, nil
}

// ---- handlers ----

// aclVersion reads version v of network netPK (nil if missing).
func aclVersion(ctx context.Context, q querier, netPK, v int64) (*aclJSON, error) {
	var (
		a       aclJSON
		doc     string
		created int64
	)
	err := q.QueryRowContext(ctx, `SELECT version, doc, author, created_at FROM acls WHERE network_pk = ? AND version = ?`,
		netPK, v).Scan(&a.Version, &doc, &a.Author, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t := fromMS(created)
	a.Document, a.CreatedAt, a.Warnings = json.RawMessage(doc), &t, []warning{}
	return &a, nil
}

func currentACLVersion(ctx context.Context, q querier, netPK int64) (int64, error) {
	var v int64
	err := q.QueryRowContext(ctx, `SELECT acl_version FROM networks WHERE pk = ?`, netPK).Scan(&v)
	return v, err
}

// currentACLJSON is the Acl in force (version 0 and an empty document
// without one).
func currentACLJSON(ctx context.Context, q querier, net *networkRow, refresh bool) (*aclJSON, error) {
	v, err := currentACLVersion(ctx, q, net.pk)
	if err != nil {
		return nil, err
	}
	a := &aclJSON{Document: acl.Canonical(nil)}
	if v > 0 {
		if a, err = aclVersion(ctx, q, net.pk, v); err != nil {
			return nil, err
		}
		if a == nil {
			return nil, errors.New("acl: the version in force is missing")
		}
	}
	a.current, a.Warnings = true, aclWarnings(net, v, a.Document, refresh)
	return a, nil
}

// getACL is GET /v1/networks/{network}/acl (Acl + ETag "v<N>"; version 0
// when the network has none).
func (s *Server) getACL(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()
	net, err := s.pathNetwork(r, tx, c)
	if err != nil {
		return 0, nil, err
	}
	a, err := currentACLJSON(ctx, tx, net, s.refreshOn())
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, a, nil
}

// readACLBody reads a document (at most acl.MaxBytes; one byte more makes
// Parse report the limit).
func readACLBody(r *http.Request) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, acl.MaxBytes+1))
	if err != nil {
		return nil, errf(http.StatusBadRequest, "invalid_request", "cannot read body: %v", err)
	}
	return b, nil
}

// validateDoc validates doc for network in (its live nodes, grants and
// policy) as version next: parse errors, undefined tags, M5 problems that
// need the network (s.aclRouteProblems: name_taken), tests, and with diff
// also what changes for the live nodes. Tests and the diff see the
// document with idp: members resolved (s.aclResolve). It returns the
// parsed (unresolved) document when it is valid and its tests pass.
func (s *Server) validateDoc(ctx context.Context, q querier, in *policyInput, body []byte, next int64, diff bool, now time.Time) (*acl.Doc, *aclValidationJSON, error) {
	v := newACLValidation()
	d, ps := acl.Parse(body)
	if len(ps) == 0 {
		ps = acl.UndefinedTags(d, liveTags(in))
	}
	if len(ps) == 0 {
		more, err := s.aclRouteProblems(ctx, q, in, d)
		if err != nil {
			return nil, nil, err
		}
		ps = more
	}
	if len(ps) > 0 {
		v.Errors = ps
		return nil, v, nil
	}
	rd, err := s.aclResolve(ctx, q, d)
	if err != nil {
		return nil, nil, err
	}
	v.Tests = acl.RunTests(rd, next)
	v.Valid = true
	for _, t := range v.Tests {
		v.Valid = v.Valid && t.Passed
	}
	if diff {
		after := slicesWithout(in.grants, policy.SourceACL)
		after = append(after, acl.Compile(rd, next)...)
		v.Diff.Added, v.Diff.Removed, v.IsolatedNodes = acl.Diff(in.policy, in.grants, after, in.nodes, now)
	}
	if !v.Valid {
		return nil, v, nil
	}
	return d, v, nil
}

// aclMembersLosing is membersLosing for replacing the ACL in force of
// network netPK by d (parsed, unresolved).
func (s *Server) aclMembersLosing(ctx context.Context, q querier, netPK int64, d *acl.Doc) ([]*memberNodesJSON, error) {
	before, err := s.resolvedACL(ctx, q, netPK)
	if err != nil {
		return nil, err
	}
	after, err := s.aclResolve(ctx, q, d)
	if err != nil {
		return nil, err
	}
	return s.membersLosing(ctx, q, netPK, before, after)
}

// liveTags reports whether some live node of in carries a tag.
func liveTags(in *policyInput) func(string) bool {
	tags := map[string]bool{}
	for _, n := range in.nodes {
		for _, t := range n.Tags {
			tags[t] = true
		}
	}
	return func(t string) bool { return tags[t] }
}

func slicesWithout(gs []policy.Grant, source string) []policy.Grant {
	out := make([]policy.Grant, 0, len(gs))
	for _, g := range gs {
		if g.Source != source {
			out = append(out, g)
		}
	}
	return out
}

func aclInvalid(v *aclValidationJSON) error {
	if len(v.Errors) > 0 {
		e := errf(http.StatusUnprocessableEntity, "acl_invalid", "the ACL document is invalid: %s: %s", v.Errors[0].Path, v.Errors[0].Message)
		e.Validation = v
		return e
	}
	failed := 0
	for _, t := range v.Tests {
		if !t.Passed {
			failed++
		}
	}
	e := errf(http.StatusUnprocessableEntity, "acl_test_failed", "%d of the document's tests failed; nothing changed", failed)
	e.Validation = v
	return e
}

func (c *caller) aclAuthor() string {
	if c.user != nil {
		return "user:" + c.user.Email
	}
	return "token:" + c.scope
}

// setACL makes body the ACL of the path's network: a new version, unless
// it is identical to the one in force. ifMatch is the If-Match header ("" =
// none). M5.1: when the new version takes people with enabled nodes out of
// members, it is 409 members_have_nodes unless ?disable_nodes=true, which
// disables those nodes in the same transaction (member_removed).
func (s *Server) setACL(r *http.Request, c *caller, body []byte, ifMatch string) (int, any, error) {
	confirmed, err := disableNodesParam(r)
	if err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	var out *aclJSON
	err = s.tx(ctx, func(tx *sql.Tx, ch *txState) error {
		net, err := s.pathNetwork(r, tx, c)
		if err != nil {
			return err
		}
		cur, err := currentACLVersion(ctx, tx, net.pk)
		if err != nil {
			return err
		}
		if ifMatch != "" && strings.TrimSpace(ifMatch) != aclETag(cur) {
			return errf(http.StatusPreconditionFailed, "precondition_failed",
				"the ACL changed: If-Match is %s but the current version is %s", ifMatch, aclETag(cur))
		}
		// Identical to the version in force: nothing to do.
		if d, ps := acl.Parse(body); len(ps) == 0 && cur > 0 {
			if prev, err := aclVersion(ctx, tx, net.pk, cur); err != nil {
				return err
			} else if prev != nil && bytes.Equal(prev.Document, acl.Canonical(d)) {
				prev.current, prev.Warnings = true, aclWarnings(net, cur, prev.Document, s.refreshOn())
				in, err := s.loadPolicyInput(ctx, tx, net.pk)
				if err != nil {
					return err
				}
				w, err := s.aclLANWarnings(ctx, tx, in, d) // M6
				if err != nil {
					return err
				}
				prev.Warnings = append(prev.Warnings, w...)
				out = prev
				return nil
			}
		}
		in, err := s.loadPolicyInput(ctx, tx, net.pk)
		if err != nil {
			return err
		}
		d, v, err := s.validateDoc(ctx, tx, in, body, cur+1, false, s.now())
		if err != nil {
			return err
		}
		if d == nil {
			return aclInvalid(v)
		}
		lose, err := s.aclMembersLosing(ctx, tx, net.pk, d)
		if err != nil {
			return err
		}
		if len(lose) > 0 && !confirmed {
			return errMembersHaveNodes(lose)
		}
		doc, now, author := acl.Canonical(d), s.now(), c.aclAuthor()
		if _, err := tx.ExecContext(ctx, `INSERT INTO acls (network_pk, version, doc, author, created_at) VALUES (?, ?, ?, ?, ?)`,
			net.pk, cur+1, string(doc), author, ms(now)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE networks SET acl_version = ? WHERE pk = ?`, cur+1, net.pk); err != nil {
			return err
		}
		for _, m := range lose {
			if err := s.disableNodes(ctx, tx, ch, m.rows, DisabledMemberRemoved, author); err != nil {
				return err
			}
		}
		ch.bump(net.pk)
		ch.emit(&net.ID, EventACLUpdated, struct {
			NetworkID string `json:"network_id"`
			Version   int64  `json:"version"`
			Author    string `json:"author"`
		}{net.ID, cur + 1, author})
		w, err := s.aclLANWarnings(ctx, tx, in, d) // M6
		if err != nil {
			return err
		}
		t := fromMS(ms(now))
		out = &aclJSON{Version: cur + 1, Document: doc, Author: author, CreatedAt: &t, current: true,
			Warnings: append(aclWarnings(net, cur+1, doc, s.refreshOn()), w...)}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out, nil
}

// putACL is PUT /v1/networks/{network}/acl (AclDocument → Acl; If-Match;
// 422 acl_invalid / acl_test_failed with AclValidation).
func (s *Server) putACL(r *http.Request, c *caller) (int, any, error) {
	body, err := readACLBody(r)
	if err != nil {
		return 0, nil, err
	}
	return s.setACL(r, c, body, r.Header.Get("If-Match"))
}

// validateACL is POST /v1/networks/{network}/acl/validate (dry run →
// AclValidation).
func (s *Server) validateACL(r *http.Request, c *caller) (int, any, error) {
	body, err := readACLBody(r)
	if err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()
	net, err := s.pathNetwork(r, tx, c)
	if err != nil {
		return 0, nil, err
	}
	cur, err := currentACLVersion(ctx, tx, net.pk)
	if err != nil {
		return 0, nil, err
	}
	in, err := s.loadPolicyInput(ctx, tx, net.pk)
	if err != nil {
		return 0, nil, err
	}
	d, v, err := s.validateDoc(ctx, tx, in, body, cur+1, true, s.now())
	if err != nil {
		return 0, nil, err
	}
	if d != nil {
		w, err := s.aclLANWarnings(ctx, tx, in, d) // M6
		if err != nil {
			return 0, nil, err
		}
		v.Warnings = append(aclWarnings(net, cur+1, acl.Canonical(d), s.refreshOn()), w...)
		if v.NodesToDisable, err = s.aclMembersLosing(ctx, tx, net.pk, d); err != nil {
			return 0, nil, err
		}
	}
	return http.StatusOK, v, nil
}

// listACLVersions is GET /v1/networks/{network}/acl/versions (last 100).
func (s *Server) listACLVersions(r *http.Request, c *caller) (int, any, error) {
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()
	net, err := s.pathNetwork(r, tx, c)
	if err != nil {
		return 0, nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT version, doc, author, created_at FROM acls WHERE network_pk = ?
		ORDER BY version DESC LIMIT ?`, net.pk, aclHistory)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	out := struct {
		Data []*aclJSON `json:"data"`
	}{Data: []*aclJSON{}}
	for rows.Next() {
		var (
			a       aclJSON
			doc     string
			created int64
		)
		if err := rows.Scan(&a.Version, &doc, &a.Author, &created); err != nil {
			return 0, nil, err
		}
		t := fromMS(created)
		a.Document, a.CreatedAt, a.Warnings = json.RawMessage(doc), &t, []warning{}
		out.Data = append(out.Data, &a)
	}
	return http.StatusOK, out, rows.Err()
}

func pathACLVersion(r *http.Request) (int64, error) {
	v, err := strconv.ParseInt(r.PathValue("version"), 10, 64)
	if err != nil || v < 1 {
		return 0, notFound("ACL version")
	}
	return v, nil
}

// getACLVersion is GET /v1/networks/{network}/acl/versions/{version}.
func (s *Server) getACLVersion(r *http.Request, c *caller) (int, any, error) {
	ver, err := pathACLVersion(r)
	if err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()
	net, err := s.pathNetwork(r, tx, c)
	if err != nil {
		return 0, nil, err
	}
	a, err := aclVersion(ctx, tx, net.pk, ver)
	if err != nil {
		return 0, nil, err
	}
	if a == nil {
		return 0, nil, notFound("ACL version")
	}
	return http.StatusOK, a, nil
}

// rollbackACL is POST /v1/networks/{network}/acl/rollback ({version} → a new
// version with that document, tests run again).
func (s *Server) rollbackACL(r *http.Request, c *caller) (int, any, error) {
	var req struct {
		Version int64 `json:"version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return 0, nil, err
	}
	if req.Version < 1 {
		var v validation
		v.add("version", "must be a version number (1 or more)")
		return 0, nil, v.err()
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, nil, err
	}
	net, err := s.pathNetwork(r, tx, c)
	var old *aclJSON
	if err == nil {
		old, err = aclVersion(ctx, tx, net.pk, req.Version)
	}
	tx.Rollback()
	if err != nil {
		return 0, nil, err
	}
	if old == nil {
		return 0, nil, notFound("ACL version")
	}
	return s.setACL(r, c, old.Document, "")
}
