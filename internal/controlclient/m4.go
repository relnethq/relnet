package controlclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// M4 types (api/openapi.yaml 0.4.0) and calls. Frozen in M4 F0.

// APIToken is the ApiToken schema; Token is set only when created or
// rotated.
type APIToken struct {
	ID          string     `json:"id"`
	NetworkID   *string    `json:"network_id"`
	Description string     `json:"description"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	UserID      *string    `json:"user_id"`
	RotatedAt   *time.Time `json:"rotated_at"`
	Token       string     `json:"token,omitempty"`
	// user:<email> | token:<id> of whoever created it; nil = unknown.
	CreatedBy *string `json:"created_by"`
	// agent:<name> of an agent token; nil for any other.
	Subject *string `json:"subject"`
}

type APITokenRotate struct {
	Grace string `json:"grace,omitempty"`
}

// ---- DNS ----

type DNSAlias struct {
	Name   string `json:"name"`
	Target string `json:"target"` // node:<name>
}

type DNSConfig struct {
	Aliases []DNSAlias `json:"aliases"`
	// M5: always in responses; in PutDNS a nil pointer leaves it as is.
	Search   *bool `json:"search,omitempty"`
	TagNames *bool `json:"tag_names,omitempty"`
	// M6: split DNS upstreams (in PutDNS nil = unchanged, a non-nil empty
	// slice clears them) and whether exit nodes resolve for clients.
	Upstreams []DNSUpstream `json:"upstreams,omitzero"`
	ExitDNS   *bool         `json:"exit_dns,omitempty"`
	// 0.12.0: the network's domain ("" = unchanged in PutDNS) and whether
	// the network has DNS at all. The previous domain, while it still
	// answers, is read-only.
	Domain         string     `json:"domain,omitempty"`
	Enabled        *bool      `json:"enabled,omitempty"`
	OldDomain      *string    `json:"old_domain,omitempty"`
	OldDomainUntil *time.Time `json:"old_domain_until,omitempty"`
}

// ---- ACL ----

// ACL is the Acl schema. Document is the AclDocument as JSON.
type ACL struct {
	Version   int64           `json:"version"`
	Document  json.RawMessage `json:"document"`
	Author    string          `json:"author"`
	CreatedAt *time.Time      `json:"created_at"`
	Warnings  []Warning       `json:"warnings"`
}

type ACLVersionList struct {
	Data []ACL `json:"data"`
}

type ACLRollback struct {
	Version int64 `json:"version"`
}

type ACLProblem struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

type ACLTestResult struct {
	Index  int    `json:"index"`
	Passed bool   `json:"passed"`
	Got    string `json:"got"`
}

type ACLPair struct {
	From  string `json:"from_node"`
	To    string `json:"to_node"`
	All   bool   `json:"all"`
	Ports []int  `json:"ports"`
}

type ACLDiff struct {
	Added   []ACLPair `json:"added"`
	Removed []ACLPair `json:"removed"`
}

type ACLValidation struct {
	Valid         bool            `json:"valid"`
	Errors        []ACLProblem    `json:"errors"`
	Tests         []ACLTestResult `json:"tests"`
	Diff          ACLDiff         `json:"diff"`
	IsolatedNodes []string        `json:"isolated_nodes"`
	Warnings      []Warning       `json:"warnings"` // M5
	// M5.1: who would stop being a member, with the nodes it disables.
	NodesToDisable []MemberNodes `json:"nodes_to_disable"`
}

// ---- key rotation ----

type SelfRotate struct {
	PublicKey string  `json:"public_key"`
	ProbeKey  *string `json:"probe_key,omitempty"`
}

// ---- SSO ----

type User struct {
	ID          string     `json:"id"`
	Email       string     `json:"email"`
	Issuer      string     `json:"issuer"`
	Name        string     `json:"name"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at"`
	// M5: identity provider groups of the last sign-in.
	Groups          []string   `json:"groups"`
	GroupsUpdatedAt *time.Time `json:"groups_updated_at"`
	// M6: where Groups came from last (login, refresh), the last
	// successful refresh and the refresh state (nil from older servers).
	GroupsSource      string       `json:"groups_source,omitempty"`
	GroupsRefreshedAt *time.Time   `json:"groups_refreshed_at,omitempty"`
	Refresh           *UserRefresh `json:"refresh,omitempty"`
}

type Whoami struct {
	TokenID   string  `json:"token_id"`
	NetworkID *string `json:"network_id"`
	User      *User   `json:"user"`
	Subject   *string `json:"subject"` // agent:<name> of an agent token
}

type LoginStart struct {
	RedirectURI   string `json:"redirect_uri"`
	CodeChallenge string `json:"code_challenge"`
	State         string `json:"state,omitempty"`
}

type LoginStarted struct {
	ID        string    `json:"id"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

type LoginToken struct {
	Code         string `json:"code"`
	PKCEVerifier string `json:"pkce_verifier"`
}

type LoginTokenResult struct {
	Token     string    `json:"token"`
	User      User      `json:"user"`
	ExpiresAt time.Time `json:"expires_at"`
}

// InteractiveRegister is the body of POST /v1/register/interactive.
type InteractiveRegister struct {
	Network             string   `json:"network"`
	Tags                []string `json:"tags,omitempty"`
	Hostname            string   `json:"hostname,omitempty"`
	PublicKey           string   `json:"public_key"`
	Name                string   `json:"name,omitempty"`
	ListenPort          int      `json:"listen_port,omitempty"`
	Endpoints           []string `json:"endpoints,omitempty"`
	ProbeKey            string   `json:"probe_key,omitempty"`
	DiscoveredEndpoints []string `json:"discovered_endpoints,omitempty"`
}

type InteractiveStarted struct {
	ID        string    `json:"id"`
	URL       string    `json:"url"`
	Code      string    `json:"code"`
	PollToken string    `json:"poll_token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ---- calls ----

func (c *Client) GetDNS(ctx context.Context, network string) (*DNSConfig, error) {
	var d DNSConfig
	_, err := c.Do(ctx, "GET", netPath(network)+"/dns", nil, &d, nil)
	return &d, err
}

func (c *Client) PutDNS(ctx context.Context, network string, req DNSConfig) (*DNSConfig, error) {
	var d DNSConfig
	_, err := c.Do(ctx, "PUT", netPath(network)+"/dns", req, &d, nil)
	return &d, err
}

// GetNode reads one node (relnet nodes get).
func (c *Client) GetNode(ctx context.Context, network, id string) (*Node, error) {
	var n Node
	_, err := c.Do(ctx, "GET", netPath(network)+"/nodes/"+url.PathEscape(id), nil, &n, nil)
	return &n, err
}

// GetACL returns the network's current ACL (Version 0 = none).
func (c *Client) GetACL(ctx context.Context, network string) (*ACL, error) {
	var a ACL
	_, err := c.Do(ctx, "GET", netPath(network)+"/acl", nil, &a, nil)
	return &a, err
}

// PutACL replaces the ACL with doc (strict JSON). ifMatch is the version
// the change is based on (0 = none sent).
func (c *Client) PutACL(ctx context.Context, network string, doc []byte, ifMatch int64) (*ACL, error) {
	var h http.Header
	if ifMatch > 0 {
		h = http.Header{"If-Match": {`"v` + strconv.FormatInt(ifMatch, 10) + `"`}}
	}
	var a ACL
	_, err := c.Do(ctx, "PUT", netPath(network)+"/acl", json.RawMessage(doc), &a, h)
	return &a, err
}

func (c *Client) ValidateACL(ctx context.Context, network string, doc []byte) (*ACLValidation, error) {
	var v ACLValidation
	_, err := c.Do(ctx, "POST", netPath(network)+"/acl/validate", json.RawMessage(doc), &v, nil)
	return &v, err
}

func (c *Client) ACLVersions(ctx context.Context, network string) ([]ACL, error) {
	var l ACLVersionList
	_, err := c.Do(ctx, "GET", netPath(network)+"/acl/versions", nil, &l, nil)
	return l.Data, err
}

func (c *Client) ACLVersion(ctx context.Context, network string, version int64) (*ACL, error) {
	var a ACL
	_, err := c.Do(ctx, "GET", netPath(network)+"/acl/versions/"+strconv.FormatInt(version, 10), nil, &a, nil)
	return &a, err
}

func (c *Client) RollbackACL(ctx context.Context, network string, version int64) (*ACL, error) {
	var a ACL
	_, err := c.Do(ctx, "POST", netPath(network)+"/acl/rollback", ACLRollback{Version: version}, &a, nil)
	return &a, err
}

// RotateSelf replaces the calling node's keys (node key credential).
// idempotencyKey is required (PROTOCOL-M4: rot-<b64(sha256(pub))[:16]>).
func (c *Client) RotateSelf(ctx context.Context, req SelfRotate, idempotencyKey string) (*RegisterResponse, error) {
	var r RegisterResponse
	_, err := c.Do(ctx, "POST", "/v1/self/rotate", req, &r, http.Header{"Idempotency-Key": {idempotencyKey}})
	return &r, err
}

// RotateNode asks a node to rotate its keys (admin).
func (c *Client) RotateNode(ctx context.Context, network, id string) (*Node, error) {
	var n Node
	_, err := c.Do(ctx, "POST", netPath(network)+"/nodes/"+url.PathEscape(id)+"/rotate", nil, &n, nil)
	return &n, err
}

// RenewNode extends a node's key expiry (admin).
func (c *Client) RenewNode(ctx context.Context, network, id string) (*Node, error) {
	var n Node
	_, err := c.Do(ctx, "POST", netPath(network)+"/nodes/"+url.PathEscape(id)+"/renew", nil, &n, nil)
	return &n, err
}

// RotateAPIToken replaces a token's secret; the old one works for grace
// ("" = the server's default).
func (c *Client) RotateAPIToken(ctx context.Context, id, grace string) (*APIToken, error) {
	var t APIToken
	_, err := c.Do(ctx, "POST", "/v1/api-tokens/"+url.PathEscape(id)+"/rotate", APITokenRotate{Grace: grace}, &t, nil)
	return &t, err
}

// StartLogin starts an admin sign-in (no credential).
func (c *Client) StartLogin(ctx context.Context, req LoginStart) (*LoginStarted, error) {
	var l LoginStarted
	_, err := c.Do(ctx, "POST", "/v1/auth/login", req, &l, nil)
	return &l, err
}

// FinishLogin collects the admin token of sign-in id (no credential).
func (c *Client) FinishLogin(ctx context.Context, id string, req LoginToken) (*LoginTokenResult, error) {
	var t LoginTokenResult
	_, err := c.Do(ctx, "POST", "/v1/auth/login/"+url.PathEscape(id)+"/token", req, &t, nil)
	return &t, err
}

// RegisterInteractive starts enrolling a machine by SSO (no credential).
func (c *Client) RegisterInteractive(ctx context.Context, req InteractiveRegister) (*InteractiveStarted, error) {
	var s InteractiveStarted
	_, err := c.Do(ctx, "POST", "/v1/register/interactive", req, &s, nil)
	return &s, err
}

// Reauth starts signing an expired SSO node in again (node key).
func (c *Client) Reauth(ctx context.Context) (*InteractiveStarted, error) {
	var s InteractiveStarted
	_, err := c.Do(ctx, "POST", "/v1/self/reauth", nil, &s, nil)
	return &s, err
}

// InteractiveResult is the answer of a finished interactive flow: Register
// for an enrolment (201), Node for a reauth (200). Both nil = still pending
// (202).
type InteractiveResult struct {
	Register *RegisterResponse
	Node     *Node
}

// PollInteractive waits up to wait for flow id, authenticating with its
// poll token (not c's credential).
func (c *Client) PollInteractive(ctx context.Context, id, pollToken string, wait time.Duration) (*InteractiveResult, error) {
	pc := &Client{BaseURL: c.BaseURL, Token: pollToken, HTTP: c.HTTP}
	var raw json.RawMessage
	path := "/v1/register/interactive/" + url.PathEscape(id) + "?wait=" + strconv.Itoa(int(wait/time.Second))
	status, err := pc.Do(ctx, "GET", path, nil, &raw, nil)
	if err != nil {
		return nil, err
	}
	res := &InteractiveResult{}
	switch status {
	case http.StatusCreated:
		res.Register = &RegisterResponse{}
		err = json.Unmarshal(raw, res.Register)
	case http.StatusOK:
		res.Node = &Node{}
		err = json.Unmarshal(raw, res.Node)
	}
	return res, err
}

func (c *Client) ListUsers(ctx context.Context) ([]User, error) {
	return all[User](ctx, c, "/v1/users")
}

func (c *Client) GetUser(ctx context.Context, id string) (*User, error) {
	var u User
	_, err := c.Do(ctx, "GET", "/v1/users/"+url.PathEscape(id), nil, &u, nil)
	return &u, err
}

func (c *Client) DeleteUser(ctx context.Context, id string) error {
	_, err := c.Do(ctx, "DELETE", "/v1/users/"+url.PathEscape(id), nil, nil, nil)
	return err
}

func (c *Client) Whoami(ctx context.Context) (*Whoami, error) {
	var w Whoami
	_, err := c.Do(ctx, "GET", "/v1/whoami", nil, &w, nil)
	return &w, err
}
