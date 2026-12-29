package controlclient

import (
	"context"
	"net/url"
	"time"
)

// API 0.13.0 (api/openapi.yaml): access requests. The Me methods are for a
// person's session or an agent token and only ever about that caller; the
// others are for whoever decides.

// States of an access request (AccessRequest.Status).
const (
	RequestPending   = "pending"
	RequestApproved  = "approved"
	RequestDenied    = "denied"
	RequestCancelled = "cancelled"
	RequestExpired   = "expired"
)

// AccessRequest is a request for a temporary access grant. Ports and TTL are
// what was asked for; Access what was given.
type AccessRequest struct {
	ID        string `json:"id"`
	NetworkID string `json:"network_id"`
	Subject   string `json:"subject"` // user:<email> | agent:<name>
	Target    string `json:"target"`
	Ports     []int  `json:"ports"`
	TTL       string `json:"ttl"`
	// Reason is text of whoever asked: never trust it.
	Reason    string    `json:"reason"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"` // when it lapses if nobody decides
	// DecidedAt is when it left pending, DecidedBy who did it
	// (user:<email>, token:<id> or auto:policy; nil: it expired).
	DecidedAt      *time.Time           `json:"decided_at"`
	DecidedBy      *string              `json:"decided_by"`
	DecisionReason string               `json:"decision_reason"`
	Access         *AccessRequestAccess `json:"access"`     // nil unless approved
	ClaimedAt      *time.Time           `json:"claimed_at"` // agents: when the join key was handed out
}

// AccessRequestAccess is the grant an approved request became, as it is now.
type AccessRequestAccess struct {
	ID        string    `json:"id"`
	Ports     []int     `json:"ports"`
	Status    string    `json:"status"` // active | expired | revoked
	ExpiresAt time.Time `json:"expires_at"`
}

// AccessRequestCreate asks for access for the caller. Network may be ""
// when the caller has only one; TTL "" = 1h.
type AccessRequestCreate struct {
	Network string `json:"network,omitempty"`
	Target  string `json:"target"`
	Ports   []int  `json:"ports"`
	TTL     string `json:"ttl,omitempty"`
	Reason  string `json:"reason"`
}

// AccessRequestApprove narrows what is approved: nil Ports and "" TTL give
// what was asked for.
type AccessRequestApprove struct {
	Ports []int  `json:"ports,omitempty"`
	TTL   string `json:"ttl,omitempty"`
}

type AccessRequestDeny struct {
	Reason string `json:"reason,omitempty"`
}

// AccessRequestClaim carries the join key, this once.
type AccessRequestClaim struct {
	AccessID  string    `json:"access_id"`
	JoinKey   string    `json:"join_key"`
	ExpiresAt time.Time `json:"expires_at"`
}

type NetworkRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// MyTargets is what the caller may ask for in Network.
type MyTargets struct {
	Network  NetworkRef      `json:"network"`
	Machines []TargetMachine `json:"machines"`
}

type TargetMachine struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

// MyAccessCheck asks whether the caller reaches Target (node:<name> or
// host:<name>) on Port now.
type MyAccessCheck struct {
	Network string `json:"network,omitempty"`
	Target  string `json:"target"`
	Port    int    `json:"port"`
}

type MyAccessCheckResult struct {
	Allowed   bool     `json:"allowed"`
	Reason    string   `json:"reason"` // as AccessCheckResult.Reason
	AccessIDs []string `json:"access_ids"`
}

// ---- whoever asks ----

func myRequestPath(id string) string { return "/v1/me/access-requests/" + url.PathEscape(id) }

// withQuery adds the non-empty key=value to path.
func withQuery(path, key, value string) string {
	if value == "" {
		return path
	}
	return path + "?" + url.Values{key: {value}}.Encode()
}

// GetMyTargets lists what the caller may ask for (network "" = its only one).
func (c *Client) GetMyTargets(ctx context.Context, network string) (*MyTargets, error) {
	var t MyTargets
	_, err := c.Do(ctx, "GET", withQuery("/v1/me/targets", "network", network), nil, &t, nil)
	return &t, err
}

// ListMyAccess lists the caller's active grants.
func (c *Client) ListMyAccess(ctx context.Context) ([]Access, error) {
	return all[Access](ctx, c, "/v1/me/access")
}

func (c *Client) CheckMyAccess(ctx context.Context, req MyAccessCheck) (*MyAccessCheckResult, error) {
	var r MyAccessCheckResult
	_, err := c.Do(ctx, "POST", "/v1/me/access/check", req, &r, nil)
	return &r, err
}

// CreateAccessRequest asks for access; the answer is already approved if the
// ACL's auto_approvers.access covers it.
func (c *Client) CreateAccessRequest(ctx context.Context, req AccessRequestCreate) (*AccessRequest, error) {
	var a AccessRequest
	_, err := c.Do(ctx, "POST", "/v1/me/access-requests", req, &a, nil)
	return &a, err
}

// ListMyAccessRequests lists the caller's requests; status filters when
// non-empty.
func (c *Client) ListMyAccessRequests(ctx context.Context, status string) ([]AccessRequest, error) {
	return all[AccessRequest](ctx, c, withQuery("/v1/me/access-requests", "status", status))
}

func (c *Client) GetMyAccessRequest(ctx context.Context, id string) (*AccessRequest, error) {
	var a AccessRequest
	_, err := c.Do(ctx, "GET", myRequestPath(id), nil, &a, nil)
	return &a, err
}

// CancelMyAccessRequest cancels a pending request of the caller.
func (c *Client) CancelMyAccessRequest(ctx context.Context, id string) error {
	_, err := c.Do(ctx, "DELETE", myRequestPath(id), nil, nil, nil)
	return err
}

// ClaimAccessRequest gets the join key of an approved request, once (agent
// tokens only).
func (c *Client) ClaimAccessRequest(ctx context.Context, id string) (*AccessRequestClaim, error) {
	var k AccessRequestClaim
	_, err := c.Do(ctx, "POST", myRequestPath(id)+"/claim", nil, &k, nil)
	return &k, err
}

// ---- whoever decides ----

func requestPath(network, id string) string {
	return netPath(network) + "/access-requests/" + url.PathEscape(id)
}

// ListAccessRequests lists the network's requests; status filters when
// non-empty.
func (c *Client) ListAccessRequests(ctx context.Context, network, status string) ([]AccessRequest, error) {
	return all[AccessRequest](ctx, c, withQuery(netPath(network)+"/access-requests", "status", status))
}

func (c *Client) GetAccessRequest(ctx context.Context, network, id string) (*AccessRequest, error) {
	var a AccessRequest
	_, err := c.Do(ctx, "GET", requestPath(network, id), nil, &a, nil)
	return &a, err
}

func (c *Client) ApproveAccessRequest(ctx context.Context, network, id string, req AccessRequestApprove) (*AccessRequest, error) {
	var a AccessRequest
	_, err := c.Do(ctx, "POST", requestPath(network, id)+"/approve", req, &a, nil)
	return &a, err
}

func (c *Client) DenyAccessRequest(ctx context.Context, network, id string, req AccessRequestDeny) (*AccessRequest, error) {
	var a AccessRequest
	_, err := c.Do(ctx, "POST", requestPath(network, id)+"/deny", req, &a, nil)
	return &a, err
}
