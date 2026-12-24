package controlclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// M5.1 types (api/openapi.yaml 0.7.0) and calls: disabled nodes.

// NodeDisabled is Node.disabled and NetMap.disabled: when the node was
// disabled, why ("member_removed", "idp_group_removed", "admin") and by
// whom ("user:<email>", "token:<id>", "idp").
type NodeDisabled struct {
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
	By     string    `json:"by"`
}

// NodeRef names a node.
type NodeRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// MemberNodes is a person ("user:<email>") who would stop being in the
// ACL's members, and their enabled nodes, which the change disables.
type MemberNodes struct {
	User   string    `json:"user"`
	UserID string    `json:"user_id"`
	Nodes  []NodeRef `json:"nodes"`
}

// DisableNode disables a node (admin; idempotent).
func (c *Client) DisableNode(ctx context.Context, network, id string) (*Node, error) {
	var n Node
	_, err := c.Do(ctx, "POST", netPath(network)+"/nodes/"+url.PathEscape(id)+"/disable", nil, &n, nil)
	return &n, err
}

// EnableNode enables a disabled node (admin; idempotent). 409 not_member
// while its SSO owner is not in the ACL's members.
func (c *Client) EnableNode(ctx context.Context, network, id string) (*Node, error) {
	var n Node
	_, err := c.Do(ctx, "POST", netPath(network)+"/nodes/"+url.PathEscape(id)+"/enable", nil, &n, nil)
	return &n, err
}

// disableQuery is the query of an ACL change that confirms disabling.
func disableQuery(disableNodes bool) string {
	if disableNodes {
		return "?disable_nodes=true"
	}
	return ""
}

// PutACLWith is PutACL with ?disable_nodes=true when disableNodes (needed
// when the change takes people with nodes out of members; without it the
// server answers 409 members_have_nodes).
func (c *Client) PutACLWith(ctx context.Context, network string, doc []byte, ifMatch int64, disableNodes bool) (*ACL, error) {
	var h http.Header
	if ifMatch > 0 {
		h = http.Header{"If-Match": {`"v` + strconv.FormatInt(ifMatch, 10) + `"`}}
	}
	var a ACL
	_, err := c.Do(ctx, "PUT", netPath(network)+"/acl"+disableQuery(disableNodes), json.RawMessage(doc), &a, h)
	return &a, err
}

// RollbackACLWith is RollbackACL with ?disable_nodes=true when
// disableNodes.
func (c *Client) RollbackACLWith(ctx context.Context, network string, version int64, disableNodes bool) (*ACL, error) {
	var a ACL
	_, err := c.Do(ctx, "POST", netPath(network)+"/acl/rollback"+disableQuery(disableNodes), ACLRollback{Version: version}, &a, nil)
	return &a, err
}
