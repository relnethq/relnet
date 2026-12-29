package controlclient

import (
	"context"
	"net/url"
	"time"
)

// M6 F0 (api/openapi.yaml 0.8.0): types and methods of the M6 endpoints.

// NetworkIPv6 is Network.ipv6: Prefix is the network's ULA /64 (nil while
// off).
type NetworkIPv6 struct {
	Enabled bool    `json:"enabled"`
	Prefix  *string `json:"prefix"`
}

// DNSUpstream is a split DNS domain and its servers (IPs, port 53).
type DNSUpstream struct {
	Domain  string   `json:"domain"`
	Servers []string `json:"servers"`
}

// DNSForward is NetMap.dns.forward: queries under Domain go to Via (mesh
// IPs of routers, port 53).
type DNSForward struct {
	Domain string   `json:"domain"`
	Via    []string `json:"via"`
}

// UserRefresh is User.refresh.
type UserRefresh struct {
	Enabled  bool       `json:"enabled"`
	NextAt   *time.Time `json:"next_at"`
	Error    *string    `json:"error"`
	Failures int        `json:"failures"`
}

// InstanceRelay is Instance.relay: relay connections and links up.
type InstanceRelay struct {
	Conns int `json:"conns"`
	Links int `json:"links"`
}

// RelayStatus is GET /v1/server/relay.
type RelayStatus struct {
	Mode      string                `json:"mode"` // leader | mesh
	Instances []RelayStatusInstance `json:"instances"`
}

type RelayStatusInstance struct {
	ID    string      `json:"id"`
	Conns int         `json:"conns"`
	Links []RelayLink `json:"links"`
}

type RelayLink struct {
	Peer  string     `json:"peer"`
	Up    bool       `json:"up"`
	Since *time.Time `json:"since"`
	RTTMs *float64   `json:"rtt_ms"`
	Tx    int64      `json:"tx"`
	Rx    int64      `json:"rx"`
	Drops int64      `json:"drops"`
}

// AuthKeyRotate is the body of POST .../auth-keys/{id}/rotate ("" =
// server default).
type AuthKeyRotate struct {
	Grace string `json:"grace,omitempty"`
	TTL   string `json:"ttl,omitempty"`
}

// APITokenCreate is POST /v1/api-tokens ("" Network = server-scoped).
// Subject (agent:<name>; needs Network) makes it an agent token, which
// can only ask for access for that subject.
type APITokenCreate struct {
	Network     string `json:"network,omitempty"`
	Description string `json:"description,omitempty"`
	TTL         string `json:"ttl,omitempty"`
	Subject     string `json:"subject,omitempty"`
}

// ---- auth keys (M6 CLI; the endpoints exist since M1) ----

func (c *Client) ListAuthKeys(ctx context.Context, network string) ([]AuthKey, error) {
	return all[AuthKey](ctx, c, "/v1/networks/"+url.PathEscape(network)+"/auth-keys")
}

func (c *Client) GetAuthKey(ctx context.Context, network, id string) (*AuthKey, error) {
	var k AuthKey
	_, err := c.Do(ctx, "GET", "/v1/networks/"+url.PathEscape(network)+"/auth-keys/"+url.PathEscape(id), nil, &k, nil)
	return &k, err
}

func (c *Client) RevokeAuthKey(ctx context.Context, network, id string) error {
	_, err := c.Do(ctx, "DELETE", "/v1/networks/"+url.PathEscape(network)+"/auth-keys/"+url.PathEscape(id), nil, nil, nil)
	return err
}

// RotateAuthKey replaces key id by a new one with its configuration (M6);
// the result carries the new secret (Key).
func (c *Client) RotateAuthKey(ctx context.Context, network, id string, req AuthKeyRotate) (*AuthKey, error) {
	var k AuthKey
	_, err := c.Do(ctx, "POST", "/v1/networks/"+url.PathEscape(network)+"/auth-keys/"+url.PathEscape(id)+"/rotate", req, &k, nil)
	return &k, err
}

// ---- API tokens (M6 CLI) ----

func (c *Client) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	return all[APIToken](ctx, c, "/v1/api-tokens")
}

// CreateAPIToken creates a token; the result carries the secret (Token).
func (c *Client) CreateAPIToken(ctx context.Context, req APITokenCreate) (*APIToken, error) {
	var t APIToken
	_, err := c.Do(ctx, "POST", "/v1/api-tokens", req, &t, nil)
	return &t, err
}

func (c *Client) RevokeAPIToken(ctx context.Context, id string) error {
	_, err := c.Do(ctx, "DELETE", "/v1/api-tokens/"+url.PathEscape(id), nil, nil, nil)
	return err
}

// ---- users, relay ----

// RefreshUser refreshes a user's provider groups now (M6).
func (c *Client) RefreshUser(ctx context.Context, id string) (*User, error) {
	var u User
	_, err := c.Do(ctx, "POST", "/v1/users/"+url.PathEscape(id)+"/refresh", nil, &u, nil)
	return &u, err
}

// RelayStatus is GET /v1/server/relay (M6).
func (c *Client) RelayStatus(ctx context.Context) (*RelayStatus, error) {
	var r RelayStatus
	_, err := c.Do(ctx, "GET", "/v1/server/relay", nil, &r, nil)
	return &r, err
}
