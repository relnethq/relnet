// Package controlclient is a small Go client for the public control API
// (api/openapi.yaml). The CLI and the integration tests use it; it has no
// access the API does not give everybody.
package controlclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type Client struct {
	BaseURL string // e.g. http://localhost:7070
	// Token is the API token, auth key or node key, depending on the call.
	// Set it before the client is shared; afterwards change the credential
	// only with SetToken (M4, H15: the agent swaps its node key while
	// requests and the relay are in flight).
	Token string
	HTTP  *http.Client

	tok atomic.Pointer[string] // set by SetToken; overrides Token
}

// SetToken replaces the credential for every later request, safely while
// other goroutines use the client.
func (c *Client) SetToken(t string) { c.tok.Store(&t) }

// CurrentToken is the credential requests use now: the last SetToken, else
// Token.
func (c *Client) CurrentToken() string {
	if t := c.tok.Load(); t != nil {
		return *t
	}
	return c.Token
}

// Error is an RFC 9457 problem returned by the server.
type Error struct {
	Status int    `json:"status"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
	Errors []struct {
		Field   string `json:"field"`
		Message string `json:"message"`
	} `json:"errors"`
	// Validation comes with acl_invalid and acl_test_failed (M4).
	Validation *ACLValidation `json:"validation"`
	// NodesToDisable comes with members_have_nodes (M5.1).
	NodesToDisable []MemberNodes `json:"nodes_to_disable"`
}

func (e *Error) Error() string {
	s := fmt.Sprintf("%s (%d): %s", e.Code, e.Status, e.Detail)
	for _, f := range e.Errors {
		s += fmt.Sprintf("; %s: %s", f.Field, f.Message)
	}
	return s
}

// Do sends a JSON request and decodes a JSON response into out (if non-nil).
// It returns the HTTP status; non-2xx/304 statuses become *Error.
// RequestError is a failure to build a request, before anything is sent
// (bad token, bad URL, unencodable body). Retrying cannot fix it.
type RequestError struct{ Err error }

func (e *RequestError) Error() string { return "invalid request: " + e.Err.Error() }
func (e *RequestError) Unwrap() error { return e.Err }

// validToken: a bearer token must be visible ASCII without spaces, or the
// Authorization header cannot carry it.
func validToken(t string) bool {
	for i := 0; i < len(t); i++ {
		if t[i] <= ' ' || t[i] >= 0x7f {
			return false
		}
	}
	return true
}

func (c *Client) Do(ctx context.Context, method, path string, in, out any, header http.Header) (int, error) {
	status, _, err := c.DoHeader(ctx, method, path, in, out, header)
	return status, err
}

// DoHeader is Do that also returns the response headers (ETag of an ACL).
// MaxResponse bounds the body of an API response read into memory (audit
// A14): a compromised or broken control must not exhaust the agent's
// memory with an endless netmap. The largest legitimate one is the netmap
// of a node that sees every other node: about 1-2 KiB per peer (keys,
// endpoints, routes, rules), so 32 MiB leaves room for well over 10 000
// peers. Binary downloads (UpdateBinary) are streamed, not bounded here.
const MaxResponse = 32 << 20

// ErrTooLarge is returned when a response body exceeds MaxResponse.
var ErrTooLarge = fmt.Errorf("controlclient: response larger than %d MiB", MaxResponse>>20)

// ErrRedirect is returned (wrapped in a *url.Error) when the server
// redirects a request to another origin (audit A8).
var ErrRedirect = errors.New("controlclient: redirect to another scheme, host or port refused")

// sameOrigin is a copy of hc (nil = http.DefaultClient) that follows a
// redirect only to the scheme, host and port of the original request
// (audit A8): Go keeps Authorization on a redirect to the same host, also
// from https:// to http:// or to another port, so a hostile or
// misconfigured server could get the bearer (a node key, an API token)
// sent in clear. hc's own CheckRedirect, if any, still applies after.
func sameOrigin(hc *http.Client) *http.Client {
	if hc == nil {
		hc = http.DefaultClient
	}
	cp := *hc
	next := hc.CheckRedirect
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if o := via[0].URL; req.URL.Scheme != o.Scheme || req.URL.Host != o.Host {
			return ErrRedirect
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &cp
}

func (c *Client) DoHeader(ctx context.Context, method, path string, in, out any, header http.Header) (int, http.Header, error) {
	token := c.CurrentToken()
	if !validToken(token) {
		return 0, nil, &RequestError{errors.New("token contains spaces, control or non-ASCII characters")}
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, nil, &RequestError{err}
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return 0, nil, &RequestError{err}
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := sameOrigin(c.HTTP).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponse+1))
	if err != nil {
		return resp.StatusCode, resp.Header, err
	}
	if len(data) > MaxResponse {
		return resp.StatusCode, resp.Header, ErrTooLarge
	}
	if resp.StatusCode >= 400 {
		e := &Error{Status: resp.StatusCode}
		if json.Unmarshal(data, e) != nil || e.Code == "" {
			e.Code, e.Detail = "http_error", string(data)
		}
		return resp.StatusCode, resp.Header, e
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, resp.Header, fmt.Errorf("decode response: %w", err)
		}
	}
	return resp.StatusCode, resp.Header, nil
}

// ---- calls ----

func (c *Client) CreateNetwork(ctx context.Context, name string) (*Network, error) {
	return c.CreateNetworkWith(ctx, NetworkCreate{Name: name})
}

func (c *Client) CreateNetworkWith(ctx context.Context, req NetworkCreate) (*Network, error) {
	var n Network
	_, err := c.Do(ctx, "POST", "/v1/networks", req, &n, nil)
	return &n, err
}

func (c *Client) GetNetwork(ctx context.Context, network string) (*Network, error) {
	var n Network
	_, err := c.Do(ctx, "GET", netPath(network), nil, &n, nil)
	return &n, err
}

// UpdateNetwork patches a network (today only its policy).
func (c *Client) UpdateNetwork(ctx context.Context, network string, req NetworkUpdate) (*Network, error) {
	var n Network
	_, err := c.Do(ctx, "PATCH", netPath(network), req, &n, nil)
	return &n, err
}

func (c *Client) DeleteNetwork(ctx context.Context, network string) error {
	_, err := c.Do(ctx, "DELETE", netPath(network), nil, nil, nil)
	return err
}

func (c *Client) ListNetworks(ctx context.Context) ([]Network, error) {
	return all[Network](ctx, c, "/v1/networks")
}

func (c *Client) CreateAuthKey(ctx context.Context, network string, req AuthKeyCreate) (*AuthKey, error) {
	var k AuthKey
	_, err := c.Do(ctx, "POST", "/v1/networks/"+url.PathEscape(network)+"/auth-keys", req, &k, nil)
	return &k, err
}

func (c *Client) ListNodes(ctx context.Context, network string) ([]Node, error) {
	return all[Node](ctx, c, "/v1/networks/"+url.PathEscape(network)+"/nodes")
}

func (c *Client) DeleteNode(ctx context.Context, network, id string) error {
	_, err := c.Do(ctx, "DELETE", netPath(network)+"/nodes/"+url.PathEscape(id), nil, nil, nil)
	return err
}

// ListAccess lists grants; status ("active", "expired", "revoked") and
// subject filter when non-empty.
func (c *Client) ListAccess(ctx context.Context, network, status, subject string) ([]Access, error) {
	q := url.Values{}
	if status != "" {
		q.Set("status", status)
	}
	if subject != "" {
		q.Set("subject", subject)
	}
	p := netPath(network) + "/access"
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	return all[Access](ctx, c, p)
}

func (c *Client) GetAccess(ctx context.Context, network, id string) (*Access, error) {
	var a Access
	_, err := c.Do(ctx, "GET", netPath(network)+"/access/"+url.PathEscape(id), nil, &a, nil)
	return &a, err
}

func (c *Client) RevokeAccess(ctx context.Context, network, id string) error {
	_, err := c.Do(ctx, "DELETE", netPath(network)+"/access/"+url.PathEscape(id), nil, nil, nil)
	return err
}

func (c *Client) CreateAccess(ctx context.Context, network string, req AccessCreate) (*Access, error) {
	var a Access
	_, err := c.Do(ctx, "POST", "/v1/networks/"+url.PathEscape(network)+"/access", req, &a, nil)
	return &a, err
}

// Register uses c.Token as the auth key.
func (c *Client) Register(ctx context.Context, req RegisterRequest) (*RegisterResponse, error) {
	var r RegisterResponse
	_, err := c.Do(ctx, "POST", "/v1/register", req, &r, nil)
	return &r, err
}

// NetMap uses c.Token as the node key. With since >= 0 it long-polls up to
// wait; it returns (nil, nil) when nothing changed.
func (c *Client) NetMap(ctx context.Context, since int64, wait time.Duration) (*NetMap, error) {
	path := "/v1/self/netmap"
	if since >= 0 {
		path += "?since=" + strconv.FormatInt(since, 10) + "&wait=" + strconv.Itoa(int(wait/time.Second))
	}
	var m NetMap
	status, err := c.Do(ctx, "GET", path, nil, &m, nil)
	if err != nil || status == http.StatusNotModified {
		return nil, err
	}
	return &m, nil
}

// Self uses c.Token as the node key.
func (c *Client) Self(ctx context.Context) (*Node, error) {
	var n Node
	_, err := c.Do(ctx, "GET", "/v1/self", nil, &n, nil)
	return &n, err
}

// PatchSelf updates the calling node's listen port, endpoints, probe key and
// discovered endpoints (merge patch: nil fields are left unchanged).
func (c *Client) PatchSelf(ctx context.Context, req SelfUpdate) (*Node, error) {
	var n Node
	_, err := c.Do(ctx, "PATCH", "/v1/self", req, &n, nil)
	return &n, err
}

// Leave deletes the calling node.
func (c *Client) Leave(ctx context.Context) error {
	_, err := c.Do(ctx, "DELETE", "/v1/self", nil, nil, nil)
	return err
}

// Events reads the event log. With q.Wait > 0 it long-polls: it returns as
// soon as there are events, or an empty page with the same cursor when the
// wait elapses.
func (c *Client) Events(ctx context.Context, q EventsQuery) (*EventList, error) {
	v := url.Values{}
	if q.Network != "" {
		v.Set("network", q.Network)
	}
	if len(q.Types) > 0 {
		v.Set("type", strings.Join(q.Types, ","))
	}
	if q.Cursor != "" {
		v.Set("cursor", q.Cursor)
	}
	if q.Wait > 0 {
		v.Set("wait", strconv.Itoa(int(q.Wait/time.Second)))
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	p := "/v1/events"
	if len(v) > 0 {
		p += "?" + v.Encode()
	}
	var l EventList
	_, err := c.Do(ctx, "GET", p, nil, &l, nil)
	return &l, err
}

func whPath(network, id string) string {
	p := netPath(network) + "/webhooks"
	if id != "" {
		p += "/" + url.PathEscape(id)
	}
	return p
}

// CreateWebhook returns the webhook with its signing secret (shown only here).
func (c *Client) CreateWebhook(ctx context.Context, network string, req WebhookCreate) (*Webhook, error) {
	var w Webhook
	_, err := c.Do(ctx, "POST", whPath(network, ""), req, &w, nil)
	return &w, err
}

func (c *Client) ListWebhooks(ctx context.Context, network string) ([]Webhook, error) {
	return all[Webhook](ctx, c, whPath(network, ""))
}

func (c *Client) GetWebhook(ctx context.Context, network, id string) (*Webhook, error) {
	var w Webhook
	_, err := c.Do(ctx, "GET", whPath(network, id), nil, &w, nil)
	return &w, err
}

func (c *Client) UpdateWebhook(ctx context.Context, network, id string, req WebhookUpdate) (*Webhook, error) {
	var w Webhook
	_, err := c.Do(ctx, "PATCH", whPath(network, id), req, &w, nil)
	return &w, err
}

func (c *Client) DeleteWebhook(ctx context.Context, network, id string) error {
	_, err := c.Do(ctx, "DELETE", whPath(network, id), nil, nil, nil)
	return err
}

// Deliveries returns the webhook's recent delivery attempts, oldest first.
func (c *Client) Deliveries(ctx context.Context, network, id string) ([]WebhookDelivery, error) {
	return all[WebhookDelivery](ctx, c, whPath(network, id)+"/deliveries")
}

// TestWebhook enqueues a webhook.test event for this webhook only.
func (c *Client) TestWebhook(ctx context.Context, network, id string) (*Event, error) {
	var e Event
	_, err := c.Do(ctx, "POST", whPath(network, id)+"/test", nil, &e, nil)
	return &e, err
}

func netPath(network string) string { return "/v1/networks/" + url.PathEscape(network) }

// all follows next_cursor until the last page.
func all[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	var out []T
	cursor := ""
	for {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		p := path + sep + "limit=200"
		if cursor != "" {
			p += "&cursor=" + url.QueryEscape(cursor)
		}
		var page List[T]
		if _, err := c.Do(ctx, "GET", p, nil, &page, nil); err != nil {
			return nil, err
		}
		out = append(out, page.Data...)
		if page.NextCursor == nil {
			return out, nil
		}
		cursor = *page.NextCursor
	}
}

func (c *Client) UpdateNode(ctx context.Context, network, id string, req NodeUpdate) (*Node, error) {
	var out Node
	_, err := c.Do(ctx, http.MethodPatch, "/v1/networks/"+url.PathEscape(network)+"/nodes/"+url.PathEscape(id), req, &out, nil)
	return &out, err
}

func (c *Client) CheckAccess(ctx context.Context, network string, req AccessCheck) (*AccessCheckResult, error) {
	var out AccessCheckResult
	_, err := c.Do(ctx, http.MethodPost, "/v1/networks/"+url.PathEscape(network)+"/access/check", req, &out, nil)
	return &out, err
}

// ResolveURL resolves ref (absolute, or relative like "/v1/relay") against
// base (the control URL), as a browser would. Whether the result may be
// used (same host as the control server, https unless allowed) is the
// caller's decision.
func ResolveURL(base, ref string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("base URL: %w", err)
	}
	if b.Scheme == "" || b.Host == "" {
		return "", fmt.Errorf("base URL %q is not absolute", base)
	}
	r, err := url.Parse(ref)
	if err != nil {
		return "", fmt.Errorf("URL %q: %w", ref, err)
	}
	return b.ResolveReference(r).String(), nil
}
