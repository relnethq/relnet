package control

import "net/http"

// Access requests (api/openapi.yaml 0.13.0): a person or an agent asks for a
// temporary access grant for themselves, and somebody with access:write (or
// the ACL's auto_approvers.access) decides.

var errNotImplemented = errf(http.StatusNotImplemented, "not_implemented", "access requests are not implemented yet")

// listMyTargets is GET /v1/me/targets?network= (MyTargets).
func (s *Server) listMyTargets(r *http.Request, c *caller) (int, any, error) {
	return 0, nil, errNotImplemented
}

// checkMyAccess is POST /v1/me/access/check (MyAccessCheck →
// MyAccessCheckResult).
func (s *Server) checkMyAccess(r *http.Request, c *caller) (int, any, error) {
	return 0, nil, errNotImplemented
}

// listMyAccessRequests is GET /v1/me/access-requests?status=
// (AccessRequestList).
func (s *Server) listMyAccessRequests(r *http.Request, c *caller) (int, any, error) {
	return 0, nil, errNotImplemented
}

// createAccessRequest is POST /v1/me/access-requests (AccessRequestCreate →
// 201 AccessRequest).
func (s *Server) createAccessRequest(r *http.Request, c *caller) (int, any, error) {
	return 0, nil, errNotImplemented
}

// getMyAccessRequest is GET /v1/me/access-requests/{id} (AccessRequest).
func (s *Server) getMyAccessRequest(r *http.Request, c *caller) (int, any, error) {
	return 0, nil, errNotImplemented
}

// cancelAccessRequest is DELETE /v1/me/access-requests/{id} (204).
func (s *Server) cancelAccessRequest(r *http.Request, c *caller) (int, any, error) {
	return 0, nil, errNotImplemented
}

// claimAccessRequest is POST /v1/me/access-requests/{id}/claim (201
// AccessRequestClaim, with the join key).
func (s *Server) claimAccessRequest(r *http.Request, c *caller) (int, any, error) {
	return 0, nil, errNotImplemented
}

// listAccessRequests is GET /v1/networks/{network}/access-requests?status=
// (AccessRequestList).
func (s *Server) listAccessRequests(r *http.Request, c *caller) (int, any, error) {
	return 0, nil, errNotImplemented
}

// getAccessRequest is GET /v1/networks/{network}/access-requests/{id}
// (AccessRequest).
func (s *Server) getAccessRequest(r *http.Request, c *caller) (int, any, error) {
	return 0, nil, errNotImplemented
}

// approveAccessRequest is POST /v1/networks/{network}/access-requests/{id}/approve
// (AccessRequestApprove, may be empty → AccessRequest).
func (s *Server) approveAccessRequest(r *http.Request, c *caller) (int, any, error) {
	return 0, nil, errNotImplemented
}

// denyAccessRequest is POST /v1/networks/{network}/access-requests/{id}/deny
// (AccessRequestDeny, may be empty → AccessRequest).
func (s *Server) denyAccessRequest(r *http.Request, c *caller) (int, any, error) {
	return 0, nil, errNotImplemented
}
