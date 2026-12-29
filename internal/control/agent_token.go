package control

import (
	"net/http"
	"strings"
)

// An agent token is an API token bound to one network and one identity
// subject, agent:<name> (api_tokens.subject): for software that may ask for
// access but not give it. It is no admin and holds no permission.
//
// Denied by default: tokenCaller refuses it on every route that is not in
// agentRoutes, so a new route is closed to it until it is added there.

// agentTokenPrefix is the prefix of its secret. Not rlt: while a cluster is
// being upgraded, an instance from before agent tokens would take it for a
// token that administers the network; this way it refuses it.
const agentTokenPrefix = "rlg"

// agentRoutes are the routes an agent token may use, as the mux names them.
var agentRoutes = map[string]bool{
	"GET /v1/whoami":                         true,
	"GET /v1/me/targets":                     true,
	"GET /v1/me/access":                      true,
	"POST /v1/me/access/check":               true,
	"GET /v1/me/access-requests":             true,
	"POST /v1/me/access-requests":            true,
	"GET /v1/me/access-requests/{id}":        true,
	"DELETE /v1/me/access-requests/{id}":     true,
	"POST /v1/me/access-requests/{id}/claim": true,
}

// tokenPrefix is the secret prefix of an API token with subject ("" = not
// an agent token).
func tokenPrefix(subject string) string {
	if subject != "" {
		return agentTokenPrefix
	}
	return "rlt"
}

// validAgentSubject reports whether s is agent:<name>, a subject createAccess
// takes.
func validAgentSubject(s string) bool {
	name, ok := strings.CutPrefix(s, "agent:")
	return ok && subjectRe.MatchString(s) && labelFrom(name) != ""
}

// requester is for whoever asks for access for themselves: a person with a
// local account (see member) or an agent token.
func (s *Server) requester(h handlerFunc) http.Handler {
	return s.wrap(h, func(r *http.Request) (*caller, error) {
		c, err := s.tokenCaller(r)
		if err != nil {
			return nil, err
		}
		if c.subject == "" && (c.user == nil || c.user.role == "") {
			return nil, errForbidden
		}
		return c, nil
	})
}

// agent is for agent tokens only.
func (s *Server) agent(h handlerFunc) http.Handler {
	return s.wrap(h, func(r *http.Request) (*caller, error) {
		c, err := s.tokenCaller(r)
		if err != nil {
			return nil, err
		}
		if c.subject == "" {
			return nil, errForbidden
		}
		return c, nil
	})
}
