// Package e2e holds relnet's end-to-end tests. They run without root in a
// single process: a real control server (httptest + clock/fake) and several
// real agents (agent.Run) whose dataplane is wireguard-go on a gVisor
// netstack TUN, wrapped by the real packet filter, talking WireGuard over UDP
// 127.0.0.1. One fake clock is shared by the control server, the agents and
// their filters, so expiries move everything at once.
//
// Scenarios are grouped by M2 milestone: M2a ping,
// M2b access, M2c events, plus TestDemo (§7).
//
// M3 (NAT traversal) adds internal/netsim: agents live
// on simulated hosts behind RFC 4787 NAT routers and talk WireGuard through
// pathbind on netsim sockets; the relay is the control server's httptest
// listener (real TCP) and its STUN answers on a public netsim host.
//
// M4 builds its agents in m4harness_test.go: the
// internal DNS resolver listens on each node's netstack, the OS resolver is
// dnscfg/fake, key rotation measures the gap of live TCP streams (< 3 s,
// no reset) directly and through the relay, and SSO runs against
// oidc/oidctest with a fake browser (cookie jar) that checks the code and
// approves with its CSRF token. Scenarios: M4a (DNS, ACL), M4b (rotation,
// expiry), M4c (SSO enrolment, reauth, admin login) and TestDemoM4 (§7).
//
// agent_access_test.go runs the real relnet binary, RELNET_BIN or built from this
// tree: an MCP client asks for access through relnet mcp, and a control
// server is backed up and restored.
//
// Everything else lives in _test.go files: wgnetstack (gVisor) must never be
// linked into a non-test binary.
//
//	go test ./internal/e2e -v
//	go test ./internal/e2e -run M3 -v
//	go test ./internal/e2e -run M4 -v
package e2e
