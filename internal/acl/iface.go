// Package acl is a network's declarative access policy (docs/PROTOCOL-M4.md
// "ACL"): groups, tag owners, members, allow rules src → dst:ports and
// embedded tests. It is pure (no SQL, no clock) and compiles to permanent
// policy.Grant values evaluated inside policy.Compute, so the network map,
// the relay and access/check all follow it with no logic of their own.
//
// Frozen in M4 F0: only types here. The functions (Parse, Compile,
// RunTests, Diff, MayJoin, OwnsTag, StripComments) belong to stream A
// (acl.go and the rest).
// Extended in M5 F0 (docs/PROTOCOL-M5.md "ACL M5"): Doc.Hosts and
// Doc.AutoApprovers, dst host:/CIDR/autogroup:internet, idp: members of
// groups. Approves and the grammar are stream R's; Resolve is stream G's
// (groups.go).
// Extended in M8 F0 (docs/PROTOCOL-M8.md "ACL M8", stream A): SiteSuffix,
// IPv6 LAN sources and site-to-site destinations.
package acl

import (
	"net/netip"
	"time"

	"relnet/internal/policy"
)

// Limits of a document (PROTOCOL-M4).
const (
	MaxBytes  = 256 << 10
	MaxRules  = 1000
	MaxGroups = 200
	MaxTests  = 500
	MaxHosts  = 500 // M5
)

// Test verdicts (Test.Expect, TestResult.Got).
const (
	Allow = "allow"
	Deny  = "deny"
)

// Doc is a parsed ACL document (the AclDocument schema).
type Doc struct {
	Groups    map[string][]string `json:"groups"`     // "group:dbas" → ["user:a@x.com", ...]
	TagOwners map[string][]string `json:"tag_owners"` // "tag:db" → ["group:dbas", "user:b@x.com"]
	Members   []string            `json:"members"`    // who may enroll machines by SSO
	Rules     []Rule              `json:"rules"`
	Tests     []Test              `json:"tests"`
	// M5. Hosts names prefixes behind subnet routers ("host:billing-db" →
	// "10.20.0.5/32"; IPv4 outside 100.64.0.0/10; ≤ MaxHosts).
	// AutoApprovers approves advertised routes without an admin, by tag
	// only.
	Hosts         map[string]string `json:"hosts,omitempty"`
	AutoApprovers *AutoApprovers    `json:"auto_approvers,omitempty"`

	// resolvedIdP is set by Resolve: the idp: groups each group had
	// before they became people (for RunTests' "from": "idp:<g>").
	resolvedIdP map[string][]string
}

// AutoApprovers (M5, Q5): Routes maps a prefix to the tags whose nodes may
// advertise it or any prefix inside it; ExitNode lists the tags whose nodes
// may advertise 0.0.0.0/0. Only "tag:" selectors (never user:/group:) in
// those two.
type AutoApprovers struct {
	Routes   map[string][]string `json:"routes,omitempty"`
	ExitNode []string            `json:"exit_node,omitempty"`
	// Access approves access requests as soon as they are made.
	Access []AccessApprover `json:"access,omitempty"`
}

// AccessApprover approves a request when one of Src asks for one of
// Dst, on some of Ports, for at most MaxTTL. Src: user:, group: and
// agent:<name>. Dst: what a grant's target takes (node:, tag:, host:<name>
// of Doc.Hosts, cidr:<prefix>); tag:x also covers node:y while that machine
// carries x.
type AccessApprover struct {
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
	Ports  []int    `json:"ports"`
	MaxTTL string   `json:"max_ttl"`
}

// Selectors of M5 (dst only).
const (
	Internet   = "autogroup:internet" // through exit nodes
	HostPrefix = "host:"              // a Doc.Hosts entry
	IdPPrefix  = "idp:"               // a group of the identity provider, inside groups only
)

// SiteSuffix (M8, 4via6) ends a dst selector that names an IPv4 network of
// one site only: "host:printer@site:8", "192.168.1.0/24@site:8"; a test's
// "to" and access/check also take "192.168.1.10@site:8". The site is 1 to
// 4294967295, canonical decimal. Never in src, hosts or auto_approvers.
// It compiles to Grant.DstSite. Without it a prefix means what it did in M7.
const SiteSuffix = "@site:"

// Rule allows src to open connections to dst on Ports (or every port with
// AllPorts), TCP and UDP. Selectors: "*", tag:, node:, user:, group:
// (group: only in Src). ID is optional ("" = its index). M5: Dst also
// takes host:<name>, an IPv4 CIDR and autogroup:internet; Src never takes
// a CIDR.
type Rule struct {
	ID          string   `json:"id,omitempty"`
	Description string   `json:"description,omitempty"`
	Src         []string `json:"src"`
	Dst         []string `json:"dst"`
	Ports       []int    `json:"ports,omitempty"`
	AllPorts    bool     `json:"all_ports,omitempty"`
}

// Test is an embedded expectation: may From open To:Port? From and To are
// selectors; they are evaluated on synthetic nodes, one per selector. M5:
// To also takes host:, a CIDR or an IPv4 address.
type Test struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Port   int    `json:"port"`
	Expect string `json:"expect"` // Allow | Deny
}

// Problem is an error at Path ("rules[3].dst[0]").
type Problem struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// TestResult is the outcome of Doc.Tests[Index]; Got is Allow or Deny.
type TestResult struct {
	Index  int    `json:"index"`
	Passed bool   `json:"passed"`
	Got    string `json:"got"`
}

// Pair is a live pair of nodes (by name) whose allowed traffic From → To
// changes: All, or Ports.
type Pair struct {
	From  string `json:"from_node"`
	To    string `json:"to_node"`
	All   bool   `json:"all"`
	Ports []int  `json:"ports"`
}

// Frozen signatures of acl.go (stream A).
type (
	ParseFunc         func(b []byte) (*Doc, []Problem)
	CompileFunc       func(d *Doc, version int64) []policy.Grant
	RunTestsFunc      func(d *Doc, version int64) []TestResult
	DiffFunc          func(pol string, before, after []policy.Grant, live []policy.Node, now time.Time) (added, removed []Pair, isolated []string)
	MayJoinFunc       func(d *Doc, user string) bool
	OwnsTagFunc       func(d *Doc, user, tag string) bool
	StripCommentsFunc func(b []byte) ([]byte, error)

	// M5. Resolve (stream G, groups.go) returns a copy of d where every
	// "idp:<g>" member of a group is replaced by the "user:<email>" of the
	// people members(g) returns (nil = nobody); d is not modified. It runs
	// before Compile, MayJoin, OwnsTag and RunTests.
	ResolveFunc func(d *Doc, members func(idpGroup string) []string) *Doc
	// Approves (stream R): a node with tags may have prefix p approved by
	// d.AutoApprovers (p inside an approver's prefix and one of its tags
	// listed; 0.0.0.0/0 through ExitNode).
	ApprovesFunc func(d *Doc, tags []string, p netip.Prefix) bool
)

var (
	_ ParseFunc         = Parse
	_ CompileFunc       = Compile
	_ RunTestsFunc      = RunTests
	_ DiffFunc          = Diff
	_ MayJoinFunc       = MayJoin
	_ OwnsTagFunc       = OwnsTag
	_ StripCommentsFunc = StripComments
	_ ResolveFunc       = Resolve
	_ ApprovesFunc      = Approves
)
