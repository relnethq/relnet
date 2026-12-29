package control_test

// Custom roles (roles.go): what each permission opens and nothing else, who
// may hand them out, and that a server never runs out of admins.

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb"
	"relnet/internal/pgdb/pgdbtest"
)

// ---- helpers ----

type roleOut struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Permissions []string   `json:"permissions"`
	Builtin     bool       `json:"builtin"`
	Users       int        `json:"users"`
	CreatedAt   *time.Time `json:"created_at"`
	UpdatedAt   *time.Time `json:"updated_at"`
}

type userOut struct {
	ID       string  `json:"id"`
	Email    string  `json:"email"`
	Role     *string `json:"role"`
	RoleName string  `json:"role_name"`
}

type inviteOut struct {
	ID       string `json:"id"`
	Secret   string `json:"secret"`
	Role     string `json:"role"`
	RoleName string `json:"role_name"`
}

type whoamiOut struct {
	User        *userOut `json:"user"`
	Admin       *bool    `json:"admin"`
	Permissions []string `json:"permissions"`
}

// rolesEnv is a server with network lab and an admin signed in.
func rolesEnv(t *testing.T, opts ...func(*control.Config)) (*env, *browser) {
	t.Helper()
	e := newEnv(t, opts...)
	admin := setupAdmin(t, e)
	must[*cc.Network](t)(e.admin.CreateNetwork(context.Background(), "lab"))
	return e, admin
}

func createRole(admin *browser, name string, perms ...string) roleOut {
	admin.t.Helper()
	var ro roleOut
	admin.want(201, "POST", "/v1/roles", map[string]any{"name": name, "permissions": perms}, &ro)
	return ro
}

// join invites email with role and returns their browser, signed in. At
// most 9 per test: invitations are rate limited per IP.
func (e *env) join(admin *browser, email, role string) (*browser, userOut) {
	e.t.Helper()
	var inv inviteOut
	admin.want(201, "POST", "/v1/networks/lab/invites", map[string]string{"role": role}, &inv)
	b := e.browser()
	var out struct {
		User userOut `json:"user"`
	}
	b.want(201, "POST", "/v1/invites/accept", map[string]string{"secret": inv.Secret, "email": email, "password": "guest password"}, &out)
	if out.User.Role == nil || *out.User.Role != role {
		e.t.Fatalf("%s joined as %+v, want role %s", email, out.User, role)
	}
	return b, out.User
}

func (b *browser) whoami() whoamiOut {
	b.t.Helper()
	var w whoamiOut
	b.want(200, "GET", "/v1/whoami", nil, &w)
	if w.Admin == nil || w.Permissions == nil {
		b.t.Fatalf("whoami without admin or permissions: %+v", w)
	}
	return w
}

// setRole changes a role with the server's token (never an actor of the test).
func (e *env) setRole(id, role string) {
	e.t.Helper()
	if _, err := e.admin.Do(context.Background(), "PATCH", "/v1/users/"+id, map[string]string{"role": role}, nil, nil); err != nil {
		e.t.Fatal(err)
	}
}

// addUser inserts a person without signing them in; role "" is SSO.
func (e *env) addUser(id, role string) {
	e.t.Helper()
	issuer, r := "local", sql.NullString{String: role, Valid: role != ""}
	if role == "" {
		issuer = "https://idp.test"
	}
	if _, err := e.db.Exec(`INSERT INTO users (id, issuer, sub, email, name, created_at, role) VALUES (?, ?, ?, ?, '', 1, ?)`,
		id, issuer, id, strings.ReplaceAll(id, "_", "-")+"@example.com", r); err != nil {
		e.t.Fatal(err)
	}
}

// ---- the matrix ----

const (
	gateAny   = "any permission"
	gateAdmin = "admin only"
)

type gatedRoute struct {
	gate string // a permission, gateAny or gateAdmin
	body any    // a request that works
	// status when the request gets through, if it is not a 2xx here (no
	// update source, no identity provider).
	status int
}

type obj = map[string]any

// gatedRoutes are all the routes of server.go behind admin, adminSrv, can,
// canSrv or anyPermission, and who the documentation says may use them.
// A new route must be added here and to the table of api/openapi.yaml.
var gatedRoutes = map[string]gatedRoute{
	"GET /v1/networks":                                    {gate: gateAny},
	"POST /v1/networks":                                   {gate: gateAdmin},
	"GET /v1/networks/{network}":                          {gate: gateAny},
	"PATCH /v1/networks/{network}":                        {gate: "settings:write", body: obj{"policy": "open"}},
	"DELETE /v1/networks/{network}":                       {gate: gateAdmin},
	"GET /v1/api-tokens":                                  {gate: gateAdmin},
	"POST /v1/api-tokens":                                 {gate: gateAdmin},
	"DELETE /v1/api-tokens/{id}":                          {gate: gateAdmin},
	"POST /v1/api-tokens/{id}/rotate":                     {gate: gateAdmin},
	"GET /v1/networks/{network}/auth-keys":                {gate: "auth_keys:read"},
	"POST /v1/networks/{network}/auth-keys":               {gate: "auth_keys:write", body: obj{}},
	"GET /v1/networks/{network}/auth-keys/{id}":           {gate: "auth_keys:read"},
	"DELETE /v1/networks/{network}/auth-keys/{id}":        {gate: "auth_keys:write"},
	"POST /v1/networks/{network}/auth-keys/{id}/rotate":   {gate: "auth_keys:write"},
	"GET /v1/networks/{network}/dns":                      {gate: "dns:read"},
	"PUT /v1/networks/{network}/dns":                      {gate: "dns:write", body: obj{"aliases": []any{}}},
	"GET /v1/networks/{network}/acl":                      {gate: "policy:read"},
	"PUT /v1/networks/{network}/acl":                      {gate: "policy:write", body: obj{"rules": []any{}}},
	"POST /v1/networks/{network}/acl/validate":            {gate: "policy:read", body: obj{"rules": []any{}}},
	"GET /v1/networks/{network}/acl/versions":             {gate: "policy:read"},
	"GET /v1/networks/{network}/acl/versions/{version}":   {gate: "policy:read"},
	"POST /v1/networks/{network}/acl/rollback":            {gate: "policy:write", body: obj{"version": 1}},
	"GET /v1/networks/{network}/nodes":                    {gate: "machines:read"},
	"GET /v1/networks/{network}/nodes/{id}":               {gate: "machines:read"},
	"PATCH /v1/networks/{network}/nodes/{id}":             {gate: "machines:write", body: obj{"tags": []string{"web"}}},
	"DELETE /v1/networks/{network}/nodes/{id}":            {gate: "machines:write"},
	"POST /v1/networks/{network}/nodes/{id}/rotate":       {gate: "machines:write"},
	"POST /v1/networks/{network}/nodes/{id}/renew":        {gate: "machines:write"},
	"POST /v1/networks/{network}/nodes/{id}/disable":      {gate: "machines:write"},
	"POST /v1/networks/{network}/nodes/{id}/enable":       {gate: "machines:write"},
	"POST /v1/networks/{network}/nodes/{id}/update":       {gate: "machines:write", status: 409},
	"DELETE /v1/networks/{network}/nodes/{id}/update":     {gate: "machines:write"},
	"GET /v1/networks/{network}/routes":                   {gate: "routes:read"},
	"PUT /v1/networks/{network}/nodes/{id}/routes":        {gate: "routes:write", body: obj{"approved": []any{}}},
	"GET /v1/networks/{network}/access":                   {gate: "access:read"},
	"POST /v1/networks/{network}/access":                  {gate: "access:write", body: obj{"subject": "node:db", "target": "node:db", "ports": []int{80}}},
	"POST /v1/networks/{network}/access/check":            {gate: "access:read", body: obj{"from": "node:db", "to": "node:db", "port": 80}},
	"GET /v1/networks/{network}/access/{id}":              {gate: "access:read"},
	"DELETE /v1/networks/{network}/access/{id}":           {gate: "access:write"},
	"PATCH /v1/networks/{network}/access/{id}":            {gate: "access:write", body: obj{"ports": []int{81}}},
	"GET /v1/events":                                      {gate: "activity:read"},
	"GET /v1/server/instances":                            {gate: "server:read"},
	"GET /v1/server/relay":                                {gate: "server:read"},
	"GET /v1/server/release":                              {gate: "server:read"},
	"PATCH /v1/server/release":                            {gate: gateAdmin, status: 409, body: obj{"enabled": true}},
	"POST /v1/server/update":                              {gate: gateAdmin, status: 409},
	"GET /v1/users":                                       {gate: "users:read"},
	"GET /v1/users/{id}":                                  {gate: "users:read"},
	"PATCH /v1/users/{id}":                                {gate: gateAdmin},
	"DELETE /v1/users/{id}":                               {gate: "users:write"},
	"POST /v1/users/{id}/password-reset":                  {gate: gateAdmin},
	"DELETE /v1/users/{id}/totp":                          {gate: gateAdmin},
	"POST /v1/users/{id}/refresh":                         {gate: "users:write", status: 409},
	"GET /v1/roles":                                       {gate: "users:read"},
	"POST /v1/roles":                                      {gate: gateAdmin},
	"PATCH /v1/roles/{id}":                                {gate: gateAdmin},
	"DELETE /v1/roles/{id}":                               {gate: gateAdmin},
	"GET /v1/networks/{network}/invites":                  {gate: "users:read"},
	"POST /v1/networks/{network}/invites":                 {gate: "users:write"},
	"DELETE /v1/networks/{network}/invites/{id}":          {gate: "users:write"},
	"GET /v1/networks/{network}/webhooks":                 {gate: "webhooks:read"},
	"POST /v1/networks/{network}/webhooks":                {gate: gateAdmin},
	"GET /v1/networks/{network}/webhooks/{id}":            {gate: "webhooks:read"},
	"PATCH /v1/networks/{network}/webhooks/{id}":          {gate: gateAdmin},
	"DELETE /v1/networks/{network}/webhooks/{id}":         {gate: gateAdmin},
	"GET /v1/networks/{network}/webhooks/{id}/deliveries": {gate: "webhooks:read"},
	"POST /v1/networks/{network}/webhooks/{id}/test":      {gate: gateAdmin},

	"GET /v1/networks/{network}/access-requests":               {gate: "access:read"},
	"GET /v1/networks/{network}/access-requests/{id}":          {gate: "access:read"},
	"POST /v1/networks/{network}/access-requests/{id}/approve": {gate: "access:write"},
	"POST /v1/networks/{network}/access-requests/{id}/deny":    {gate: "access:write"},
}

// holds reports whether a role with perms passes gate.
func holds(perms []string, gate string) bool {
	area, read := strings.CutSuffix(gate, ":read")
	return gate == gateAny && len(perms) > 0 || slices.Contains(perms, gate) || read && slices.Contains(perms, area+":write")
}

// Every route of the server is either in gatedRoutes or behind a wrapper
// that has nothing to do with roles.
func TestRoles_EveryGatedRouteIsListed(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	gated := map[string]bool{"admin": true, "adminSrv": true, "can": true, "canSrv": true, "anyPermission": true}
	other := map[string]bool{"withNode": true, "withAuthKey": true, "member": true, "requester": true, "agent": true, "anyToken": true}
	found := map[string]bool{}
	for _, m := range regexp.MustCompile(`mux\.Handle\("([A-Z]+ /v1/[^"]*)",\s*(?:s\.(\w+)\()?`).FindAllStringSubmatch(string(src), -1) {
		route, wrapper := m[1], m[2]
		switch {
		case gated[wrapper]:
			found[route] = true
			if _, ok := gatedRoutes[route]; !ok {
				t.Errorf("%s (s.%s) is not in gatedRoutes: add it, and to the permissions table of api/openapi.yaml", route, wrapper)
			}
		case !other[wrapper]:
			t.Errorf("%s: unknown wrapper %q; is it for admins or custom roles?", route, wrapper)
		}
	}
	used := map[string]bool{gateAny: true, gateAdmin: true}
	for route, g := range gatedRoutes {
		if !found[route] {
			t.Errorf("%s is in gatedRoutes but not in server.go", route)
		}
		if !used[g.gate] && !slices.Contains(control.Permissions, g.gate) {
			t.Errorf("%s: no such permission %q", route, g.gate)
		}
		used[g.gate] = true
	}
	for _, p := range control.Permissions {
		if !used[p] {
			t.Errorf("permission %s opens no route", p)
		}
	}
}

// The contract lists every permission and event type.
func TestRoles_InOpenAPI(t *testing.T) {
	spec, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range append(slices.Clone(control.Permissions), control.EventTypes...) {
		if !strings.Contains(string(spec), "        - "+v+"\n") {
			t.Errorf("%s is not in the enums of openapi.yaml", v)
		}
	}
	for _, p := range control.Permissions {
		if !strings.Contains(string(spec), "    | `"+p+"` |") {
			t.Errorf("%s is not in the permissions table of openapi.yaml", p)
		}
	}
}

// matrixPath replaces the path's parameters by new resources, so that the
// request works whatever the ones before did.
func matrixPath(t *testing.T, e *env, n int, route string) string {
	t.Helper()
	ctx := context.Background()
	path := strings.NewReplacer("{network}", "lab", "{version}", "1").Replace(route[strings.Index(route, "/"):])
	if !strings.Contains(path, "{id}") {
		return path
	}
	var id string
	switch {
	case strings.Contains(path, "/nodes/"):
		key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
		id = must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: fmt.Sprintf("node-%d", n)})).Node.ID
	case strings.Contains(path, "/auth-keys/"):
		id = must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{})).ID
	case strings.Contains(path, "/access/"):
		var a inviteOut
		if _, err := e.admin.Do(ctx, "POST", "/v1/networks/lab/access", obj{"subject": "node:db", "target": "node:db", "ports": []int{5000 + n}}, &a, nil); err != nil {
			t.Fatal(err)
		}
		id = a.ID
	case strings.Contains(path, "/access-requests/"):
		bot := e.client(e.agentToken("lab", "agent:bot"))
		id = must[*cc.AccessRequest](t)(bot.CreateAccessRequest(ctx, cc.AccessRequestCreate{Target: "node:db", Ports: []int{22}, Reason: "matrix"})).ID
	case strings.Contains(path, "/webhooks/"):
		id = webhook(t, e, "lab", cc.WebhookCreate{URL: "https://hooks.example.com/x"}).ID
	case strings.Contains(path, "/invites/"):
		var in inviteOut
		if _, err := e.admin.Do(ctx, "POST", "/v1/networks/lab/invites", nil, &in, nil); err != nil {
			t.Fatal(err)
		}
		id = in.ID
	case strings.HasPrefix(path, "/v1/users/"):
		id = fmt.Sprintf("usr_matrix_%d", n)
		e.addUser(id, "user")
	default:
		t.Fatalf("%s: what is {id}?", route)
	}
	return strings.Replace(path, "{id}", id, 1)
}

// For every permission: alone it opens its routes (they work) and no other;
// every other permission together does not open them. Role user opens none.
// The same session sees every change of its role.
func TestRoles_PermissionMatrix(t *testing.T) {
	e, admin := rolesEnv(t, allowPrivateWebhooks)
	ctx := context.Background()
	key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
	must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(`{"rules": []}`), 0))

	ro := createRole(admin, "Matrix", "server:read")
	person, _ := e.join(admin, "bea@example.com", ro.ID)
	plain, _ := e.join(admin, "carl@example.com", "user")
	set := func(perms []string) {
		t.Helper()
		admin.want(200, "PATCH", "/v1/roles/"+ro.ID, obj{"permissions": perms}, nil)
	}
	routes := make([]string, 0, len(gatedRoutes))
	for r := range gatedRoutes {
		routes = append(routes, r)
	}
	slices.Sort(routes)
	denied := func(b *browser, who, route string) {
		t.Helper()
		method, path, _ := strings.Cut(route, " ")
		path = strings.NewReplacer("{network}", "lab", "{version}", "1", "{id}", "x").Replace(path)
		if st, code := b.do(method, path, gatedRoutes[route].body, nil); st != 403 || code != "forbidden" {
			t.Errorf("%s: %s = %d %q, want 403 forbidden (needs %s)", who, route, st, code, gatedRoutes[route].gate)
		}
	}

	for _, route := range routes {
		denied(plain, "role user", route)
	}
	n := 0
	for _, p := range control.Permissions {
		set([]string{p})
		for _, route := range routes {
			g := gatedRoutes[route]
			if !holds([]string{p}, g.gate) {
				denied(person, "only "+p, route)
				continue
			}
			n++
			method, _, _ := strings.Cut(route, " ")
			st, code := person.do(method, matrixPath(t, e, n, route), g.body, nil)
			if g.status != 0 && st != g.status || g.status == 0 && (st < 200 || st > 299) {
				t.Errorf("only %s: %s = %d %q", p, route, st, code)
			}
		}

		// Everything but p (and what includes it).
		area, read := strings.CutSuffix(p, ":read")
		rest := slices.DeleteFunc(slices.Clone(control.Permissions), func(q string) bool { return q == p || read && q == area+":write" })
		set(rest)
		for _, route := range routes {
			if gatedRoutes[route].gate == p {
				denied(person, "all but "+p, route)
			}
		}
	}

	set(control.Permissions)
	for _, route := range routes {
		if gatedRoutes[route].gate == gateAdmin {
			denied(person, "every permission", route)
			if st, code := admin.do(strings.Split(route, " ")[0], strings.NewReplacer("{network}", "nope", "{id}", "x").Replace(strings.Split(route, " ")[1]), obj{}, nil); st == 403 {
				t.Errorf("admin: %s = 403 %s", route, code)
			}
		}
	}
}

// ---- roles ----

func TestRoles_CRUD(t *testing.T) {
	e, admin := rolesEnv(t)
	var ro roleOut
	admin.want(201, "POST", "/v1/roles", obj{"name": "  Help Desk ", "description": " Machines ", "permissions": []string{"machines:write", "dns:read", "dns:read"}}, &ro)
	if !strings.HasPrefix(ro.ID, "role_") || ro.Name != "Help Desk" || ro.Description != "Machines" || ro.Builtin || ro.Users != 0 ||
		!slices.Equal(ro.Permissions, []string{"machines:read", "machines:write", "dns:read"}) ||
		ro.CreatedAt == nil || !ro.CreatedAt.Equal(testEpoch) || ro.UpdatedAt == nil || !ro.UpdatedAt.Equal(testEpoch) {
		t.Fatalf("created %+v", ro)
	}
	e.join(admin, "bea@example.com", ro.ID)
	e.clock.Advance(time.Minute)
	var up roleOut
	admin.want(200, "PATCH", "/v1/roles/"+ro.ID, obj{"description": ""}, &up)
	if up.Description != "" || up.Name != "Help Desk" || len(up.Permissions) != 3 || up.Users != 1 ||
		!up.CreatedAt.Equal(testEpoch) || !up.UpdatedAt.Equal(testEpoch.Add(time.Minute)) {
		t.Fatalf("updated %+v", up)
	}
	var l struct {
		Data       []roleOut `json:"data"`
		NextCursor *string   `json:"next_cursor"`
	}
	admin.want(200, "GET", "/v1/roles", nil, &l)
	if len(l.Data) != 3 || l.NextCursor != nil {
		t.Fatalf("list %+v", l)
	}
	a, u, c := l.Data[0], l.Data[1], l.Data[2]
	if a.ID != "admin" || a.Name != "Admin" || !a.Builtin || a.Users != 1 || !slices.Equal(a.Permissions, control.Permissions) || a.CreatedAt != nil || a.UpdatedAt != nil ||
		u.ID != "user" || u.Name != "User" || !u.Builtin || u.Users != 0 || u.Permissions == nil || len(u.Permissions) != 0 ||
		c.ID != ro.ID || c.Users != 1 || c.Builtin {
		t.Fatalf("list %+v", l.Data)
	}
	admin.wantCode(404, "not_found", "PATCH", "/v1/roles/role_nope", obj{"name": "x"})
	admin.wantCode(404, "not_found", "DELETE", "/v1/roles/role_nope", nil)
	for _, id := range []string{"admin", "user"} {
		admin.wantCode(409, "role_builtin", "PATCH", "/v1/roles/"+id, obj{"permissions": []string{"dns:read"}})
		admin.wantCode(409, "role_builtin", "DELETE", "/v1/roles/"+id, nil)
	}
}

func TestRoles_Validation(t *testing.T) {
	_, admin := rolesEnv(t)
	ok := []string{"dns:read"}
	ro := createRole(admin, "Ops", ok...)
	for _, name := range []string{"", "   ", "-ops", "a/b", "a\nb", "<b>", "admin", "ADMIN", "User", strings.Repeat("a", 41)} {
		admin.wantCode(422, "validation_failed", "POST", "/v1/roles", obj{"name": name, "permissions": ok})
		admin.wantCode(422, "validation_failed", "PATCH", "/v1/roles/"+ro.ID, obj{"name": name})
	}
	for _, perms := range [][]string{nil, {}, {"dns:read", "nope:read"}, {"api_tokens:write"}, {"webhooks:write"}, {"*"}, {"DNS:read"}} {
		admin.wantCode(422, "validation_failed", "POST", "/v1/roles", obj{"name": "Other", "permissions": perms})
		if perms != nil { // null = absent
			admin.wantCode(422, "validation_failed", "PATCH", "/v1/roles/"+ro.ID, obj{"permissions": perms})
		}
	}
	admin.wantCode(422, "validation_failed", "POST", "/v1/roles", obj{"name": "Other", "description": strings.Repeat("ñ", 201), "permissions": ok})
	admin.wantCode(400, "invalid_request", "POST", "/v1/roles", obj{"name": "Other", "permissions": ok, "builtin": true})
	admin.want(201, "POST", "/v1/roles", obj{"name": strings.Repeat("ñ", 40), "description": strings.Repeat("ñ", 200), "permissions": ok}, nil)

	// Names are unique whatever their case; a role may change its own's.
	admin.wantCode(409, "role_name_taken", "POST", "/v1/roles", obj{"name": "oPS", "permissions": ok})
	other := createRole(admin, "Soporte técnico", ok...)
	admin.wantCode(409, "role_name_taken", "PATCH", "/v1/roles/"+other.ID, obj{"name": "OPS"})
	admin.wantCode(409, "role_name_taken", "POST", "/v1/roles", obj{"name": "SOPORTE TÉCNICO", "permissions": ok})
	var up roleOut
	admin.want(200, "PATCH", "/v1/roles/"+ro.ID, obj{"name": "OPS"}, &up)
	if up.Name != "OPS" {
		t.Fatalf("renamed %+v", up)
	}
}

func TestRoles_InUse(t *testing.T) {
	e, admin := rolesEnv(t)
	ro := createRole(admin, "Ops", "dns:read")
	path := "/v1/roles/" + ro.ID
	_, bea := e.join(admin, "bea@example.com", ro.ID)
	admin.wantCode(409, "role_in_use", "DELETE", path, nil)
	e.setRole(bea.ID, "user")

	// The invitation she used does not count; pending ones do, until they
	// are revoked or expire.
	var a, b inviteOut
	admin.want(201, "POST", "/v1/networks/lab/invites", obj{"role": ro.ID, "ttl": "1h"}, &a)
	admin.want(201, "POST", "/v1/networks/lab/invites", obj{"role": ro.ID, "ttl": "2h"}, &b)
	admin.wantCode(409, "role_in_use", "DELETE", path, nil)
	admin.want(204, "DELETE", "/v1/networks/lab/invites/"+a.ID, nil, nil)
	admin.wantCode(409, "role_in_use", "DELETE", path, nil)
	e.clock.Advance(2 * time.Hour)
	admin.want(204, "DELETE", path, nil, nil)
	admin.wantCode(404, "not_found", "DELETE", path, nil)
	// Nobody joins with the deleted role.
	e.browser().wantCode(404, "invite_invalid", "POST", "/v1/invites/accept",
		map[string]string{"secret": b.Secret, "email": "x@example.com", "password": "guest password"})
	admin.want(200, "GET", "/v1/networks/lab/invites", nil, nil)
}

func TestRoles_Limit(t *testing.T) {
	_, admin := rolesEnv(t)
	var last roleOut
	for i := range 50 {
		last = createRole(admin, fmt.Sprintf("Role %d", i), "dns:read")
	}
	admin.wantCode(409, "role_limit", "POST", "/v1/roles", obj{"name": "One more", "permissions": []string{"dns:read"}})
	admin.want(204, "DELETE", "/v1/roles/"+last.ID, nil, nil)
	createRole(admin, "One more", "dns:read")
}

// ---- who gives them ----

func TestRoles_Invite(t *testing.T) {
	e, admin := rolesEnv(t)
	ro := createRole(admin, "People", "users:write", "dns:read")
	var inv inviteOut
	admin.want(201, "POST", "/v1/networks/lab/invites", obj{"role": ro.ID}, &inv)
	if inv.Role != ro.ID || inv.RoleName != "People" {
		t.Fatalf("invite %+v", inv)
	}
	admin.wantCode(422, "validation_failed", "POST", "/v1/networks/lab/invites", obj{"role": "role_nope"})
	admin.wantCode(422, "validation_failed", "POST", "/v1/networks/lab/invites", obj{"role": "Admin"})

	bea, beaU := e.join(admin, "bea@example.com", ro.ID)
	if beaU.RoleName != "People" {
		t.Fatalf("joined %+v", beaU)
	}
	bea.want(200, "GET", "/v1/networks/lab/dns", nil, nil)
	bea.wantCode(403, "forbidden", "GET", "/v1/networks/lab/nodes", nil)
	second, _ := e.join(admin, "dan@example.com", "admin")
	if w := second.whoami(); !*w.Admin {
		t.Fatalf("invited admin: %+v", w)
	}

	// users:write invites role user and nothing else, not even its own.
	for _, role := range []string{"admin", ro.ID, "role_nope"} {
		bea.wantCode(403, "forbidden", "POST", "/v1/networks/lab/invites", obj{"role": role})
	}
	_, carl := e.join(bea, "carl@example.com", "user")
	if carl.RoleName != "User" {
		t.Fatalf("joined %+v", carl)
	}
	var l struct {
		Data []inviteOut `json:"data"`
	}
	bea.want(200, "GET", "/v1/networks/lab/invites", nil, &l)
	var names []string
	for _, i := range l.Data {
		names = append(names, i.RoleName)
		if i.Secret != "" {
			t.Fatal("the list gives an invitation's secret")
		}
	}
	if !slices.Equal(names, []string{"User", "Admin", "People", "People"}) {
		t.Fatalf("invitations %v", names)
	}
}

// An account is for the whole server: a token of one network may only
// invite people with role user, or it would be a way to the rest.
func TestRoles_NetworkTokenGivesNoRole(t *testing.T) {
	e, admin := rolesEnv(t)
	ctx := context.Background()
	ro := createRole(admin, "Ops", "server:read")
	tok := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Description: "lab", Network: "lab"}))
	c := e.client(tok.Token)
	_, err := c.Do(ctx, "GET", "/v1/roles", nil, nil, nil)
	wantCode(t, err, "forbidden")
	_, err = c.Do(ctx, "POST", "/v1/roles", obj{"name": "X", "permissions": []string{"dns:read"}}, nil, nil)
	wantCode(t, err, "forbidden")
	var inv inviteOut
	if _, err := c.Do(ctx, "POST", "/v1/networks/lab/invites", nil, &inv, nil); err != nil || inv.Role != "user" {
		t.Fatalf("%+v %v", inv, err)
	}
	for _, role := range []string{"admin", ro.ID} {
		if st, err := c.Do(ctx, "POST", "/v1/networks/lab/invites", obj{"role": role}, nil, nil); st != http.StatusForbidden {
			t.Errorf("a token of network lab invites people with role %s: %d %v, want 403", role, st, err)
		}
	}
}

func TestRoles_ChangeRole(t *testing.T) {
	e, admin := rolesEnv(t)
	ro := createRole(admin, "Ops", "machines:read")
	ada := admin.whoami().User
	bea, beaU := e.join(admin, "bea@example.com", "user")
	path := "/v1/users/" + beaU.ID

	var u userOut
	admin.want(200, "PATCH", path, obj{"role": "admin"}, &u)
	if u.Role == nil || *u.Role != "admin" || u.RoleName != "Admin" {
		t.Fatalf("now %+v", u)
	}
	bea.want(200, "GET", "/v1/api-tokens", nil, nil)
	admin.want(200, "PATCH", path, obj{"role": ro.ID}, &u)
	if *u.Role != ro.ID || u.RoleName != "Ops" {
		t.Fatalf("now %+v", u)
	}
	bea.wantCode(403, "forbidden", "GET", "/v1/api-tokens", nil)
	bea.want(200, "GET", "/v1/networks/lab/nodes", nil, nil)

	// One admin left: it stays, whoever asks.
	admin.wantCode(409, "last_admin", "PATCH", "/v1/users/"+ada.ID, obj{"role": "user"})
	admin.wantCode(409, "last_admin", "PATCH", "/v1/users/"+ada.ID, obj{"role": ro.ID})
	admin.want(200, "PATCH", "/v1/users/"+ada.ID, obj{"role": "admin"}, nil)
	_, err := e.admin.Do(context.Background(), "PATCH", "/v1/users/"+ada.ID, obj{"role": "user"}, nil, nil)
	wantCode(t, err, "last_admin")

	for _, role := range []string{"", "role_nope", "Ops", "ADMIN"} {
		admin.wantCode(422, "validation_failed", "PATCH", path, obj{"role": role})
	}
	admin.wantCode(404, "not_found", "PATCH", "/v1/users/usr_nope", obj{"role": "user"})
	admin.wantCode(400, "invalid_request", "PATCH", path, obj{"role": "user", "email": "x@example.com"})
	e.addUser("usr_sso", "")
	admin.wantCode(409, "not_local_account", "PATCH", "/v1/users/usr_sso", obj{"role": "admin"})
	admin.want(200, "GET", "/v1/users/usr_sso", nil, &u)
	if u.RoleName != "" {
		t.Fatalf("SSO %+v", u)
	}
}

// The first admin joined no network; when it stops being admin it can still
// add its own machines.
func TestRoles_FormerAdminKeepsItsMachines(t *testing.T) {
	e, admin := rolesEnv(t)
	ada := admin.whoami().User
	bea, _ := e.join(admin, "bea@example.com", "admin")
	bea.want(200, "PATCH", "/v1/users/"+ada.ID, obj{"role": "user"}, nil)
	admin.wantCode(403, "forbidden", "GET", "/v1/networks", nil)
	var key struct {
		Key string `json:"key"`
	}
	admin.want(201, "POST", "/v1/me/auth-keys", obj{"network": "lab"}, &key)
	must[*cc.RegisterResponse](t)(e.client(key.Key).Register(context.Background(), cc.RegisterRequest{PublicKey: wgKey(t), Name: "ada-laptop"}))
	var l struct {
		Data []struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	admin.want(200, "GET", "/v1/me/machines", nil, &l)
	if len(l.Data) != 1 || l.Data[0].Name != "ada-laptop" {
		t.Fatalf("machines %+v", l)
	}
	// Twice: it already belongs to the network.
	bea.want(200, "PATCH", "/v1/users/"+ada.ID, obj{"role": "admin"}, nil)
	bea.want(200, "PATCH", "/v1/users/"+ada.ID, obj{"role": "user"}, nil)
}

// What an admin left behind does not bring them back: their invitations give
// role user at most once they are not an admin.
func TestRoles_InviteOfFormerAdmin(t *testing.T) {
	for _, how := range []string{"demoted", "deleted"} {
		t.Run(how, func(t *testing.T) {
			e, admin := rolesEnv(t)
			ro := createRole(admin, "Ops", "users:write")
			ex, exU := e.join(admin, "ex@example.com", "admin")
			secrets := map[string]string{}
			for _, role := range []string{"admin", ro.ID, "user"} {
				var inv inviteOut
				ex.want(201, "POST", "/v1/networks/lab/invites", obj{"role": role}, &inv)
				secrets[role] = inv.Secret
			}
			if how == "demoted" {
				admin.want(200, "PATCH", "/v1/users/"+exU.ID, obj{"role": ro.ID}, nil)
			} else {
				admin.want(204, "DELETE", "/v1/users/"+exU.ID, nil, nil)
			}
			for role, secret := range secrets {
				acc := map[string]string{"secret": secret, "email": "back@example.com", "password": "guest password"}
				if role != "user" {
					e.browser().wantCode(404, "invite_invalid", "POST", "/v1/invites/accept", acc)
				}
			}
			b := e.browser()
			b.want(201, "POST", "/v1/invites/accept", map[string]string{"secret": secrets["user"], "email": "back@example.com", "password": "guest password"}, nil)
			b.wantCode(403, "forbidden", "GET", "/v1/networks", nil)
		})
	}
}

// Grants and the ACL name people by email, so an open invitation cannot let
// somebody in as a person they already name, nor can whoever only has
// users:write; an admin's invitation for that email can.
func TestRoles_InviteEmailAlreadyNamed(t *testing.T) {
	for name, tc := range map[string]struct {
		email  string // who accepts
		access cc.AccessCreate
		acl    string
		target bool // the API takes no user: as target; checked all the same
	}{
		"grant subject": {email: "Victim@Example.com", access: cc.AccessCreate{Subject: "user:victim@example.com", Target: "node:db", Ports: []int{22}}},
		"grant target":  {email: "victim@example.com", access: cc.AccessCreate{Subject: "tag:ci", Target: "node:db", Ports: []int{22}}, target: true},
		"ACL group":     {email: "VICTIM@example.com", acl: `{"groups": {"group:dba": ["user:victim@example.com"]}, "rules": []}`},
		"ACL rule":      {email: "victim@example.com", acl: `{"rules": [{"id": "r", "src": ["user:victim@example.com"], "dst": ["node:db"], "ports": [22]}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			e, admin := rolesEnv(t)
			ctx := context.Background()
			key := must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{}))
			must[*cc.RegisterResponse](t)(e.client(key.Key).Register(ctx, cc.RegisterRequest{PublicKey: wgKey(t), Name: "db"}))
			helper, _ := e.join(admin, "helper@example.com", createRole(admin, "Helper", "users:write").ID)
			// The person it names had an account, and the helper deletes it.
			_, victim := e.join(admin, strings.ToLower(tc.email), "user")
			if tc.acl != "" {
				must[*cc.ACL](t)(e.admin.PutACL(ctx, "lab", []byte(tc.acl), 0))
			} else if _, err := e.admin.CreateAccess(ctx, "lab", tc.access); err != nil {
				t.Fatal(err)
			}
			if tc.target {
				if _, err := e.db.Exec(`UPDATE access SET target = 'user:victim@example.com'`); err != nil {
					t.Fatal(err)
				}
			}
			helper.want(204, "DELETE", "/v1/users/"+victim.ID, nil, nil)

			var inv inviteOut
			helper.want(201, "POST", "/v1/networks/lab/invites", nil, &inv)
			acc := map[string]string{"secret": inv.Secret, "email": tc.email, "password": "guest password"}
			seq := e.lastSeq()
			e.browser().wantCode(409, "user_email_named", "POST", "/v1/invites/accept", acc)
			if evs := e.events(seq); len(evs) != 0 {
				t.Fatalf("refused, but %+v", evs)
			}
			// The invitation still works for anybody else...
			acc["email"] = "new@example.com"
			e.browser().want(201, "POST", "/v1/invites/accept", acc, nil)
			// The helper cannot name that person in the invitation either.
			helper.want(201, "POST", "/v1/networks/lab/invites", map[string]string{"email": tc.email}, &inv)
			acc["secret"], acc["email"] = inv.Secret, tc.email
			e.browser().wantCode(409, "user_email_named", "POST", "/v1/invites/accept", acc)
			// An admin's open invitation does not let anybody take it (1.1)...
			admin.want(201, "POST", "/v1/networks/lab/invites", nil, &inv)
			acc["secret"] = inv.Secret
			e.browser().wantCode(409, "user_email_named", "POST", "/v1/invites/accept", acc)
			// ...but one for that email lets that person in.
			admin.want(201, "POST", "/v1/networks/lab/invites", map[string]string{"email": tc.email}, &inv)
			acc["secret"] = inv.Secret
			e.browser().want(201, "POST", "/v1/invites/accept", acc, nil)
		})
	}
}

// A grant that expired names nobody.
func TestRoles_InviteEmailOfExpiredGrant(t *testing.T) {
	e, admin := rolesEnv(t)
	_, victim := e.join(admin, "victim@example.com", "user")
	helper, _ := e.join(admin, "helper@example.com", createRole(admin, "Helper", "users:write").ID)
	if _, err := e.admin.CreateAccess(context.Background(), "lab", cc.AccessCreate{Subject: "user:victim@example.com", Target: "tag:db", Ports: []int{22}}); err != nil {
		t.Fatal(err)
	}
	helper.want(204, "DELETE", "/v1/users/"+victim.ID, nil, nil)
	e.clock.Advance(61 * time.Minute)
	e.join(helper, "victim@example.com", "user")
}

// network.policy says whether the ACL and the grants count at all, so
// settings:write is not enough to change it.
func TestRoles_PolicyNeedsPolicyWrite(t *testing.T) {
	e, admin := rolesEnv(t)
	ro := createRole(admin, "Settings", "settings:write")
	bea, _ := e.join(admin, "bea@example.com", ro.ID)
	const path = "/v1/networks/lab"
	bea.want(200, "PATCH", path, obj{"policy": "open", "key_expiry": "30d"}, nil) // the policy it has
	bea.wantCode(403, "forbidden", "PATCH", path, obj{"policy": "grants", "key_expiry": "60d"})
	var n struct {
		Policy    string `json:"policy"`
		KeyExpiry string `json:"key_expiry"`
	}
	bea.want(200, "GET", path, nil, &n)
	if n.Policy != "open" || n.KeyExpiry != "30d" {
		t.Fatalf("after the refused change: %+v", n)
	}
	admin.want(200, "PATCH", "/v1/roles/"+ro.ID, obj{"permissions": []string{"policy:write"}}, nil)
	bea.wantCode(403, "forbidden", "PATCH", path, obj{"policy": "grants"})
	admin.want(200, "PATCH", "/v1/roles/"+ro.ID, obj{"permissions": []string{"settings:write", "policy:write"}}, nil)
	bea.want(200, "PATCH", path, obj{"policy": "grants"}, &n)
	if n.Policy != "grants" {
		t.Fatalf("after the change: %+v", n)
	}
}

// removals are the two ways of losing one's access, and what the person's
// requests get afterwards.
var removals = map[string]struct {
	status int
	remove func(admin *browser, id string)
}{
	"demoted": {403, func(admin *browser, id string) { admin.want(200, "PATCH", "/v1/users/"+id, obj{"role": "user"}, nil) }},
	"deleted": {401, func(admin *browser, id string) { admin.want(204, "DELETE", "/v1/users/"+id, nil, nil) }},
}

// A request whose body is still arriving when its author loses their access
// is refused.
func TestRoles_HeldBody(t *testing.T) {
	for how, rm := range removals {
		t.Run(how, func(t *testing.T) {
			e, admin := rolesEnv(t)
			ex, exU := e.join(admin, "ex@example.com", "admin")
			host := strings.TrimPrefix(e.url, "http://")
			u, err := url.Parse(e.url)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := net.Dial("tcp", host)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
			const body = `{"description":"late"}`
			// The server says 100 Continue when it starts to read the body:
			// by then it has let the request in.
			fmt.Fprintf(conn, "POST /v1/api-tokens HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nCookie: %s\r\nExpect: 100-continue\r\nContent-Length: %d\r\n\r\n",
				host, e.url, ex.hc.Jar.Cookies(u)[0], len(body))
			rd := bufio.NewReader(conn)
			if line, err := rd.ReadString('\n'); err != nil || !strings.Contains(line, "100") {
				t.Fatalf("want 100 Continue, got %q %v", line, err)
			}
			if _, err := rd.ReadString('\n'); err != nil {
				t.Fatal(err)
			}
			rm.remove(admin, exU.ID)
			fmt.Fprint(conn, body)
			res, err := http.ReadResponse(rd, nil)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != rm.status {
				t.Fatalf("token created by somebody %s = %d, want %d", how, res.StatusCode, rm.status)
			}
			var n int
			if err := e.db.QueryRow(`SELECT count(*) FROM api_tokens WHERE description = 'late'`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("%d tokens, %v", n, err)
			}
		})
	}
}

// An event long-poll does not outlive its author's access.
func TestRoles_LongPollLosesAccess(t *testing.T) {
	for how, rm := range removals {
		t.Run(how, func(t *testing.T) {
			e, admin := rolesEnv(t)
			bea, beaU := e.join(admin, "bea@example.com", createRole(admin, "Watch", "activity:read").ID)
			var page struct {
				NextCursor string `json:"next_cursor"`
			}
			bea.want(200, "GET", "/v1/events?limit=200", nil, &page)
			got := make(chan int, 1)
			// Only lab's events: losing the role itself does not wake it.
			go func() {
				st, _ := bea.do("GET", "/v1/events?network=lab&wait=20&cursor="+page.NextCursor, nil, nil)
				got <- st
			}()
			select {
			case st := <-got:
				t.Fatalf("the long-poll did not wait: %d", st)
			case <-time.After(300 * time.Millisecond):
			}
			rm.remove(admin, beaU.ID)
			authKey(t, e, "lab")
			if st := <-got; st != rm.status {
				t.Fatalf("long-poll of somebody %s = %d, want %d", how, st, rm.status)
			}
		})
	}
}

// Tokens outlive whoever created them; created_by tells which to revoke.
func TestRoles_TokenCreatedBy(t *testing.T) {
	e, admin := rolesEnv(t)
	ctx := context.Background()
	ex, exU := e.join(admin, "ex@example.com", "admin")
	var tok cc.APIToken
	ex.want(201, "POST", "/v1/api-tokens", obj{"description": "ci"}, &tok)
	second := must[*cc.APIToken](t)(e.client(tok.Token).CreateAPIToken(ctx, cc.APITokenCreate{}))
	admin.want(204, "DELETE", "/v1/users/"+exU.ID, nil, nil)
	if _, err := e.client(tok.Token).ListUsers(ctx); err != nil {
		t.Fatalf("the token went with its author: %v", err)
	}
	by := map[string]string{}
	for _, l := range must[[]cc.APIToken](t)(e.admin.ListAPITokens(ctx)) {
		by[l.ID] = "unknown"
		if l.CreatedBy != nil {
			by[l.ID] = *l.CreatedBy
		}
	}
	if by[tok.ID] != "user:ex@example.com" || by[second.ID] != "token:"+tok.ID {
		t.Fatalf("created_by %v", by)
	}
}

// A role id without its role opens nothing but /v1/me.
func TestRoles_MissingRoleOpensNothing(t *testing.T) {
	e, admin := rolesEnv(t)
	bea, beaU := e.join(admin, "bea@example.com", createRole(admin, "Ops", control.Permissions...).ID)
	if _, err := e.db.Exec(`UPDATE users SET role = 'role_gone' WHERE id = ?`, beaU.ID); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/networks", "/v1/api-tokens", "/v1/users", "/v1/events"} {
		bea.wantCode(403, "forbidden", "GET", path, nil)
	}
	bea.want(200, "GET", "/v1/me", nil, nil)
	if w := bea.whoami(); *w.Admin || len(w.Permissions) != 0 {
		t.Fatalf("whoami %+v", w)
	}
}

// With every permission, a custom role still cannot get more.
func TestRoles_NoEscalation(t *testing.T) {
	e, admin := rolesEnv(t)
	ctx := context.Background()
	ro := createRole(admin, "Almost admin", control.Permissions...)
	ada := admin.whoami().User
	bea, beaU := e.join(admin, "bea@example.com", ro.ID)
	_, danU := e.join(admin, "dan@example.com", ro.ID)
	carl, carlU := e.join(admin, "carl@example.com", "user")
	e.addUser("usr_sso", "")

	bea.wantCode(403, "forbidden", "PATCH", "/v1/users/"+beaU.ID, obj{"role": "admin"})
	bea.wantCode(403, "forbidden", "PATCH", "/v1/users/"+carlU.ID, obj{"role": ro.ID})
	bea.wantCode(403, "forbidden", "PATCH", "/v1/roles/"+ro.ID, obj{"name": "Mine"})
	bea.wantCode(403, "forbidden", "POST", "/v1/roles", obj{"name": "Mine", "permissions": []string{"dns:read"}})
	bea.wantCode(403, "forbidden", "DELETE", "/v1/roles/"+ro.ID, nil)
	bea.wantCode(403, "forbidden", "POST", "/v1/api-tokens", obj{"description": "x"})
	bea.wantCode(403, "forbidden", "POST", "/v1/api-tokens", obj{"description": "x", "network": "lab"})

	// It deletes people with role user only, whatever the number of admins.
	e.join(admin, "eve@example.com", "admin")
	for _, id := range []string{ada.ID, danU.ID, beaU.ID, "usr_sso"} {
		bea.wantCode(403, "forbidden", "DELETE", "/v1/users/"+id, nil)
	}

	// Somebody else's personal key enrolls machines in their name: an
	// admin may rotate it, bea only her own and those of nobody.
	personal := func(b *browser) string {
		var k struct {
			ID string `json:"id"`
		}
		b.want(201, "POST", "/v1/me/auth-keys", obj{"network": "lab"}, &k)
		return k.ID
	}
	rotate := func(id string) string { return "/v1/networks/lab/auth-keys/" + id + "/rotate" }
	carls := personal(carl)
	bea.wantCode(403, "forbidden", "POST", rotate(carls), nil)
	bea.want(201, "POST", rotate(personal(bea)), nil, nil)
	bea.want(201, "POST", rotate(must[*cc.AuthKey](t)(e.admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{})).ID), nil, nil)
	admin.want(201, "POST", rotate(carls), nil, nil)

	bea.want(204, "DELETE", "/v1/users/"+carlU.ID, nil, nil)
	carl.wantCode(401, "unauthorized", "GET", "/v1/me", nil)
	admin.want(204, "DELETE", "/v1/users/"+danU.ID, nil, nil)
}

// ---- whoami and events ----

func TestRoles_Whoami(t *testing.T) {
	e, admin := rolesEnv(t)
	ctx := context.Background()
	all := func(who string, w whoamiOut) {
		t.Helper()
		if w.Admin == nil || !*w.Admin || !slices.Equal(w.Permissions, control.Permissions) {
			t.Fatalf("%s: %+v", who, w)
		}
	}
	all("admin", admin.whoami())
	tok := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Description: "lab", Network: "lab"}))
	sso := must[*cc.APIToken](t)(e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Description: "sso"}))
	e.addUser("usr_sso", "")
	if _, err := e.db.Exec(`UPDATE api_tokens SET user_pk = (SELECT pk FROM users WHERE id = 'usr_sso') WHERE id = ?`, sso.ID); err != nil {
		t.Fatal(err)
	}
	for who, c := range map[string]*cc.Client{"server token": e.admin, "network token": e.client(tok.Token), "SSO admin": e.client(sso.Token)} {
		var w whoamiOut
		if _, err := c.Do(ctx, "GET", "/v1/whoami", nil, &w, nil); err != nil {
			t.Fatal(err)
		}
		all(who, w)
	}

	ro := createRole(admin, "Ops", "dns:write")
	bea, beaU := e.join(admin, "bea@example.com", ro.ID)
	if w := bea.whoami(); *w.Admin || !slices.Equal(w.Permissions, []string{"dns:read", "dns:write"}) || *w.User.Role != ro.ID || w.User.RoleName != "Ops" {
		t.Fatalf("custom: %+v", w)
	}
	// Live: the role's permissions and name, then the role.
	admin.want(200, "PATCH", "/v1/roles/"+ro.ID, obj{"name": "Desk", "permissions": []string{"users:read"}}, nil)
	if w := bea.whoami(); !slices.Equal(w.Permissions, []string{"users:read"}) || w.User.RoleName != "Desk" {
		t.Fatalf("after the change: %+v", w)
	}
	bea.wantCode(403, "forbidden", "GET", "/v1/networks/lab/dns", nil)
	bea.want(200, "GET", "/v1/users", nil, nil)
	e.setRole(beaU.ID, "user")
	if w := bea.whoami(); *w.Admin || len(w.Permissions) != 0 || w.User.RoleName != "User" {
		t.Fatalf("user: %+v", w)
	}
	bea.wantCode(403, "forbidden", "GET", "/v1/users", nil)
}

func TestRoles_Events(t *testing.T) {
	e, admin := rolesEnv(t)
	ctx := context.Background()
	bea, beaU := e.join(admin, "bea@example.com", "user")
	seq := e.lastSeq()

	ro := createRole(admin, "Ops", "activity:read")
	admin.want(200, "PATCH", "/v1/roles/"+ro.ID, obj{"name": "Desk"}, nil)
	admin.want(200, "PATCH", "/v1/roles/"+ro.ID, obj{"name": "Desk"}, nil) // nothing changes: no event
	admin.want(200, "PATCH", "/v1/users/"+beaU.ID, obj{"role": ro.ID}, nil)
	admin.want(200, "PATCH", "/v1/users/"+beaU.ID, obj{"role": ro.ID}, nil)
	var read struct {
		Data []struct {
			Type      string  `json:"type"`
			NetworkID *string `json:"network_id"`
		} `json:"data"`
	}
	const q = "/v1/events?type=role.created,role.updated,role.deleted,user.role_changed"
	bea.want(200, "GET", q, nil, &read)
	if len(read.Data) != 3 {
		t.Fatalf("activity:read sees %+v", read.Data)
	}
	bea.want(200, "GET", q+"&network=lab", nil, &read)
	if len(read.Data) != 0 {
		t.Fatalf("events of lab: %+v", read.Data)
	}
	e.setRole(beaU.ID, "user")
	if _, err := e.admin.Do(ctx, "DELETE", "/v1/roles/"+ro.ID, nil, nil, nil); err != nil {
		t.Fatal(err)
	}

	evs := e.events(seq)
	want := []obj{
		{"type": "role.created", "name": "Ops"},
		{"type": "role.updated", "name": "Desk"},
		{"type": "user.role_changed", "role": ro.ID, "role_name": "Desk", "previous_role": "user", "previous_role_name": "User"},
		{"type": "user.role_changed", "role": "user", "role_name": "User", "previous_role": ro.ID, "previous_role_name": "Desk"},
		{"type": "role.deleted", "name": "Desk"},
	}
	if len(evs) != len(want) {
		t.Fatalf("%d events, want %d: %+v", len(evs), len(want), evs)
	}
	for i, w := range want {
		ev := evs[i]
		id := ro.ID
		if w["type"] == "user.role_changed" {
			id = beaU.ID
		}
		if ev.Type != w["type"] || ev.NetworkID != nil || ev.Data["id"] != id {
			t.Errorf("event %d: %s of %v (%s), want %v", i, ev.Type, ev.Data["id"], ev.Raw, w)
		}
		delete(w, "type")
		for k, v := range w {
			if ev.Data[k] != v {
				t.Errorf("event %d %s: %s = %v, want %v", i, ev.Type, k, ev.Data[k], v)
			}
		}
		by, _ := ev.Data["by"].(string)
		if i < 3 && by != "user:admin@example.com" || i >= 3 && !strings.HasPrefix(by, "token:tok_") {
			t.Errorf("event %d: by %q", i, by)
		}
	}
	// No event of the whole log carries a credential.
	for _, ev := range e.events(0) {
		if regexp.MustCompile(`(?i)pbkdf2|password|"secret"|"hash"|rl[a-z]_[a-z0-9]{8}`).MatchString(ev.Raw) {
			t.Errorf("%s has a secret: %s", ev.Type, ev.Raw)
		}
	}
}

// ---- at once ----

// both runs a and b at the same time.
func both(a, b func()) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, f := range []func(){a, b} {
		wg.Go(func() { <-start; f() })
	}
	close(start)
	wg.Wait()
}

// Two admins removing each other at the same time leave one.
func TestRoles_ConcurrentLastAdmin(t *testing.T) {
	e, ada := rolesEnv(t)
	adaID := ada.whoami().User.ID
	bea, beaU := e.join(ada, "bea@example.com", "admin")
	admins := func() (n int) {
		if err := e.db.QueryRow(`SELECT count(*) FROM users WHERE role = 'admin'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	check := func(what string, st [2]int, code [2]string, ok int) {
		t.Helper()
		won := 0
		for i := range st {
			if st[i] == ok {
				won++
			} else if code[i] != "last_admin" && code[i] != "forbidden" && code[i] != "unauthorized" {
				t.Fatalf("%s: %v %v", what, st, code)
			}
		}
		if n := admins(); won != 1 || n != 1 {
			t.Fatalf("%s: %d won, %d admins left (%v %v)", what, won, n, st, code)
		}
	}
	for i := range 20 {
		var st [2]int
		var code [2]string
		both(func() { st[0], code[0] = ada.do("PATCH", "/v1/users/"+beaU.ID, obj{"role": "user"}, nil) },
			func() { st[1], code[1] = bea.do("PATCH", "/v1/users/"+adaID, obj{"role": "user"}, nil) })
		check(fmt.Sprintf("round %d", i), st, code, 200)
		e.setRole(adaID, "admin")
		e.setRole(beaU.ID, "admin")
	}
	var st [2]int
	var code [2]string
	both(func() { st[0], code[0] = ada.do("DELETE", "/v1/users/"+beaU.ID, nil, nil) },
		func() { st[1], code[1] = bea.do("DELETE", "/v1/users/"+adaID, nil, nil) })
	check("delete", st, code, 204)
}

// Deleting a role while it is being given never leaves an account or a
// pending invitation with a role that does not exist.
func TestRoles_ConcurrentDeleteAndAssign(t *testing.T) {
	e, admin := rolesEnv(t)
	_, bea := e.join(admin, "bea@example.com", "user")
	for i := range 20 {
		ro := createRole(admin, fmt.Sprintf("Role %d", i), "dns:read")
		method, path := "PATCH", "/v1/users/"+bea.ID
		if i%2 == 1 {
			method, path = "POST", "/v1/networks/lab/invites"
		}
		both(func() { admin.do("DELETE", "/v1/roles/"+ro.ID, nil, nil) },
			func() { admin.do(method, path, obj{"role": ro.ID}, nil) })
		var n int
		if err := e.db.QueryRow(`SELECT (SELECT count(*) FROM users WHERE role LIKE 'role_%' AND role NOT IN (SELECT id FROM roles)) +
			(SELECT count(*) FROM invites WHERE role LIKE 'role_%' AND role NOT IN (SELECT id FROM roles))`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("round %d: %d accounts or invitations with a deleted role (%v)", i, n, err)
		}
	}
}

// ---- migration v12 → v13 ----

// v12Rows are a v12 server with an admin, an invited person and somebody
// from SSO, and an invitation used and another pending.
var v12Rows = []string{
	`INSERT INTO networks (pk, id, name, version, created_at, policy) VALUES (1, 'net_a', 'lab', 9, 1, 'grants')`,
	`INSERT INTO users (pk, id, issuer, sub, email, name, created_at, password_hash, role) VALUES
	 (1, 'usr_a', 'local', 'usr_a', 'ada@example.com', 'Ada', 1, 'h', 'admin'),
	 (2, 'usr_b', 'local', 'usr_b', 'bea@example.com', 'Bea', 1, 'h', 'user')`,
	`INSERT INTO users (pk, id, issuer, sub, email, name, created_at) VALUES (3, 'usr_s', 'https://idp.test', 's', 'sso@example.com', 'S', 1)`,
	`INSERT INTO memberships (user_pk, network_pk, created_at) VALUES (2, 1, 1)`,
}

// checkV13 checks a migrated database: the same people and invitations, and
// a roles table that works.
func checkV13(t *testing.T, db *sql.DB) {
	t.Helper()
	// The rows as they were.
	var got []string
	rows, err := db.Query(`SELECT u.id || ' ' || coalesce(u.role, '-') || ' ' || coalesce(u.password_hash, '-') FROM users u
		UNION ALL SELECT i.id || ' ' || i.role || ' ' || coalesce(i.used_by_pk, 0) FROM invites i ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	rows.Close()
	if want := []string{"inv_new user 0", "inv_used user 2", "usr_a admin h", "usr_b user h", "usr_s - -"}; !slices.Equal(got, want) {
		t.Fatalf("after the migration %q, want %q", got, want)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM roles`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("roles: %d %v", n, err)
	}
	var by sql.NullString
	if err := db.QueryRow(`SELECT created_by FROM api_tokens WHERE id = 'tok_a'`).Scan(&by); err != nil || by.Valid {
		t.Fatalf("created_by of an old token: %v %v, want NULL", by, err)
	}
	if _, err := db.Exec(`INSERT INTO roles (id, name, description, permissions, created_at, updated_at) VALUES ('role_a', 'Ops', '', '["dns:write"]', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO roles (id, name, description, permissions, created_at, updated_at) VALUES ('role_b', 'Ops', '', '[]', 1, 1)`); err == nil {
		t.Fatal("two roles with the same name")
	}
	if _, err := db.Exec(`UPDATE users SET role = 'role_a' WHERE id = 'usr_b'`); err != nil {
		t.Fatal(err)
	}
}

// v12Secrets are the v12 rows with a hash, in the syntax of each engine.
func v12Secrets(pg bool) []string {
	qs := []string{`INSERT INTO api_tokens (id, network_pk, description, hash, created_at) VALUES ('tok_a', 1, 'ci', x'03', 1)`,
		`INSERT INTO invites (id, hash, network_pk, role, created_by, created_at, expires_at, used_at, used_by_pk) VALUES
	 ('inv_used', x'01', 1, 'user', 'user:ada@example.com', 1, 2, 2, 2), ('inv_new', x'02', 1, 'user', 'user:ada@example.com', 1, 2, NULL, NULL)`}
	if pg {
		for i, q := range qs {
			qs[i] = regexp.MustCompile(`x'(\d\d)'`).ReplaceAllString(q, `'\x$1'::bytea`)
		}
	}
	return qs
}

func TestMigrationV12ToV13Roles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v12.db")
	old, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	stmts := append(slices.Clone(control.Migrations[:12]), `PRAGMA user_version = 12`)
	for _, q := range append(append(stmts, v12Rows...), v12Secrets(false)...) {
		if _, err := old.Exec(q); err != nil {
			t.Fatalf("%.60s: %v", q, err)
		}
	}
	old.Close()
	db, err := control.OpenDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var ver int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil || ver != 18 {
		t.Fatalf("user_version %d %v", ver, err)
	}
	checkV13(t, db)
}

// The same on PostgreSQL (RELNET_TEST_PG).
func TestPG_MigrationV12ToV13Roles(t *testing.T) {
	if !pgdbtest.Enabled() {
		t.Skip("needs " + pgdbtest.Env)
	}
	dsn := pgdbtest.DSN(t)
	old, err := pgdb.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := control.MigratePGTo(old, 12); err != nil {
		t.Fatal(err)
	}
	for _, q := range append(slices.Clone(v12Rows), v12Secrets(true)...) {
		if _, err := old.Exec(q); err != nil {
			t.Fatalf("%.60s: %v", q, err)
		}
	}
	old.Close()
	db, err := control.OpenDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	checkV13(t, db)
}
