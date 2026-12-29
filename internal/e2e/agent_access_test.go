package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	cc "relnet/internal/controlclient"
)

// An AI agent asks for access through the real `relnet mcp`, and the
// state of a control server comes back from a backup.

// needRelnetBin is RELNET_BIN, or else relnet built from this tree: these
// scenarios are about the command itself.
func needRelnetBin(t *testing.T) string {
	t.Helper()
	if b := os.Getenv("RELNET_BIN"); b != "" {
		return b
	}
	bin := filepath.Join(t.TempDir(), "relnet")
	if out, err := exec.Command("go", "build", "-o", bin, "relnet/cmd/relnet").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// mcpAgent is an MCP client application with a `relnet mcp` of its own.
type mcpAgent struct {
	t      *testing.T
	cs     *mcp.ClientSession
	stderr bytes.Buffer // read it after close
	seen   strings.Builder
}

func newMCPAgent(t *testing.T, controlURL, token string) *mcpAgent {
	t.Helper()
	a, home := &mcpAgent{t: t}, t.TempDir()
	cmd := exec.Command(needRelnetBin(t), "mcp", "-api", controlURL)
	cmd.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+home, "RELNET_API_TOKEN="+token)
	cmd.Stderr = &a.stderr
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "1"}, nil).
		Connect(context.Background(), &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("relnet mcp: %v", err)
	}
	a.cs = cs
	t.Cleanup(func() { _ = cs.Close() })
	return a
}

// mcpResult has the fields of the tools' results the scenarios look at.
type mcpResult struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	Ports        []int  `json:"ports"`
	AccessStatus string `json:"access_status"`
	KeyFile      string `json:"key_file"`
	JoinCommand  string `json:"join_command"`
	Allowed      bool   `json:"allowed"`
	Machines     []struct {
		Target string `json:"target"`
	} `json:"machines"`
}

func (a *mcpAgent) call(tool string, args map[string]any) mcpResult {
	a.t.Helper()
	res, err := a.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		a.t.Fatalf("%s: %v", tool, err)
	}
	raw, _ := json.Marshal(res)
	a.seen.Write(raw)
	if res.IsError {
		a.t.Fatalf("%s: %s", tool, raw)
	}
	b, _ := json.Marshal(res.StructuredContent)
	var out mcpResult
	if err := json.Unmarshal(b, &out); err != nil {
		a.t.Fatalf("%s: %v %s", tool, err, b)
	}
	return out
}

// TestAgentAsksForAccess: with an agent token and nothing else, an AI
// agent goes from no access to the port a person approved, for as long as
// they said: agent token → relnet mcp → approval → claim → the join key
// registers a machine → it reaches that port of that target only → expiry.
func TestAgentAsksForAccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newControl(t)
	e.network("lab", "open")
	key := e.authKey("lab")
	db, web := e.up("db", key), e.up("web", key)
	db.listen(5432)
	db.listen(22)
	web.listen(5432)
	web.connect(db, 22)

	tok, err := e.admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab", Subject: "agent:helper"})
	if err != nil {
		t.Fatal(err)
	}
	// The token asks and does nothing else.
	limited := e.client(tok.Token)
	if _, err := limited.ListNodes(ctx, "lab"); apiStatus(err) != http.StatusForbidden {
		t.Fatalf("agent token lists nodes: %v", err)
	}

	a := newMCPAgent(t, e.hs.URL, tok.Token)
	var targets []string
	for _, m := range a.call("list_machines", nil).Machines {
		targets = append(targets, m.Target)
	}
	if !slices.Equal(targets, []string{"node:db", "node:web"}) {
		t.Fatalf("list_machines: %v", targets)
	}
	check := map[string]any{"target": "node:db", "port": 5432}
	if a.call("check_access", check).Allowed {
		t.Fatal("the agent has access before asking")
	}
	req := a.call("request_access", map[string]any{"target": "node:db", "ports": []int{22, 5432}, "ttl": "1h", "reason": "Check the orders migration"})
	if req.Status != cc.RequestPending {
		t.Fatalf("request_access: %+v", req)
	}
	if r := a.call("request_status", map[string]any{"id": req.ID}); r.Status != cc.RequestPending || r.KeyFile != "" {
		t.Fatalf("before the decision: %+v", r)
	}
	if _, err := limited.ApproveAccessRequest(ctx, "lab", req.ID, cc.AccessRequestApprove{}); apiStatus(err) != http.StatusForbidden {
		t.Fatalf("the agent approves its own request: %v", err)
	}

	// A person gives less than what was asked for.
	got, err := e.admin.ApproveAccessRequest(ctx, "lab", req.ID, cc.AccessRequestApprove{Ports: []int{5432}, TTL: "30m"})
	if err != nil || got.Status != cc.RequestApproved || got.ClaimedAt != nil {
		t.Fatalf("approve: %+v %v", got, err)
	}
	r := a.call("request_status", map[string]any{"id": req.ID})
	if r.AccessStatus != "active" || !slices.Equal(r.Ports, []int{5432}) || r.KeyFile == "" || !strings.Contains(r.JoinCommand, r.KeyFile) {
		t.Fatalf("approved: %+v", r)
	}
	b, err := os.ReadFile(r.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	joinKey := strings.TrimSpace(string(b))
	if _, err := limited.ClaimAccessRequest(ctx, req.ID); apiStatus(err) != http.StatusConflict {
		t.Fatalf("second claim: %v", err)
	}

	bot := e.up("", joinKey)
	bot.name = "helper"
	conn := bot.connect(db, 5432)
	bot.blocked(db, 22)    // asked for, not given
	bot.blocked(web, 5432) // the same port of another machine
	db.blocked(bot, 5432)  // one way
	if !a.call("check_access", check).Allowed {
		t.Error("check_access denies what works")
	}
	if a.call("check_access", map[string]any{"target": "node:db", "port": 22}).Allowed {
		t.Error("check_access allows a port that was not given")
	}
	if _, err := e.client(joinKey).Register(ctx, cc.RegisterRequest{PublicKey: randomKey()}); apiStatus(err) != http.StatusUnauthorized {
		t.Errorf("the join key works twice: %v", err)
	}

	// Over when the approver said, not when the agent asked.
	e.clk.Advance(30*time.Minute + time.Second)
	e.sweep()
	waitCut(t, conn, "helper → db:5432 after the grant expired")
	if r := a.call("request_status", map[string]any{"id": req.ID}); r.AccessStatus != "expired" || r.KeyFile != "" {
		t.Errorf("after the expiry: %+v", r)
	}

	// Neither the model nor the log saw a secret, and nor did the events.
	if err := a.cs.Close(); err != nil {
		t.Errorf("relnet mcp: %v", err)
	}
	evs, err := e.admin.Events(ctx, cc.EventsQuery{Network: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	events, _ := json.Marshal(evs)
	for _, typ := range []string{"access_request.created", "access_request.approved"} {
		if !bytes.Contains(events, []byte(`"`+typ+`"`)) {
			t.Errorf("no event %s", typ)
		}
	}
	for where, s := range map[string]string{"tool results": a.seen.String(), "stderr": a.stderr.String(), "events": string(events)} {
		if strings.Contains(s, joinKey) || strings.Contains(s, tok.Token) {
			t.Errorf("the %s have a secret:\n%s", where, s)
		}
	}
}

// startControl9 runs the real `relnet control` on dir's SQLite database
// until stop.
func startControl9(t *testing.T, bin, dir string) (url string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	cmd := exec.Command(bin, "control", "-listen", addr, "-stun-listen", "",
		"-db", filepath.Join(dir, "relnet.db"), "-secret-key-file", filepath.Join(dir, "relnet.key"))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop = sync.OnceFunc(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		kill := time.AfterFunc(20*time.Second, func() { _ = cmd.Process.Kill() })
		_ = cmd.Wait()
		kill.Stop()
	})
	t.Cleanup(stop)
	url = "http://" + addr
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if resp, err := http.Get(url + "/healthz"); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return url, stop
			}
		}
	}
	stop()
	t.Fatalf("relnet control did not start:\n%s", out.String())
	return "", nil
}

// TestControlBackupRestore: relnet control backup of a running server, restore
// and start: machines, tokens and access requests are as they were, an
// approved request can still be claimed and a pending one decided.
func TestControlBackupRestore(t *testing.T) {
	t.Parallel()
	ctx, bin, dir := context.Background(), needRelnetBin(t), t.TempDir()
	url, stop := startControl9(t, bin, dir)
	b, err := os.ReadFile(filepath.Join(dir, "relnet.admin-token"))
	if err != nil {
		t.Fatal(err)
	}
	adminToken := strings.TrimSpace(string(b))
	admin := &cc.Client{BaseURL: url, Token: adminToken}
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	_, err = admin.CreateNetwork(ctx, "lab")
	must("network", err)
	key, err := admin.CreateAuthKey(ctx, "lab", cc.AuthKeyCreate{Reusable: true})
	must("auth key", err)
	db, err := (&cc.Client{BaseURL: url, Token: key.Key}).Register(ctx, cc.RegisterRequest{PublicKey: randomKey(), Name: "db"})
	must("register", err)
	tok, err := admin.CreateAPIToken(ctx, cc.APITokenCreate{Network: "lab", Subject: "agent:helper"})
	must("agent token", err)
	helper := &cc.Client{BaseURL: url, Token: tok.Token}
	ask := cc.AccessRequestCreate{Target: "node:db", Ports: []int{5432}, Reason: "x"}
	approved, err := helper.CreateAccessRequest(ctx, ask)
	must("request", err)
	_, err = admin.ApproveAccessRequest(ctx, "lab", approved.ID, cc.AccessRequestApprove{})
	must("approve", err)
	pending, err := helper.CreateAccessRequest(ctx, ask)
	must("request", err)

	pass := filepath.Join(t.TempDir(), "pass")
	must("passphrase", os.WriteFile(pass, []byte("a passphrase\n"), 0o600))
	file := filepath.Join(t.TempDir(), "relnet.backup")
	run := func(args ...string) (string, error) {
		out, err := exec.Command(bin, append([]string{"control"}, args...)...).CombinedOutput()
		return string(out), err
	}
	dbFlags := []string{"-db", filepath.Join(dir, "relnet.db"), "-passphrase-file", pass}
	if out, err := run(append([]string{"backup", "-o", file}, dbFlags...)...); err != nil {
		t.Fatalf("backup: %v\n%s", err, out)
	}

	// What happens after the backup is lost.
	_, err = helper.ClaimAccessRequest(ctx, approved.ID)
	must("claim", err)
	must("cancel", helper.CancelMyAccessRequest(ctx, pending.ID))
	must("remove db", admin.DeleteNode(ctx, "lab", "db"))
	restore := append([]string{"restore", file}, dbFlags...)
	if out, err := run(restore...); err == nil {
		t.Fatalf("restored under a running control:\n%s", out)
	}
	stop()
	if out, err := run(restore...); err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}

	url, _ = startControl9(t, bin, dir)
	admin.BaseURL, helper.BaseURL = url, url
	nm, err := (&cc.Client{BaseURL: url, Token: db.NodeKey}).NetMap(ctx, -1, 0)
	if err != nil || nm.Self.Name != "db" {
		t.Fatalf("db's key after the restore: %+v %v", nm, err)
	}
	claim, err := helper.ClaimAccessRequest(ctx, approved.ID)
	must("claim after the restore", err)
	_, err = (&cc.Client{BaseURL: url, Token: claim.JoinKey}).Register(ctx, cc.RegisterRequest{PublicKey: randomKey()})
	must("join after the restore", err)
	got, err := admin.ApproveAccessRequest(ctx, "lab", pending.ID, cc.AccessRequestApprove{})
	if err != nil || got.Status != cc.RequestApproved {
		t.Fatalf("approve after the restore: %+v %v", got, err)
	}
}
