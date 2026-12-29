package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cc "relnet/internal/controlclient"
)

// TestMCPProcess is not a test: the ones below run it as relnet mcp.
func TestMCPProcess(t *testing.T) {
	args, ok := os.LookupEnv("RELNET_TEST_MCP")
	if !ok {
		t.Skip("run by the other tests")
	}
	runMCP(strings.Fields(args))
	os.Exit(0) // before the test framework prints on stdout
}

func mcpCommand(home, args string, env ...string) *exec.Cmd {
	c := exec.Command(os.Args[0], "-test.run=^TestMCPProcess$")
	c.Env = append(os.Environ(), "RELNET_TEST_MCP="+args, "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, "conf ig"), "RELNET_API_TOKEN=")
	c.Env = append(c.Env, env...)
	return c
}

// mcpProc is a relnet mcp and everything it wrote.
type mcpProc struct {
	t              *testing.T
	cmd            *exec.Cmd
	in             io.WriteCloser
	lines          chan string
	stdout, stderr bytes.Buffer
	id             int
}

func startMCP(t *testing.T, home, args string, env ...string) *mcpProc {
	t.Helper()
	p := &mcpProc{t: t, cmd: mcpCommand(home, args, env...), lines: make(chan string, 100)}
	p.cmd.Stderr = &p.stderr
	var err error
	if p.in, err = p.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	out, err := p.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.cmd.Process.Kill() })
	go func() {
		defer close(p.lines)
		for sc := bufio.NewScanner(out); sc.Scan(); {
			p.lines <- sc.Text()
		}
	}()
	return p
}

func (p *mcpProc) send(msg string) {
	p.t.Helper()
	if _, err := io.WriteString(p.in, msg+"\n"); err != nil {
		p.t.Fatal(err)
	}
}

type rpcReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// call sends a request and returns its answer, the next line of stdout.
func (p *mcpProc) call(method, params string) rpcReply {
	p.t.Helper()
	p.id++
	p.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`, p.id, method, params))
	select {
	case line, ok := <-p.lines:
		if !ok {
			p.t.Fatalf("%s: relnet mcp ended\n%s", method, p.stderr.String())
		}
		p.stdout.WriteString(line + "\n")
		var r rpcReply
		if err := json.Unmarshal([]byte(line), &r); err != nil || r.JSONRPC != "2.0" || r.ID != p.id {
			p.t.Fatalf("%s: stdout has %q (%v)", method, line, err)
		}
		return r
	case <-time.After(30 * time.Second):
		p.t.Fatalf("%s: no answer", method)
	}
	panic("unreachable")
}

func (p *mcpProc) initialize() {
	p.t.Helper()
	r := p.call("initialize", `{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}`)
	if r.Error != nil || !strings.Contains(string(r.Result), `"2025-11-25"`) || !strings.Contains(string(r.Result), `"name":"relnet"`) {
		p.t.Fatalf("initialize: %s %v", r.Result, r.Error)
	}
	p.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
}

// tool calls a tool: its structured result, or the text of its error.
func (p *mcpProc) tool(name, args string, out any) string {
	p.t.Helper()
	r := p.call("tools/call", fmt.Sprintf(`{"name":%q,"arguments":%s}`, name, args))
	if r.Error != nil {
		return r.Error.Message
	}
	var res struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured json.RawMessage `json:"structuredContent"`
		IsError    bool            `json:"isError"`
	}
	if err := json.Unmarshal(r.Result, &res); err != nil || len(res.Content) != 1 {
		p.t.Fatalf("%s: %v %s", name, err, r.Result)
	}
	if res.IsError {
		return res.Content[0].Text
	}
	if out != nil {
		if err := json.Unmarshal(res.Structured, out); err != nil {
			p.t.Fatalf("%s: %v %s", name, err, r.Result)
		}
	}
	return ""
}

// end closes stdin; the process exits 0 and wrote nothing it should not.
func (p *mcpProc) end() {
	p.t.Helper()
	p.in.Close()
	for line := range p.lines {
		p.t.Errorf("stdout has %q after the last answer", line)
	}
	if err := p.cmd.Wait(); err != nil {
		p.t.Errorf("exit: %v\n%s", err, p.stderr.String())
	}
	for what, s := range map[string]string{"stdout": p.stdout.String(), "stderr": p.stderr.String()} {
		if strings.Contains(s, fakeJoinKey) || strings.Contains(s, fakeAgentToken) {
			p.t.Errorf("%s has a secret:\n%s", what, s)
		}
	}
}

func TestMCP(t *testing.T) {
	f, home := newFakeRequests(t), t.TempDir()
	tokenFile := filepath.Join(home, "token")
	if err := os.WriteFile(tokenFile, []byte(fakeAgentToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := startMCP(t, home, "-api "+f.URL+"/ -token-file "+tokenFile)
	p.initialize()

	// No tool approves.
	var tools struct {
		Tools []struct {
			Name        string          `json:"name"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(p.call("tools/list", `{}`).Result, &tools); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, x := range tools.Tools {
		names = append(names, x.Name)
	}
	if got := strings.Join(names, " "); got != "cancel_request check_access list_machines request_access request_status" {
		t.Fatalf("tools: %s", got)
	}

	var ms mcpMachines
	if e := p.tool("list_machines", `{}`, &ms); e != "" || ms.Network != "lab" || len(ms.Machines) != 2 || ms.Machines[0].Target != "node:db" || ms.Machines[1].Tags == nil {
		t.Fatalf("list_machines: %q %+v", e, ms)
	}
	var ck mcpCheck
	if e := p.tool("check_access", `{"target":"node:db","port":5432}`, &ck); e != "" || ck.Allowed || ck.Reason != "no_grant" {
		t.Fatalf("check_access: %q %+v", e, ck)
	}

	// Errors are results the model reads, and the server goes on.
	for _, tc := range []struct{ tool, args, want string }{
		{"request_access", `{"target":"node:db","ports":[22],"reason":""}`, "validation_failed"},
		{"request_access", `{"target":"node:db","ports":[22]}`, "reason"}, // the schema's
		{"request_status", `{"id":"areq_none"}`, "not_found"},
		{"request_status", `{"id":"../../../etc/passwd"}`, "id must be"},
		{"request_status", `{"id":"areq_1/../x"}`, "id must be"},
		{"cancel_request", `{"id":"."}`, "id must be"},
		{"approve_request", `{"id":"areq_1"}`, "approve_request"},
	} {
		if e := p.tool(tc.tool, tc.args, nil); !strings.Contains(e, tc.want) {
			t.Errorf("%s %s: %q", tc.tool, tc.args, e)
		}
	}
	if r := p.call("no/such/method", `{}`); r.Error == nil || r.Error.Code != -32601 {
		t.Errorf("unknown method: %+v", r)
	}

	// Cancel, once.
	var r mcpRequest
	if e := p.tool("request_access", `{"target":"node:db","ports":[22],"reason":"x"}`, &r); e != "" || r.ID != "areq_1" || r.Status != cc.RequestPending {
		t.Fatalf("request_access: %q %+v", e, r)
	}
	if e := p.tool("cancel_request", `{"id":"areq_1"}`, &r); e != "" || r.Status != cc.RequestCancelled {
		t.Fatalf("cancel_request: %q %+v", e, r)
	}
	if e := p.tool("cancel_request", `{"id":"areq_1"}`, nil); !strings.Contains(e, "request_not_pending") {
		t.Fatalf("cancelled twice: %q", e)
	}

	// Pending, then approved with fewer ports. The answer of the claim is
	// lost once: no file stays behind, and the next call gets the key.
	r = mcpRequest{}
	p.tool("request_access", `{"target":"node:db","ports":[22,5432],"ttl":"2h","reason":"x"}`, &r)
	if e := p.tool("request_status", `{"id":"areq_2"}`, &r); e != "" || r.Status != cc.RequestPending || r.KeyFile != "" || len(f.claims) != 0 {
		t.Fatalf("pending: %q %+v", e, r)
	}
	f.with(func() { f.settle("areq_2", cc.RequestApproved, "user:a@example.com", []int{5432}); f.loseClaim = true })
	if e := p.tool("request_status", `{"id":"areq_2"}`, nil); !strings.Contains(e, "HTTP 502") {
		t.Fatalf("lost claim: %q", e)
	}
	r = mcpRequest{}
	if e := p.tool("request_status", `{"id":"areq_2"}`, &r); e != "" || r.AccessStatus != "active" || len(r.Ports) != 1 || r.KeyFile == "" {
		t.Fatalf("approved: %q %+v", e, r)
	}
	if want := "sudo relnet up -control '" + f.URL + "' -authkey-file '" + r.KeyFile + "' -backend userspace"; r.JoinCommand != want {
		t.Errorf("join command %q, want %q", r.JoinCommand, want)
	}
	if b, err := os.ReadFile(r.KeyFile); err != nil || string(b) != fakeJoinKey+"\n" || !strings.HasPrefix(r.KeyFile, home) {
		t.Errorf("key file %s: %q %v", r.KeyFile, b, err)
	}
	if fi, err := os.Stat(r.KeyFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("key file: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Dir(r.KeyFile)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("key directory: %v %v", fi, err)
	}
	keys := filepath.Dir(r.KeyFile)

	// Asked again: the same file, no second claim. Without the file, no key.
	again := mcpRequest{}
	if e := p.tool("request_status", `{"id":"areq_2"}`, &again); e != "" || again.KeyFile != r.KeyFile {
		t.Fatalf("again: %q %+v", e, again)
	}
	if err := os.Remove(r.KeyFile); err != nil {
		t.Fatal(err)
	}
	again = mcpRequest{}
	if e := p.tool("request_status", `{"id":"areq_2"}`, &again); e != "" || again.KeyFile != "" || !strings.Contains(again.Next, "already handed out") {
		t.Fatalf("key gone: %q %+v", e, again)
	}

	// Approved by the policy at once; a symlink where the key goes is not
	// followed, and nothing is claimed until there is room for the key.
	victim, link := filepath.Join(home, "victim"), filepath.Join(keys, "areq_3")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	r = mcpRequest{}
	if e := p.tool("request_access", `{"target":"node:auto","ports":[80],"reason":"x"}`, &r); e != "" || r.Status != cc.RequestApproved || r.KeyFile != "" {
		t.Fatalf("auto: %q %+v", e, r)
	}
	if e := p.tool("request_status", `{"id":"areq_3"}`, nil); !strings.Contains(e, "exists already") {
		t.Fatalf("symlink: %q", e)
	}
	if _, err := os.Lstat(victim); err == nil || f.claims["areq_3"] != "" {
		t.Fatal("the symlink was followed, or the key claimed")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if e := p.tool("request_status", `{"id":"areq_3"}`, &r); e != "" || r.KeyFile != link {
		t.Fatalf("after the symlink: %q %+v", e, r)
	}

	// A grant that is over gives nothing.
	f.with(func() { f.reqs["areq_3"].Access.Status = "revoked" })
	r = mcpRequest{}
	if e := p.tool("request_status", `{"id":"areq_3"}`, &r); e != "" || r.KeyFile != "" || r.AccessStatus != "revoked" {
		t.Fatalf("revoked: %q %+v", e, r)
	}
	p.end()
}

// The token from the environment, and a client of the protocol without a
// handshake (2026-07-28).
func TestMCPStateless(t *testing.T) {
	f := newFakeRequests(t)
	p := startMCP(t, t.TempDir(), "-api "+f.URL, "RELNET_API_TOKEN="+fakeAgentToken)
	const meta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"t","version":"1"}}`
	if r := p.call("server/discover", `{`+meta+`}`); r.Error != nil || !strings.Contains(string(r.Result), "2026-07-28") {
		t.Fatalf("discover: %s %+v", r.Result, r.Error)
	}
	if r := p.call("tools/call", `{"name":"list_machines","arguments":{},`+meta+`}`); r.Error != nil || !strings.Contains(string(r.Result), "node:db") {
		t.Fatalf("list_machines: %s %+v", r.Result, r.Error)
	}
	p.end()
}

func TestMCPToken(t *testing.T) {
	home := t.TempDir()
	open := filepath.Join(home, "open")
	if err := os.WriteFile(open, []byte(fakeAgentToken), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args, env string
		code      int
		want      string
	}{
		{"", "", 1, "no agent token"},
		{"", "rlt_administrator", 1, "not an agent token"},
		{"-token-file " + open, "", 1, "chmod 600"},
		{"-token-file " + home, "", 1, "not a regular file"},
		{fakeAgentToken, "", 2, "never from an argument"},
		{"-api ftp://x", fakeAgentToken, 1, "control URL"},
	} {
		var out, errb bytes.Buffer
		c := mcpCommand(home, tc.args, "RELNET_API_TOKEN="+tc.env)
		c.Stdout, c.Stderr = &out, &errb
		_ = c.Run()
		if c.ProcessState.ExitCode() != tc.code || out.Len() > 0 || !strings.Contains(errb.String(), tc.want) ||
			strings.Contains(errb.String(), fakeAgentToken) || strings.Contains(errb.String(), "rlt_administrator") {
			t.Errorf("%q: exit %d\nstdout %q\nstderr %q", tc.args, c.ProcessState.ExitCode(), out.String(), errb.String())
		}
	}
}

func TestMCPJoinCommand(t *testing.T) {
	m, err := newMCPServer("http://203.0.113.10:7070", fakeAgentToken)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := m.joinCommand("/a b/it's"), `sudo relnet up -control 'http://203.0.113.10:7070' -authkey-file '/a b/it'\''s' -backend userspace -insecure`; got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
}
