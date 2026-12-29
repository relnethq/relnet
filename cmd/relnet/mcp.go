package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"relnet/internal/agent"
	"relnet/internal/buildinfo"
	cc "relnet/internal/controlclient"
)

// relnet mcp: a Model Context Protocol server over stdin and stdout,
// for AI agents. With an agent token it asks for access and says what came
// of it; a person, or auto_approvers.access, decides. The join key of an
// approved request goes to a file: it is in no result and no log.

const mcpInstructions = `relnet is a private network of machines. You start with no access. ` +
	`List the machines, check whether you already reach one, and otherwise request temporary access with the fewest ports ` +
	`and the shortest time you need, and an honest reason: a person reads it. You cannot approve requests. ` +
	`Poll request_status no more than every 30 seconds or so; once approved it gives the command that joins the network.`

func runMCP(args []string) {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	api := fs.String("api", envOr("RELNET_API", "http://localhost:7070"), "control API URL (RELNET_API)")
	tokenFile := fs.String("token-file", "", "file holding the agent token, readable only by its owner (else RELNET_API_TOKEN)")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: relnet mcp [-api URL] [-token-file FILE]\n"+
			"A Model Context Protocol server on stdin and stdout: an AI agent asks for temporary access.\n"+
			"It takes an agent token (relnet token create -network NET -subject agent:<name>).\n")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		// Not echoed: it may be the token.
		fmt.Fprintln(os.Stderr, "relnet mcp: unexpected arguments; the token comes from RELNET_API_TOKEN or -token-file, never from an argument (other users can read argv)")
		os.Exit(2)
	}
	// Stdout is the protocol's alone: anything else that prints goes to stderr.
	stdout := os.Stdout
	os.Stdout = os.Stderr
	token, err := agentToken(*tokenFile, os.Getenv("RELNET_API_TOKEN"))
	if err != nil {
		fail(err)
	}
	m, err := newMCPServer(*api, token)
	if err != nil {
		fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("relnet mcp: serving %s on stdin and stdout", m.api)
	err = m.server().Run(ctx, &mcp.IOTransport{Reader: os.Stdin, Writer: stdout})
	m.mu.Lock() // a claim under way ends first: its key is given only once
	if err != nil && ctx.Err() == nil && !errors.Is(err, io.EOF) {
		log.Fatalf("relnet mcp: %v", err)
	}
}

// agentToken is the token in file, or else env. It takes only agent tokens:
// any other would give the agent an administrator's rights.
func agentToken(file, env string) (string, error) {
	token := env
	if file != "" {
		fi, err := os.Stat(file)
		if err != nil {
			return "", err
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("%s is not a regular file", file)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("%s: others can read this token; chmod 600 it", file)
		}
		b, err := readCapped(file, 4<<10)
		if err != nil {
			return "", err
		}
		token = string(b)
	}
	switch token = strings.TrimSpace(token); {
	case token == "":
		return "", errors.New("no agent token: set RELNET_API_TOKEN or pass -token-file FILE")
	case !strings.HasPrefix(token, "rlg_"):
		return "", errors.New("not an agent token (rlg_...): create one with relnet token create -network NET -subject agent:<name>")
	}
	return token, nil
}

type mcpServer struct {
	c        *cc.Client
	api      string // the control URL, for relnet up
	insecure bool   // relnet up needs -insecure for it

	mu sync.Mutex // one claim at a time
	// claimKeys has the Idempotency-Key of each claim tried: a retry gets
	// the key a lost answer carried.
	claimKeys map[string]string
}

func newMCPServer(api, token string) (*mcpServer, error) {
	api = strings.TrimSuffix(api, "/")
	if err := agent.CheckControlURL(api, true); err != nil {
		return nil, err
	}
	return &mcpServer{
		c:         &cc.Client{BaseURL: api, Token: token, HTTP: &http.Client{Timeout: 30 * time.Second}},
		api:       api,
		insecure:  agent.CheckControlURL(api, false) != nil,
		claimKeys: map[string]string{},
	}, nil
}

func (m *mcpServer) server() *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "relnet", Version: buildinfo.Version()}, &mcp.ServerOptions{
		Instructions: mcpInstructions,
		Capabilities: &mcp.ServerCapabilities{}, // without the default, logging to the client
	})
	readOnly := &mcp.ToolAnnotations{ReadOnlyHint: true}
	additive := func() *mcp.ToolAnnotations { return &mcp.ToolAnnotations{DestructiveHint: new(bool)} }
	mcp.AddTool(s, &mcp.Tool{Name: "list_machines", Annotations: readOnly,
		Description: "List the machines of the network that access can be requested for, with their tags."}, tool(m.listMachines))
	mcp.AddTool(s, &mcp.Tool{Name: "check_access", Annotations: readOnly,
		Description: "Check whether you may reach a machine on a port right now, and why."}, tool(m.checkAccess))
	mcp.AddTool(s, &mcp.Tool{Name: "request_access", Annotations: additive(),
		Description: "Request temporary access to some ports of a machine or tag. A person approves or denies it, unless the network's policy approves it at once. Follow it with request_status."}, tool(m.requestAccess))
	mcp.AddTool(s, &mcp.Tool{Name: "request_status", Annotations: additive(),
		Description: "Say what came of an access request. Once it is approved, save its join key in a file only this user can read and return the file's path and the command that joins the network with it. The key itself is never shown."}, tool(m.requestStatus))
	mcp.AddTool(s, &mcp.Tool{Name: "cancel_request",
		Description: "Cancel an access request nobody has decided yet."}, tool(m.cancelRequest))
	return s
}

// tool is f as the SDK takes it: the result goes out as structured content
// and as JSON text, an error as a result the model can read.
func tool[In, Out any](f func(context.Context, In) (Out, error)) mcp.ToolHandlerFor[In, Out] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		out, err := f(ctx, in)
		return nil, out, mcpError(err)
	}
}

// mcpError leaves out the body of an answer that is not the API's (a
// proxy's page).
func mcpError(err error) error {
	var e *cc.Error
	if errors.As(err, &e) && e.Code == "http_error" {
		return fmt.Errorf("the control server answered HTTP %d", e.Status)
	}
	return err
}

type mcpMachines struct {
	Network  string       `json:"network"`
	Machines []mcpMachine `json:"machines"`
}

type mcpMachine struct {
	Target string   `json:"target" jsonschema:"what to pass as target"`
	Tags   []string `json:"tags" jsonschema:"each one is a target too: every machine that carries it"`
}

func (m *mcpServer) listMachines(ctx context.Context, _ struct{}) (mcpMachines, error) {
	t, err := m.c.GetMyTargets(ctx, "")
	if err != nil {
		return mcpMachines{}, err
	}
	out := mcpMachines{Network: t.Network.Name, Machines: []mcpMachine{}}
	for _, n := range t.Machines {
		out.Machines = append(out.Machines, mcpMachine{Target: "node:" + n.Name, Tags: nonNil(n.Tags)})
	}
	return out, nil
}

type mcpCheckIn struct {
	Target string `json:"target" jsonschema:"node:<name>, or host:<name> for a host of the network's policy"`
	Port   int    `json:"port" jsonschema:"TCP or UDP port"`
}

type mcpCheck struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

func (m *mcpServer) checkAccess(ctx context.Context, in mcpCheckIn) (mcpCheck, error) {
	r, err := m.c.CheckMyAccess(ctx, cc.MyAccessCheck{Target: in.Target, Port: in.Port})
	if err != nil {
		return mcpCheck{}, err
	}
	return mcpCheck{Allowed: r.Allowed, Reason: r.Reason}, nil
}

type mcpRequestIn struct {
	Target string `json:"target" jsonschema:"node:<name>, tag:<tag>, host:<name> or cidr:<prefix>"`
	Ports  []int  `json:"ports" jsonschema:"the ports needed, TCP and UDP"`
	TTL    string `json:"ttl,omitempty" jsonschema:"how long, counted from the approval, e.g. 30m or 2h (default 1h)"`
	Reason string `json:"reason" jsonschema:"why, for the person who decides (at most 200 characters)"`
}

type mcpIDIn struct {
	ID string `json:"id" jsonschema:"the request's id, from request_access"`
}

// mcpRequest is a request as the agent sees it.
type mcpRequest struct {
	ID             string     `json:"id"`
	Status         string     `json:"status" jsonschema:"pending, approved, denied, cancelled or expired"`
	Target         string     `json:"target"`
	Ports          []int      `json:"ports" jsonschema:"the ports given once approved, until then the ones asked for"`
	DecisionReason string     `json:"decision_reason,omitempty"`
	AccessStatus   string     `json:"access_status,omitempty" jsonschema:"active, expired or revoked, once approved"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty" jsonschema:"when the access ends, or a pending request lapses"`
	KeyFile        string     `json:"key_file,omitempty" jsonschema:"file with the single-use join key"`
	JoinCommand    string     `json:"join_command,omitempty" jsonschema:"joins the network; needs root and runs in the foreground"`
	Next           string     `json:"next,omitempty"`
}

func requestView(r *cc.AccessRequest) mcpRequest {
	v := mcpRequest{ID: r.ID, Status: r.Status, Target: r.Target, Ports: append([]int{}, r.Ports...), DecisionReason: r.DecisionReason}
	switch {
	case r.Status == cc.RequestPending:
		v.ExpiresAt = &r.ExpiresAt
		v.Next = "Nobody has decided yet: call request_status again later."
	case r.Access != nil:
		v.Ports, v.AccessStatus, v.ExpiresAt = append([]int{}, r.Access.Ports...), r.Access.Status, &r.Access.ExpiresAt
	}
	return v
}

func (m *mcpServer) requestAccess(ctx context.Context, in mcpRequestIn) (mcpRequest, error) {
	r, err := m.c.CreateAccessRequest(ctx, cc.AccessRequestCreate{Target: in.Target, Ports: in.Ports, TTL: in.TTL, Reason: in.Reason})
	if err != nil {
		return mcpRequest{}, err
	}
	log.Printf("relnet mcp: request %s: %s", r.ID, r.Status)
	v := requestView(r)
	if r.Status == cc.RequestApproved {
		v.Next = "Approved: call request_status for the command that joins the network."
	}
	return v, nil
}

func (m *mcpServer) cancelRequest(ctx context.Context, in mcpIDIn) (mcpRequest, error) {
	if err := checkRequestID(in.ID); err != nil {
		return mcpRequest{}, err
	}
	if err := m.c.CancelMyAccessRequest(ctx, in.ID); err != nil {
		return mcpRequest{}, err
	}
	r, err := m.c.GetMyAccessRequest(ctx, in.ID)
	if err != nil {
		return mcpRequest{}, err
	}
	return requestView(r), nil
}

func (m *mcpServer) requestStatus(ctx context.Context, in mcpIDIn) (mcpRequest, error) {
	if err := checkRequestID(in.ID); err != nil {
		return mcpRequest{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r, err := m.c.GetMyAccessRequest(ctx, in.ID)
	if err != nil {
		return mcpRequest{}, err
	}
	v := requestView(r)
	if r.Status != cc.RequestApproved {
		return v, nil
	}
	if v.AccessStatus != "active" {
		v.Next = "The access is over: request it again if you still need it."
		return v, nil
	}
	path, err := joinKeyPath(in.ID)
	if err != nil {
		return mcpRequest{}, err
	}
	if r.ClaimedAt == nil {
		if err := m.claim(ctx, in.ID, path); err != nil {
			return mcpRequest{}, fmt.Errorf("approved, but its join key could not be saved: %w", err)
		}
		log.Printf("relnet mcp: request %s: join key saved in %s", in.ID, path)
	} else if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		v.Next = "Its join key was already handed out and is not in " + path + ": request access again."
		return v, nil
	}
	v.KeyFile, v.JoinCommand = path, m.joinCommand(path)
	v.Next = "Run join_command to join the network. The key works once; do not print the file."
	return v, nil
}

// requestIDRe keeps a request's ID a plain file name: it comes from a model.
var requestIDRe = regexp.MustCompile(`^areq_[A-Za-z0-9]{1,64}$`)

func checkRequestID(id string) error {
	if !requestIDRe.MatchString(id) {
		return errors.New("id must be a request's id, areq_...")
	}
	return nil
}

func joinKeyPath(id string) (string, error) {
	d, err := configDir()
	if err != nil {
		return "", fmt.Errorf("no user config directory: %w", err)
	}
	return filepath.Join(d, "relnet", "join-keys", id), nil
}

// claim gets the request's join key and saves it in path. The file comes
// first: the server gives the key once, so not before there is where to put
// it. O_EXCL takes no existing file and follows no symlink.
func (m *mcpServer) claim(ctx context.Context, id, path string) (err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists already and is not this request's key: remove it and try again", path)
	}
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	idem := m.claimKeys[id]
	if idem == "" {
		idem = rand.Text()
		m.claimKeys[id] = idem
	}
	var k cc.AccessRequestClaim
	// Not cut short when the client gives up on the call: see above.
	_, err = m.c.Do(context.WithoutCancel(ctx), "POST", "/v1/me/access-requests/"+url.PathEscape(id)+"/claim", nil, &k,
		http.Header{"Idempotency-Key": {idem}})
	if err != nil {
		return err
	}
	if k.JoinKey == "" {
		return errors.New("the control server sent no join key")
	}
	if _, err := io.WriteString(f, k.JoinKey+"\n"); err != nil {
		return err
	}
	return f.Sync()
}

// joinCommand is the relnet up that reads the key from path, with the
// backend the installer uses: it works behind NAT.
func (m *mcpServer) joinCommand(path string) string {
	cmd := "sudo relnet up -control " + shellQuote(m.api) + " -authkey-file " + shellQuote(path) + " -backend userspace"
	if m.insecure {
		cmd += " -insecure"
	}
	return cmd
}

// shellQuote makes s one word of a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
