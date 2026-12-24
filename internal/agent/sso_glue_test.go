package agent

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	cc "relnet/internal/controlclient"
)

// Stream S (S3): relnet up -login and the reauthentication of a person's
// expired machine, against the stub control server.

func ssoProblem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"status":`+itoa(status)+`,"code":"`+code+`","detail":"`+code+`"}`)
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func ssoStarted(w http.ResponseWriter, id string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(cc.InteractiveStarted{ID: id, URL: "https://ctl.example/v1/auth/oidc/start?login=" + id,
		Code: "K7Q2XM", PollToken: "rlr_poll" + id, ExpiresAt: epoch.Add(10 * time.Minute)})
}

// ssoLogin installs the enrolment flow on s: poll answers 202 until
// approve is closed, then answer (nil = the registered node of s, owned
// by alice).
type ssoLogin struct {
	mu      sync.Mutex
	req     cc.InteractiveRegister
	approve chan struct{}
	answer  func(w http.ResponseWriter)
	polls   atomic.Int32
}

func installSSOLogin(s *stub) *ssoLogin {
	l := &ssoLogin{approve: make(chan struct{})}
	s.handle("POST /v1/register/interactive", func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		_ = json.NewDecoder(r.Body).Decode(&l.req)
		pub := l.req.PublicKey
		l.mu.Unlock()
		s.mu.Lock()
		s.pub = pub
		s.mu.Unlock()
		ssoStarted(w, "lgn_1")
	})
	s.handle("GET /v1/register/interactive/{id}", func(w http.ResponseWriter, r *http.Request) {
		l.polls.Add(1)
		if r.PathValue("id") != "lgn_1" || r.Header.Get("Authorization") != "Bearer rlr_polllgn_1" {
			ssoProblem(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		select {
		case <-l.approve:
		case <-time.After(20 * time.Millisecond):
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if l.answer != nil {
			l.answer(w)
			return
		}
		n := s.node()
		owner := "user:alice@x.com"
		n.Owner = &owner
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(cc.RegisterResponse{Node: n, NodeKey: "rln_sso"})
	})
	return l
}

func TestSSO_UpLogin(t *testing.T) {
	s := newStub(t)
	s.set(1)
	l := installSSOLogin(s)
	var shown atomic.Pointer[[2]string]
	n := newNode(t, Options{ControlURL: s.hs.URL, Login: true, Network: "lab", Tags: []string{"db"}, Name: "laptop"})
	n.start(fake.New(epoch), withOpenURL(func(u, code string) {
		shown.Store(&[2]string{u, code})
		close(l.approve)
	}))
	eventually(t, 5*time.Second, "running", func() bool {
		st, _, _ := ReadStatus(n.opts.StateDir)
		return st != nil && st.Phase == "running"
	})
	if sh := shown.Load(); sh == nil || sh[1] != "K7Q2XM" || !strings.Contains(sh[0], "login=lgn_1") {
		t.Fatalf("shown %v", sh)
	}
	st := n.state()
	if st.Owner != "user:alice@x.com" || st.NodeKey != "rln_sso" || st.NodeID != "node_self" || st.NextPrivateKey != "" {
		t.Fatalf("state %+v", st)
	}
	k, err := st.privateKey()
	if err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	req := l.req
	l.mu.Unlock()
	if req.Network != "lab" || !slices.Equal(req.Tags, []string{"db"}) || req.Name != "laptop" || req.Hostname == "" ||
		req.PublicKey != base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()) || req.ListenPort != DefaultListenPort {
		t.Fatalf("request %+v", req)
	}
	if got := s.lastAuth("POST /v1/register/interactive"); got != "" {
		t.Fatalf("register/interactive sent a credential %q", got)
	}
	eventually(t, 2*time.Second, "netmap with the node key", func() bool { return s.lastAuth("GET /v1/self/netmap") == "rln_sso" })
	if strings.Contains(n.logs.String(), "rlr_") || strings.Contains(n.logs.String(), "rln_sso") {
		t.Fatalf("a secret reached the log:\n%s", n.logs)
	}
}

func TestSSO_UpLoginPrintsWithoutOpenURL(t *testing.T) {
	s := newStub(t)
	s.set(1)
	l := installSSOLogin(s)
	close(l.approve)
	n := newNode(t, Options{ControlURL: s.hs.URL, Login: true, Network: "lab"}).start(fake.New(epoch))
	eventually(t, 5*time.Second, "running", func() bool { st, _, _ := ReadStatus(n.opts.StateDir); return st != nil && st.Phase == "running" })
	if logs := n.logs.String(); !strings.Contains(logs, "login=lgn_1") || !strings.Contains(logs, "K7Q2XM") {
		t.Fatalf("URL and code not printed:\n%s", logs)
	}
}

func TestSSO_UpLoginRefused(t *testing.T) {
	for _, tc := range []struct {
		status    int
		code, msg string
	}{
		{http.StatusForbidden, "not_member", "members"},
		{http.StatusForbidden, "tag_not_owned", "tag"},
		{http.StatusForbidden, "login_denied", "refused"},
		{http.StatusGone, "login_expired", "expired"},
		{http.StatusConflict, "user_email_conflict", "email"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			s := newStub(t)
			s.set(1)
			l := installSSOLogin(s)
			l.answer = func(w http.ResponseWriter) { ssoProblem(w, tc.status, tc.code) }
			close(l.approve)
			n := newNode(t, Options{ControlURL: s.hs.URL, Login: true, Network: "lab"}).start(fake.New(epoch))
			err := n.wait(5 * time.Second)
			if err == nil || !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("Run: %v", err)
			}
			if _, err := os.Stat(filepath.Join(n.opts.StateDir, "state.json")); !errors.Is(err, os.ErrNotExist) {
				if st, _ := LoadState(n.opts.StateDir); st != nil {
					t.Fatalf("state saved after a refused sign-in: %+v", st)
				}
			}
			select {
			case <-n.built:
				t.Fatal("dataplane built")
			default:
			}
		})
	}
}

func TestSSO_UpLoginNeedsNetwork(t *testing.T) {
	s := newStub(t)
	n := newNode(t, Options{ControlURL: s.hs.URL, Login: true}).start(fake.New(epoch))
	if err := n.wait(5 * time.Second); err == nil || !strings.Contains(err.Error(), "-network") {
		t.Fatalf("Run: %v", err)
	}
}

func TestSSO_UpLoginUsesKeyGen(t *testing.T) {
	s := newStub(t)
	s.set(1)
	l := installSSOLogin(s)
	close(l.approve)
	key, _ := ecdh.X25519().GenerateKey(nil)
	n := newNode(t, Options{ControlURL: s.hs.URL, Login: true, Network: "lab"}).
		start(fake.New(epoch), withKeyGen(func() (*ecdh.PrivateKey, error) { return key, nil }))
	eventually(t, 5*time.Second, "running", func() bool { st, _, _ := ReadStatus(n.opts.StateDir); return st != nil && st.Phase == "running" })
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.req.PublicKey != base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()) {
		t.Fatal("KeyGen not used")
	}
}

// ---- reauth ----

// expiring wraps the stub: while expired, the node's own calls answer 403
// key_expired.
type expiring struct {
	s       *stub
	expired atomic.Bool
	hs      *httptest.Server
}

func newExpiring(t *testing.T, s *stub) *expiring {
	x := &expiring{s: s}
	x.hs = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if x.expired.Load() && (r.URL.Path == "/v1/self" || r.URL.Path == "/v1/self/netmap") {
			ssoProblem(w, http.StatusForbidden, "key_expired")
			return
		}
		s.hs.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(x.hs.Close)
	return x
}

func TestSSO_ReauthWhenKeyExpires(t *testing.T) {
	s := newStub(t)
	s.set(1)
	x := newExpiring(t, s)
	// A person's machine: state with an owner (as relnet up -login leaves it).
	first := newNode(t, Options{ControlURL: x.hs.URL, AuthKey: "rla_x"}).start(fake.New(epoch))
	eventually(t, 2*time.Second, "registered", func() bool { st, _, _ := ReadStatus(first.opts.StateDir); return st != nil && st.Phase == "running" })
	if err := first.stop(); err != nil {
		t.Fatal(err)
	}
	st := first.state()
	st.Owner = "user:alice@x.com"
	if err := SaveState(first.opts.StateDir, st); err != nil {
		t.Fatal(err)
	}

	var reauths atomic.Int32
	approve := make(chan struct{})
	s.handle("POST /v1/self/reauth", func(w http.ResponseWriter, r *http.Request) {
		reauths.Add(1)
		ssoStarted(w, "lgn_r")
	})
	s.handle("GET /v1/register/interactive/{id}", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-approve:
		case <-time.After(20 * time.Millisecond):
			w.WriteHeader(http.StatusAccepted)
			return
		}
		x.expired.Store(false)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.node())
	})
	var shown atomic.Int32
	n := newNode(t, Options{ControlURL: x.hs.URL, StateDir: first.opts.StateDir}).start(fake.New(epoch), withOpenURL(func(u, code string) {
		if shown.Add(1) == 1 && code == "K7Q2XM" {
			close(approve)
		}
	}))
	eventually(t, 2*time.Second, "running", func() bool { st, _, _ := ReadStatus(n.opts.StateDir); return st != nil && st.Phase == "running" })
	x.expired.Store(true)
	s.set(2) // the next netmap poll meets the expiry
	eventually(t, 5*time.Second, "signed in again", func() bool { return strings.Contains(n.logs.String(), "signed in again") })
	if got := s.lastAuth("POST /v1/self/reauth"); got != st.NodeKey {
		t.Fatalf("reauth signed with %q", got)
	}
	if reauths.Load() != 1 || shown.Load() != 1 {
		t.Fatalf("%d reauths, %d shown", reauths.Load(), shown.Load())
	}
	// Same key and node: nothing deleted or replaced, and it keeps polling.
	if after := n.state(); after.NodeKey != st.NodeKey || after.PrivateKey != st.PrivateKey || after.NodeID != st.NodeID {
		t.Fatalf("state changed: %+v", after)
	}
	s.set(3)
	eventually(t, 5*time.Second, "next map", func() bool {
		stt, _, _ := ReadStatus(n.opts.StateDir)
		return stt != nil && stt.Version == 3
	})
}

// reauthAgent is an agent with just what reauth uses.
func reauthAgent(t *testing.T, h http.Handler) (*agent, *fake.Clock, *logBuf) {
	hs := httptest.NewServer(h)
	t.Cleanup(hs.Close)
	clk := fake.New(epoch)
	logs := &logBuf{}
	return &agent{client: &cc.Client{BaseURL: hs.URL, Token: "rln_old"}, clk: clk, logf: logs.logf}, clk, logs
}

func TestSSO_ReauthGivesUpOnlyWhenItCannot(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
	}{{http.StatusForbidden, "forbidden"}, {http.StatusNotFound, "oidc_disabled"}, {http.StatusUnauthorized, "unauthorized"}} {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /v1/self", func(w http.ResponseWriter, r *http.Request) { ssoProblem(w, http.StatusForbidden, "key_expired") })
		mux.HandleFunc("POST /v1/self/reauth", func(w http.ResponseWriter, r *http.Request) { ssoProblem(w, tc.status, tc.code) })
		a, _, _ := reauthAgent(t, mux)
		if err := a.reauth(context.Background()); err == nil || !strings.Contains(err.Error(), tc.code) {
			t.Errorf("%s: %v", tc.code, err)
		}
	}
}

func TestSSO_ReauthStartsAgain(t *testing.T) {
	var flows atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/self", func(w http.ResponseWriter, r *http.Request) { ssoProblem(w, http.StatusForbidden, "key_expired") })
	mux.HandleFunc("POST /v1/self/reauth", func(w http.ResponseWriter, r *http.Request) {
		ssoStarted(w, "lgn_"+itoa(int(flows.Add(1))))
	})
	mux.HandleFunc("GET /v1/register/interactive/{id}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("id") {
		case "lgn_1":
			ssoProblem(w, http.StatusGone, "login_expired") // nobody confirmed: a new one at once
		case "lgn_2":
			ssoProblem(w, http.StatusForbidden, "login_denied") // refused: a new one later
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(cc.Node{Peer: cc.Peer{ID: "node_self"}})
		}
	})
	a, clk, logs := reauthAgent(t, mux)
	done := make(chan error, 1)
	go func() { done <- a.reauth(context.Background()) }()
	eventually(t, 5*time.Second, "second flow refused", func() bool { return strings.Contains(logs.String(), "refused") })
	if flows.Load() != 2 {
		t.Fatalf("%d flows", flows.Load())
	}
	select {
	case err := <-done:
		t.Fatalf("returned before the wait: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	clk.Advance(keyExpiredMinWait + time.Minute)
	select {
	case err := <-done:
		if err != nil || flows.Load() != 3 {
			t.Fatalf("reauth: %v after %d flows", err, flows.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("still waiting:\n%s", logs)
	}
}

func TestSSO_ReauthOncePerAgent(t *testing.T) {
	var flows atomic.Int32
	var renewed atomic.Bool
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/self", func(w http.ResponseWriter, r *http.Request) {
		if !renewed.Load() {
			ssoProblem(w, http.StatusForbidden, "key_expired")
			return
		}
		_ = json.NewEncoder(w).Encode(cc.Node{Peer: cc.Peer{ID: "node_self"}})
	})
	mux.HandleFunc("POST /v1/self/reauth", func(w http.ResponseWriter, r *http.Request) {
		ssoStarted(w, "lgn_"+itoa(int(flows.Add(1))))
	})
	mux.HandleFunc("GET /v1/register/interactive/{id}", func(w http.ResponseWriter, r *http.Request) {
		<-release
		renewed.Store(true)
		_ = json.NewEncoder(w).Encode(cc.Node{Peer: cc.Peer{ID: "node_self"}})
	})
	a, _, _ := reauthAgent(t, mux)
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for range 3 {
		wg.Go(func() { errs <- a.reauth(context.Background()) })
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if flows.Load() != 1 {
		t.Fatalf("%d sign-ins for one expiry", flows.Load())
	}
}
