package control_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"relnet/internal/clock/fake"
	"relnet/internal/control"
	cc "relnet/internal/controlclient"
	"relnet/internal/pgdb/pgdbtest"
	"relnet/internal/relay"
)

// Shared test helpers (M2 F0; only the integrator edits this file).

var testEpoch = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

type env struct {
	t     *testing.T
	srv   *control.Server
	db    *sql.DB
	url   string
	clock *fake.Clock
	admin *cc.Client
}

// allowPrivateWebhooks turns off the webhook SSRF guard (on by default),
// for tests whose webhooks point at httptest servers on 127.0.0.1 or at
// names that do not resolve.
func allowPrivateWebhooks(c *control.Config) { c.WebhookAllowPrivate = true }

// newEnv starts a control server on a fresh database with a fake clock.
// opts adjust the Config before control.New (e.g. TrustedProxies,
// SecretKey, WebhookClient, WebhookAllowPrivate).
func newEnv(t *testing.T, opts ...func(*control.Config)) *env {
	t.Helper()
	db, err := control.OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "control.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := fake.New(testEpoch)
	cfg := control.Config{DB: db, Clock: clk, Logger: testLogger(t)}
	for _, o := range opts {
		o(&cfg)
	}
	srv := control.New(cfg)
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	token, err := srv.Bootstrap(context.Background())
	if err != nil || token == "" {
		t.Fatalf("bootstrap: %q %v", token, err)
	}
	return &env{t: t, srv: srv, db: db, url: hs.URL, clock: clk, admin: &cc.Client{BaseURL: hs.URL, Token: token}}
}

func (e *env) client(token string) *cc.Client { return &cc.Client{BaseURL: e.url, Token: token} }

func (e *env) sweep() {
	if err := e.srv.Sweep(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

// storedEvent is a row of the events table.
type storedEvent struct {
	Seq       int64
	ID        string
	NetworkID *string
	Type      string
	Data      map[string]any
	Raw       string
}

// events returns the outbox rows after seq `after`, oldest first.
func (e *env) events(after int64) []storedEvent {
	e.t.Helper()
	rows, err := e.db.Query(`SELECT seq, id, network_id, type, data FROM events WHERE seq > ? ORDER BY seq`, after)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []storedEvent
	for rows.Next() {
		var ev storedEvent
		var net sql.NullString
		if err := rows.Scan(&ev.Seq, &ev.ID, &net, &ev.Type, &ev.Raw); err != nil {
			e.t.Fatal(err)
		}
		if net.Valid {
			ev.NetworkID = &net.String
		}
		if err := json.Unmarshal([]byte(ev.Raw), &ev.Data); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

// lastSeq is the seq of the newest event (0 if none).
func (e *env) lastSeq() int64 {
	var seq sql.NullInt64
	if err := e.db.QueryRow(`SELECT max(seq) FROM events`).Scan(&seq); err != nil {
		e.t.Fatal(err)
	}
	return seq.Int64
}

func wgKey(t *testing.T) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func peerNames(m *cc.NetMap) []string {
	var out []string
	for _, p := range m.Peers {
		out = append(out, p.Name)
	}
	return out
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ae *cc.Error
	if !errors.As(err, &ae) || ae.Code != code {
		t.Fatalf("want error %s, got %v", code, err)
	}
}

// ---- M3 helpers (F0; streams A and C use them, never duplicate them) ----

// withRelay enables the relay (newEnv option).
func withRelay(cfg *control.Config) { cfg.Relay.Enabled = true }

// run starts the server's background work (Run: sweeper, webhooks, STUN,
// relay) until the test ends. Sweeps use the fake clock's time but tick on
// real time.
func (e *env) run() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.srv.Run(ctx, 50*time.Millisecond)
	}()
	e.t.Cleanup(func() {
		cancel()
		<-done
	})
}

// mustKey decodes a base64 32-byte key (WireGuard or probe).
func mustKey(t *testing.T, b64 string) [32]byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 32 {
		t.Fatalf("bad key %q: %v", b64, err)
	}
	return [32]byte(b)
}

// probeNode is a node registered with a probe key.
type probeNode struct {
	*cc.RegisterResponse
	WG    [32]byte // WireGuard public key
	Probe string   // probe public key, base64
}

// registerWithProbe registers name with authKey, publishing a random probe
// key at registration.
func (e *env) registerWithProbe(authKey, name string) probeNode {
	e.t.Helper()
	wg, probe := wgKey(e.t), wgKey(e.t)
	r := must[*cc.RegisterResponse](e.t)(e.client(authKey).Register(context.Background(),
		cc.RegisterRequest{PublicKey: wg, Name: name, ProbeKey: probe}))
	return probeNode{RegisterResponse: r, WG: mustKey(e.t, wg), Probe: probe}
}

// dialRelay opens nodeKey's relay connection to this server; it is closed
// at the end of the test.
func (e *env) dialRelay(nodeKey string) (relay.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := relay.Dial(ctx, &http.Client{}, e.url+"/v1/relay", nodeKey)
	if err == nil {
		e.t.Cleanup(func() { c.Close() })
	}
	return c, err
}

// relayRecv waits up to d for a packet on c; ok is false on timeout, err
// set if the connection failed (closed).
func relayRecv(c relay.Conn, d time.Duration) (src [32]byte, pkt []byte, ok bool, err error) {
	type res struct {
		src [32]byte
		pkt []byte
		err error
	}
	ch := make(chan res, 1)
	go func() { s, p, err := c.Recv(); ch <- res{s, p, err} }()
	select {
	case r := <-ch:
		return r.src, r.pkt, r.err == nil, r.err
	case <-time.After(d):
		return src, nil, false, nil
	}
}

// testLogger discards the server's log unless RELNET_TEST_LOG is set (then
// it goes to t.Log, e.g. to see the cause of a 500).
func testLogger(t *testing.T) *log.Logger {
	if os.Getenv("RELNET_TEST_LOG") == "" {
		return log.New(io.Discard, "", 0)
	}
	return log.New(tlogWriter{t}, "", 0)
}

type tlogWriter struct{ t *testing.T }

func (w tlogWriter) Write(b []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(b), "\n"))
	return len(b), nil
}
