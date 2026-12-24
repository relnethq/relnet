package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"

	"relnet/internal/pgdb/pgdbtest"
)

// Internal tests of stream D's building blocks: address classification,
// the dial-time SSRF guard, the secret box and the signature.

func TestPublicAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"1.1.1.1": true, "8.8.8.8": true, "2606:4700::1111": true, "100.63.255.255": true,
		"127.0.0.1": false, "10.0.0.1": false, "172.16.5.4": false, "192.168.0.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "100.127.255.254": false, "0.0.0.0": false,
		"0.1.2.3": false, "224.0.0.1": false, "255.255.255.255": false, "198.18.0.1": false,
		"::1": false, "::": false, "fe80::1": false, "fc00::1": false, "fd12::1": false, "ff02::1": false,
		"::ffff:127.0.0.1": false, "::ffff:8.8.8.8": true, "2001:db8::1": false,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("publicAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}

func newTestServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	db, err := OpenDB(pgdbtest.Or(t, filepath.Join(t.TempDir(), "c.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cfg.DB = db
	cfg.Logger = log.New(io.Discard, "", 0)
	return New(cfg)
}

// A host name that resolved to a public address when the URL was validated
// and to loopback when delivering (DNS rebinding) is refused at dial time:
// the guard checks the address actually connected to.
func TestSSRFDialGuardBlocksRebind(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer target.Close()
	port := netip.MustParseAddrPort(target.Listener.Addr().String()).Port()

	s := newTestServer(t, Config{})
	var answer atomic.Value
	answer.Store(netip.MustParseAddr("8.8.8.8"))
	s.wh.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{answer.Load().(netip.Addr)}, nil
	}
	u := fmt.Sprintf("http://rebind.example:%d/hook", port)
	if err := s.validateWebhookURL(context.Background(), u); err != nil {
		t.Fatalf("validation with a public answer: %v", err)
	}
	answer.Store(netip.MustParseAddr("127.0.0.1")) // rebind
	_, err := s.wh.client.Post(u, "application/json", bytes.NewReader([]byte(`{}`)))
	if !errors.Is(err, errForbiddenDest) {
		t.Fatalf("delivery after rebind: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("request reached the loopback target")
	}
	if err := s.validateWebhookURL(context.Background(), u); err == nil {
		t.Fatal("validation accepts a loopback answer")
	}

	// Without the guard the same loopback target is reachable (-webhook-allow-private).
	open := newTestServer(t, Config{WebhookAllowPrivate: true})
	resp, err := open.wh.client.Post(target.URL, "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if hits.Load() != 1 {
		t.Fatal("unguarded client did not reach the target")
	}
}

func TestSecretBox(t *testing.T) {
	b, err := newSecretBox(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed := b.seal([]byte("whsec_abc"), []byte("wh_1"))
	if bytes.Contains(sealed, []byte("whsec_abc")) || sealed[0] != sealedV1 {
		t.Fatalf("sealed: %x", sealed)
	}
	if again := b.seal([]byte("whsec_abc"), []byte("wh_1")); bytes.Equal(again, sealed) {
		t.Fatal("nonce reused")
	}
	if p, err := b.open(sealed, []byte("wh_1")); err != nil || string(p) != "whsec_abc" {
		t.Fatalf("open: %q %v", p, err)
	}
	if _, err := b.open(sealed, []byte("wh_2")); err == nil {
		t.Fatal("opened with another row's additional data")
	}
	other, _ := newSecretBox(bytes.Repeat([]byte{2}, 32))
	if _, err := other.open(sealed, []byte("wh_1")); err == nil {
		t.Fatal("opened with another key")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := b.open(sealed, []byte("wh_1")); err == nil {
		t.Fatal("opened tampered data")
	}
	if _, err := newSecretBox(make([]byte, 16)); err == nil {
		t.Fatal("accepted a 16-byte key")
	}
}

// The server's signer reproduces the Standard Webhooks spec vector.
func TestSignWebhookSpecVector(t *testing.T) {
	sig, err := signWebhook("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330, []byte(`{"test": 2432232314}`))
	if err != nil || sig != "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=" {
		t.Fatalf("signature %q %v", sig, err)
	}
}

func TestWebhookBackoffSchedule(t *testing.T) {
	want := []string{"5s", "30s", "2m0s", "10m0s", "30m0s", "1h0m0s", "1h0m0s"}
	for i, w := range want {
		if got := webhookBackoff(i + 1).String(); got != w {
			t.Errorf("retry %d: %s, want %s", i+1, got, w)
		}
	}
}
