package relaymesh

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"relnet/internal/clock"
)

// Cluster authentication of a link (PROTOCOL-M6 §2.2):
//
//	K   = HMAC-SHA256(SecretKey, "relnet cluster v1")
//	mac = base64url(HMAC-SHA256(K, "GET /v1/cluster/relay|" + id + "|" + peer + "|" + ts + "|" + nonce))
//	Authorization: Relnet-Cluster <id>.<ts>.<nonce>.<mac>
//
// ts in Unix seconds, nonce 16 random bytes (base64url, no padding),
// accepted within ±AuthWindow and once (nonces remembered NonceTTL).
const (
	AuthScheme = "Relnet-Cluster"
	AuthWindow = 60 * time.Second
	NonceTTL   = 2 * time.Minute
	// maxNonces bounds the replay cache: past it every credential is
	// refused (fail closed) until old nonces expire.
	maxNonces = 100_000
)

// ErrUnauthorized is any refused cluster credential (401
// cluster_unauthorized).
var ErrUnauthorized = errors.New("relaymesh: cluster credential refused")

// Key is the cluster key K derived from the master key.
func Key(secret []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("relnet cluster v1"))
	return m.Sum(nil)
}

func linkMAC(key []byte, id, peer, ts, nonce string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("GET /v1/cluster/relay|" + id + "|" + peer + "|" + ts + "|" + nonce))
	return m.Sum(nil)
}

// Authorization is the header value instance id sends to peer at now.
func Authorization(key []byte, id, peer string, now time.Time) string {
	var n [16]byte
	_, _ = rand.Read(n[:])
	nonce := base64.RawURLEncoding.EncodeToString(n[:])
	ts := strconv.FormatInt(now.Unix(), 10)
	return fmt.Sprintf("%s %s.%s.%s.%s", AuthScheme, id, ts, nonce,
		base64.RawURLEncoding.EncodeToString(linkMAC(key, id, peer, ts, nonce)))
}

// Verifier checks the credentials presented to instance self.
type Verifier struct {
	key  []byte
	self string
	clk  clock.Clock

	mu     sync.Mutex
	nonces map[string]time.Time // nonce → when it may be forgotten
}

// NewVerifier returns the verifier of instance self (clk: the cluster's
// time, real in production).
func NewVerifier(key []byte, self string, clk clock.Clock) *Verifier {
	if clk == nil {
		clk = clock.Real()
	}
	return &Verifier{key: key, self: self, clk: clk, nonces: map[string]time.Time{}}
}

// Verify checks an Authorization header and returns the instance that
// presented it. The caller still checks that it is alive in instances.
// The nonce is only remembered once the MAC is right, so nobody without
// the key can fill the cache.
func (v *Verifier) Verify(h string) (string, error) {
	cred, ok := strings.CutPrefix(h, AuthScheme+" ")
	if !ok {
		return "", ErrUnauthorized
	}
	// The ID may contain '.', the other three parts never do.
	parts := strings.Split(cred, ".")
	if len(parts) < 4 {
		return "", ErrUnauthorized
	}
	n := len(parts)
	id, ts, nonce, mac := strings.Join(parts[:n-3], "."), parts[n-3], parts[n-2], parts[n-1]
	if id == "" || id == v.self {
		return "", ErrUnauthorized
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || strconv.FormatInt(sec, 10) != ts {
		return "", ErrUnauthorized
	}
	if nb, err := base64.RawURLEncoding.DecodeString(nonce); err != nil || len(nb) != 16 {
		return "", ErrUnauthorized
	}
	got, err := base64.RawURLEncoding.DecodeString(mac)
	if err != nil || !hmac.Equal(got, linkMAC(v.key, id, v.self, ts, nonce)) {
		return "", ErrUnauthorized
	}
	now := v.clk.Now()
	if d := now.Sub(time.Unix(sec, 0)); d > AuthWindow || d < -AuthWindow {
		return "", ErrUnauthorized
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, until := range v.nonces {
		if !now.Before(until) {
			delete(v.nonces, k)
		}
	}
	if _, seen := v.nonces[nonce]; seen || len(v.nonces) >= maxNonces {
		return "", ErrUnauthorized
	}
	v.nonces[nonce] = now.Add(NonceTTL)
	return id, nil
}
