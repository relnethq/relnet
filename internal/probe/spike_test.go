package probe_test

// M3 F0 spike SP4: the probe crypto is stdlib
// only (crypto/ecdh X25519 + crypto/hkdf SHA-256 + AES-256-GCM) and fast
// enough per packet. Throwaway: stream P implements the real Box.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

func spikeKey(tb testing.TB, a *ecdh.PrivateKey, b *ecdh.PublicKey) cipher.AEAD {
	tb.Helper()
	shared, err := a.ECDH(b)
	if err != nil {
		tb.Fatal(err)
	}
	pa, pb := a.PublicKey().Bytes(), b.Bytes()
	if bytes.Compare(pa, pb) > 0 {
		pa, pb = pb, pa
	}
	k, err := hkdf.Key(sha256.New, shared, []byte("relnet-probe/1"), string(append(pa, pb...)), 32)
	if err != nil {
		tb.Fatal(err)
	}
	blk, err := aes.NewCipher(k)
	if err != nil {
		tb.Fatal(err)
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		tb.Fatal(err)
	}
	return g
}

func spikePair(tb testing.TB) (cipher.AEAD, cipher.AEAD) {
	a, _ := ecdh.X25519().GenerateKey(rand.Reader)
	b, _ := ecdh.X25519().GenerateKey(rand.Reader)
	return spikeKey(tb, a, b.PublicKey()), spikeKey(tb, b, a.PublicKey())
}

func TestSpikeSP4BothSidesDeriveTheSameKey(t *testing.T) {
	ga, gb := spikePair(t)
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	ct := ga.Seal(nil, nonce, []byte("ping"), nil)
	pt, err := gb.Open(nil, nonce, ct, nil)
	if err != nil || string(pt) != "ping" {
		t.Fatalf("open: %q %v", pt, err)
	}
}

func BenchmarkSpikeSP4SealOpen200B(b *testing.B) {
	ga, gb := spikePair(b)
	msg := make([]byte, 200)
	nonce := make([]byte, 12)
	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	for b.Loop() {
		_, _ = rand.Read(nonce)
		ct := ga.Seal(nil, nonce, msg, nil)
		if _, err := gb.Open(nil, nonce, ct, nil); err != nil {
			b.Fatal(err)
		}
	}
}

// Per new peer: one X25519 + HKDF (done once and cached by the real Box).
func BenchmarkSpikeSP4DeriveKey(b *testing.B) {
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	y, _ := ecdh.X25519().GenerateKey(rand.Reader)
	for b.Loop() {
		spikeKey(b, x, y.PublicKey())
	}
}
