package control

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

// secretBox seals secrets at rest (webhook signing secrets, P12) with
// AES-256-GCM under the server's master key (Config.SecretKey, the
// -secret-key-file of `relnet control`).
//
// Sealed format: version byte 0x01 | 12-byte random nonce | ciphertext+tag.
// The additional data binds a sealed value to its row (e.g. the webhook ID),
// so a ciphertext copied to another row does not open.
type secretBox struct{ aead cipher.AEAD }

const sealedV1 = 0x01

var errSealed = errors.New("cannot open sealed secret (wrong master key or corrupt data)")

func newSecretBox(key []byte) (*secretBox, error) {
	if len(key) != 32 {
		return nil, errors.New("secret key must be 32 bytes (AES-256)")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &secretBox{aead: aead}, nil
}

func (b *secretBox) seal(plain, ad []byte) []byte {
	out := make([]byte, 1+b.aead.NonceSize(), 1+b.aead.NonceSize()+len(plain)+b.aead.Overhead())
	out[0] = sealedV1
	_, _ = rand.Read(out[1:])
	return b.aead.Seal(out, out[1:], plain, ad)
}

func (b *secretBox) open(sealed, ad []byte) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(sealed) < 1+n+b.aead.Overhead() || sealed[0] != sealedV1 {
		return nil, errSealed
	}
	plain, err := b.aead.Open(nil, sealed[1:1+n], sealed[1+n:], ad)
	if err != nil {
		return nil, errSealed
	}
	return plain, nil
}

// Idempotency records keep the response of a POST for 24 h so a retry can
// replay it, and those responses carry secrets (rlt_, rla_, rln_, whsec_):
// their body is sealed too (P17), bound to (scope, key).

func idempotencyAD(scope, key string) []byte {
	return []byte("idempotency\x00" + scope + "\x00" + key)
}

func (s *Server) sealIdempotency(scope, key string, body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	return s.wh.box.seal(body, idempotencyAD(scope, key))
}

// openIdempotency opens a stored body. Bodies stored before they were
// sealed (plain JSON, which never starts with sealedV1) are returned as is.
func (s *Server) openIdempotency(scope, key string, stored []byte) ([]byte, error) {
	if len(stored) == 0 || stored[0] != sealedV1 {
		return stored, nil
	}
	return s.wh.box.open(stored, idempotencyAD(scope, key))
}
