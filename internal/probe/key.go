package probe

import (
	"crypto/ecdh"
	"crypto/rand"
)

// NewKey generates an ephemeral X25519 probe key.
func NewKey() (*Key, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Key{priv: priv}, nil
}

// Public is the X25519 public key published as probe_key.
func (k *Key) Public() [32]byte {
	return [32]byte(k.priv.PublicKey().Bytes())
}

// String and GoString keep the private key out of logs whatever the verb.
func (k *Key) String() string   { return "probe.Key(redacted)" }
func (k *Key) GoString() string { return k.String() }
