// Package releasesig is relnet's release signature "relnet-sig-v1" and the
// release manifest (docs/PROTOCOL-M8.md "Release firmada"). The control
// verifies what it reads from -update-source and every agent verifies it
// again with the keys compiled into its own binary: a control can withhold
// an update, never forge one.
//
// Frozen in M8 F0: types, constants, errors and signatures here; sig.go is
// stream R's. Test double: releasesig/fake.
//
// Format (one release = manifest.json + manifest.json.sig, also valid as
// two assets of a GitHub release):
//
//	manifest.json      {"format":"relnet-manifest-v1","version":"v0.8.0",
//	                    "created_at":"…","files":[{"goos","goarch","name","size","sha256"}]}
//	manifest.json.sig  relnet-sig-v1\n
//	                   key <16 hex: sha256(pub)[:8]>\n
//	                   version <vX.Y.Z>\n
//	                   sig <base64 std, 64 bytes>\n
//
// The signed message is "relnet-sig-v1" 0x00 version 0x00
// sha256(manifest.json bytes) (32 raw bytes), with ed25519: it binds the
// exact bytes of the manifest and the version.
package releasesig

import (
	"crypto/ed25519"
	"errors"
	"io"
	"time"
)

const (
	SigFormat      = "relnet-sig-v1"
	ManifestFormat = "relnet-manifest-v1"
	ManifestName   = "manifest.json"
	SigName        = "manifest.json.sig"

	MaxManifestSize = 64 << 10
	MaxSigSize      = 1 << 10
	MaxFileSize     = 256 << 20
)

var (
	ErrBadSignature    = errors.New("releasesig: bad signature")
	ErrUnknownKey      = errors.New("releasesig: signed by an untrusted key")
	ErrVersionMismatch = errors.New("releasesig: version in signature and manifest differ")
	ErrMalformed       = errors.New("releasesig: malformed")
	ErrFileMismatch    = errors.New("releasesig: file does not match the manifest")
)

// Keyring is what a binary trusts: the release keys compiled in (current
// and next, for rotation) and, only in dev builds, a dev/test key injected
// with -X. A release build (vX.Y.Z) never trusts Dev even if it is set.
type Keyring struct {
	Release []ed25519.PublicKey
	Dev     ed25519.PublicKey
}

// File is one binary of a release.
type File struct {
	GOOS   string `json:"goos"`
	GOARCH string `json:"goarch"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest is manifest.json. Unknown fields are allowed (the signature
// covers the raw bytes); Format gates the meaning.
type Manifest struct {
	Format    string    `json:"format"`
	Version   string    `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	Files     []File    `json:"files"`
}

// Verifier checks manifest.json against manifest.json.sig and returns the
// parsed manifest; nothing in it is used before the signature checks out.
// Errors (wrapped): ErrMalformed, ErrUnknownKey, ErrBadSignature,
// ErrVersionMismatch. The control answers bad_signature for all of them.
type Verifier interface {
	Verify(manifest, sig []byte) (*Manifest, error)
}

// Frozen signatures of sig.go (stream R).
var (
	_ func(ed25519.PublicKey) string                                        = KeyID
	_ func(Keyring, string) map[string]ed25519.PublicKey                    = Keyring.Trusted
	_ func(ed25519.PrivateKey, []byte) ([]byte, error)                      = Sign
	_ func(map[string]ed25519.PublicKey, []byte, []byte) (*Manifest, error) = Verify
	_ func(Keyring, string) Verifier                                        = NewVerifier
	_ func() Verifier                                                       = Compiled
	_ func(*Manifest, string, string) (File, bool)                          = (*Manifest).For
	_ func(io.Writer, io.Reader, File) error                                = CopyVerified
)
