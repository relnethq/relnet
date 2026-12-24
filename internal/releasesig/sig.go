package releasesig

// The body of the release signature (stream R, R1; format in iface.go and
// docs/PROTOCOL-M8.md "Release firmada").

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"relnet/internal/buildinfo"
)

// KeyID is the first 8 bytes of sha256(public key), hex: lets the verifier
// pick the key (and say which one signed) without trying them all.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// Trusted returns the keys a binary built as buildVersion accepts, by id.
func (k Keyring) Trusted(buildVersion string) map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	for _, p := range k.Release {
		if len(p) == ed25519.PublicKeySize {
			out[KeyID(p)] = p
		}
	}
	if _, release := buildinfo.Compare(buildVersion, buildVersion); !release && len(k.Dev) == ed25519.PublicKeySize {
		out[KeyID(k.Dev)] = k.Dev
	}
	return out
}

func message(version string, manifest []byte) []byte {
	h := sha256.Sum256(manifest)
	m := make([]byte, 0, len(SigFormat)+len(version)+2+len(h))
	m = append(m, SigFormat...)
	m = append(m, 0)
	m = append(m, version...)
	m = append(m, 0)
	return append(m, h[:]...)
}

// Sign returns manifest.json.sig for manifest (its exact bytes).
func Sign(priv ed25519.PrivateKey, manifest []byte) ([]byte, error) {
	m, err := parseManifest(manifest)
	if err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("releasesig: not an ed25519 private key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, message(m.Version, manifest))
	return fmt.Appendf(nil, "%s\nkey %s\nversion %s\nsig %s\n", SigFormat, KeyID(pub), m.Version,
		base64.StdEncoding.EncodeToString(sig)), nil
}

type sigFile struct {
	keyID, version string
	sig            []byte
}

// parseSig is strict: exactly four lines in order, LF only, final LF.
func parseSig(b []byte) (sigFile, error) {
	var s sigFile
	if len(b) > MaxSigSize || !bytes.HasSuffix(b, []byte("\n")) {
		return s, ErrMalformed
	}
	lines := strings.Split(string(b[:len(b)-1]), "\n")
	if len(lines) != 4 || lines[0] != SigFormat {
		return s, ErrMalformed
	}
	field := func(l, name string) (string, bool) {
		v, ok := strings.CutPrefix(l, name+" ")
		return v, ok && v != "" && !strings.ContainsAny(v, " \t\r")
	}
	var ok1, ok2, ok3 bool
	var sig64 string
	s.keyID, ok1 = field(lines[1], "key")
	s.version, ok2 = field(lines[2], "version")
	sig64, ok3 = field(lines[3], "sig")
	if !ok1 || !ok2 || !ok3 || len(s.keyID) != 16 {
		return s, ErrMalformed
	}
	var err error
	s.sig, err = base64.StdEncoding.Strict().DecodeString(sig64)
	if err != nil || len(s.sig) != ed25519.SignatureSize {
		return s, ErrMalformed
	}
	return s, nil
}

func parseManifest(b []byte) (*Manifest, error) {
	if len(b) > MaxManifestSize {
		return nil, ErrMalformed
	}
	var m Manifest
	// Unknown fields are allowed (the signature covers the raw bytes, and a
	// newer builder may add some); the format string gates the meaning.
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if m.Format != ManifestFormat {
		return nil, fmt.Errorf("%w: format %q", ErrMalformed, m.Format)
	}
	if _, ok := buildinfo.Compare(m.Version, m.Version); !ok {
		return nil, fmt.Errorf("%w: version %q is not vX.Y.Z", ErrMalformed, m.Version)
	}
	if len(m.Files) == 0 {
		return nil, fmt.Errorf("%w: no files", ErrMalformed)
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		key := f.GOOS + "/" + f.GOARCH
		switch {
		case !token(f.GOOS) || !token(f.GOARCH) || seen[key]:
			return nil, fmt.Errorf("%w: platform %q", ErrMalformed, key)
		case !assetName(f.Name):
			return nil, fmt.Errorf("%w: name %q", ErrMalformed, f.Name)
		case f.Size <= 0 || f.Size > MaxFileSize:
			return nil, fmt.Errorf("%w: size %d", ErrMalformed, f.Size)
		case len(f.SHA256) != 64 || strings.ToLower(f.SHA256) != f.SHA256:
			return nil, fmt.Errorf("%w: sha256 %q", ErrMalformed, f.SHA256)
		}
		if _, err := hex.DecodeString(f.SHA256); err != nil {
			return nil, fmt.Errorf("%w: sha256 %q", ErrMalformed, f.SHA256)
		}
		seen[key] = true
	}
	return &m, nil
}

func token(s string) bool {
	if s == "" || len(s) > 16 {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// assetName: a flat file name, valid as a GitHub asset and on any disk.
func assetName(s string) bool {
	if s == "" || len(s) > 128 || s[0] == '.' {
		return false
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// Verify checks manifest.json against manifest.json.sig with the trusted
// keys and returns the parsed manifest. Nothing in the manifest is trusted
// (not even parsed for use) before the signature checks out.
func Verify(trusted map[string]ed25519.PublicKey, manifest, sig []byte) (*Manifest, error) {
	if len(manifest) > MaxManifestSize {
		return nil, ErrMalformed
	}
	s, err := parseSig(sig)
	if err != nil {
		return nil, err
	}
	pub, ok := trusted[s.keyID]
	if !ok {
		return nil, ErrUnknownKey
	}
	if !ed25519.Verify(pub, message(s.version, manifest), s.sig) {
		return nil, ErrBadSignature
	}
	m, err := parseManifest(manifest)
	if err != nil {
		return nil, err
	}
	if m.Version != s.version {
		return nil, ErrVersionMismatch
	}
	return m, nil
}

// For returns the file for goos/goarch (the control picks it from the
// "goos/goarch" prefix of Node.os).
func (m *Manifest) For(goos, goarch string) (File, bool) {
	for _, f := range m.Files {
		if f.GOOS == goos && f.GOARCH == goarch {
			return f, true
		}
	}
	return File{}, false
}

// CopyVerified copies r to w, at most f.Size+1 bytes, and fails unless the
// size and sha256 match f. The caller writes to a temporary file and only
// renames it after a nil error.
func CopyVerified(w io.Writer, r io.Reader, f File) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(r, f.Size+1))
	if err != nil {
		return err
	}
	if n != f.Size || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return ErrFileMismatch
	}
	return nil
}

// keyVerifier is the Verifier of a fixed set of keys.
type keyVerifier map[string]ed25519.PublicKey

func (k keyVerifier) Verify(manifest, sig []byte) (*Manifest, error) { return Verify(k, manifest, sig) }

// NewVerifier is the Verifier of the keys k trusts in a binary built as
// buildVersion.
func NewVerifier(k Keyring, buildVersion string) Verifier {
	return keyVerifier(k.Trusted(buildVersion))
}

// Compiled is the Verifier of this binary: buildinfo's release keys and,
// only in a dev build, its dev key. Without keys it trusts nobody
// (ErrUnknownKey for everything).
func Compiled() Verifier {
	var k Keyring
	for _, s := range buildinfo.ReleaseKeys {
		if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			k.Release = append(k.Release, b)
		}
	}
	if b, err := base64.StdEncoding.DecodeString(buildinfo.DevKey()); err == nil && len(b) == ed25519.PublicKeySize {
		k.Dev = b
	}
	return NewVerifier(k, buildinfo.Version())
}
