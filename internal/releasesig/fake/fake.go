// Package fake makes signed releases for tests (frozen in M8 F0), with a
// key generated on the spot: never the real release key, never the dev key.
package fake

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	"relnet/internal/releasesig"
)

// Signer is a throwaway release key.
type Signer struct {
	Pub  ed25519.PublicKey
	Priv ed25519.PrivateKey
}

// NewSigner generates one.
func NewSigner() *Signer {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return &Signer{Pub: pub, Priv: priv}
}

// Verifier trusts this key only.
func (s *Signer) Verifier() releasesig.Verifier {
	return releasesig.NewVerifier(releasesig.Keyring{Release: []ed25519.PublicKey{s.Pub}}, "v0.0.0")
}

// Release is a signed release: the files by asset name.
type Release struct {
	Version       string
	Manifest, Sig []byte
	Files         map[string][]byte
}

// Release signs version with bins ("goos/goarch" → contents).
func (s *Signer) Release(version string, bins map[string][]byte) *Release {
	r := &Release{Version: version, Files: map[string][]byte{}}
	m := releasesig.Manifest{Format: releasesig.ManifestFormat, Version: version, CreatedAt: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)}
	var ts []string
	for t := range bins {
		ts = append(ts, t)
	}
	sort.Strings(ts)
	for _, t := range ts {
		goos, goarch, _ := strings.Cut(t, "/")
		h := sha256.Sum256(bins[t])
		f := releasesig.File{GOOS: goos, GOARCH: goarch, Name: "relnet_" + version + "_" + goos + "_" + goarch,
			Size: int64(len(bins[t])), SHA256: hex.EncodeToString(h[:])}
		m.Files = append(m.Files, f)
		r.Files[f.Name] = bins[t]
	}
	var err error
	if r.Manifest, err = json.Marshal(m); err != nil {
		panic(err)
	}
	if r.Sig, err = releasesig.Sign(s.Priv, r.Manifest); err != nil {
		panic(err)
	}
	return r
}
