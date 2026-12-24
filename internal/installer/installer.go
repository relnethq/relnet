// Package installer holds install.sh, the relnet installer, so the control
// server can serve it at /install.sh with its own URL as the default control:
// the panel's "Add machine" command is then a single curl | sh.
package installer

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"net/http"
	"regexp"
	"strings"

	"relnet/internal/buildinfo"
)

//go:embed install.sh
var script string

// Script is install.sh with the release keys of this binary and no default
// control (for get.<domain>; scripts/release.sh gets it from
// `relnet release install-script`).
func Script() string { return withKeys(script, buildinfo.ReleaseKeys[:]) }

// withKeys fills in RELEASE_KEYS, the keys install.sh checks the signature
// of a release with: the valid ones of keys (base64 ed25519 public keys).
// Without any, install.sh says that it cannot verify the release.
func withKeys(s string, keys []string) string {
	var valid []string
	for _, k := range keys {
		if b, err := base64.StdEncoding.Strict().DecodeString(k); err == nil && len(b) == ed25519.PublicKeySize {
			valid = append(valid, k)
		}
	}
	return strings.Replace(s, "\nRELEASE_KEYS=''\n", "\nRELEASE_KEYS='"+strings.Join(valid, " ")+"'\n", 1)
}

var versionRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*$`)

// For returns install.sh with control as its default control server and,
// when version is a release (vX.Y.Z...), that version as the default one, so
// agents run the control's own version; and with this binary's release keys,
// which the agents' binaries trust too.
func For(control, version string) string {
	s := strings.Replace(Script(), "\nDEFAULT_CONTROL=''\n", "\nDEFAULT_CONTROL='"+quote(control)+"'\n", 1)
	if versionRE.MatchString(version) {
		s = strings.Replace(s, "\nDEFAULT_VERSION=''\n", "\nDEFAULT_VERSION='"+version+"'\n", 1)
	}
	return s
}

// quote keeps a value inside single quotes in sh.
func quote(v string) string { return strings.ReplaceAll(v, "'", `'\''`) }

// Handler serves For(publicURL or the request's own origin, version).
func Handler(publicURL, version string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := strings.TrimSuffix(publicURL, "/")
		if base == "" {
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			base = scheme + "://" + r.Host
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(For(base, version)))
	})
}
