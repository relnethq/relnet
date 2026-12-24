package main

// M8 R1 (TestREL_*): relnet release sign|verify and build-release.sh, with
// keys made on the spot.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"relnet/internal/releasesig"
	sigfake "relnet/internal/releasesig/fake"
)

// relKeyFile writes priv as openssl genpkey does.
func relKeyFile(t *testing.T, priv any, perm os.FileMode) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), perm); err != nil {
		t.Fatal(err)
	}
	return p
}

// relDir is an unsigned release directory.
func relDir(t *testing.T, r *sigfake.Release) string {
	t.Helper()
	dir := t.TempDir()
	relWrite(t, filepath.Join(dir, releasesig.ManifestName), r.Manifest)
	for name, b := range r.Files {
		relWrite(t, filepath.Join(dir, name), b)
	}
	return dir
}

func relWrite(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestREL_SignVerify(t *testing.T) {
	s := sigfake.NewSigner()
	rel := s.Release("v0.8.0", map[string][]byte{"linux/amd64": []byte("linux"), "darwin/arm64": []byte("darwin")})
	dir := relDir(t, rel)
	var out bytes.Buffer
	if err := releaseSign(&out, []string{"-key", relKeyFile(t, s.Priv, 0o600), dir}); err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(s.Pub)
	if !strings.Contains(out.String(), pub) {
		t.Fatalf("sign says %q, want the public key", out.String())
	}
	verify := func() error { return releaseVerify(&out, []string{"-key-pub", pub, dir}) }
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	// This binary has no release keys: it trusts nobody.
	if err := releaseVerify(&out, []string{dir}); !errors.Is(err, releasesig.ErrUnknownKey) {
		t.Fatalf("without keys: %v", err)
	}
	other := base64.StdEncoding.EncodeToString(sigfake.NewSigner().Pub)
	if err := releaseVerify(&out, []string{"-key-pub", other, dir}); !errors.Is(err, releasesig.ErrUnknownKey) {
		t.Fatalf("another key: %v", err)
	}
	// One byte of a binary, then of the manifest.
	bin, man := filepath.Join(dir, "relnet_v0.8.0_linux_amd64"), filepath.Join(dir, releasesig.ManifestName)
	relWrite(t, bin, []byte("linuX"))
	if err := verify(); !errors.Is(err, releasesig.ErrFileMismatch) {
		t.Fatalf("changed binary: %v", err)
	}
	relWrite(t, bin, []byte("linux"))
	relWrite(t, man, bytes.Replace(rel.Manifest, []byte("v0.8.0"), []byte("v0.8.1"), 1))
	if err := verify(); !errors.Is(err, releasesig.ErrBadSignature) {
		t.Fatalf("changed manifest: %v", err)
	}
}

// What sign refuses leaves no signature behind.
func TestREL_SignRefuses(t *testing.T) {
	s := sigfake.NewSigner()
	rel := s.Release("v0.8.0", map[string][]byte{"linux/amd64": []byte("linux")})
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := filepath.Join(t.TempDir(), "raw")
	if err := os.WriteFile(raw, s.Priv, 0o600); err != nil {
		t.Fatal(err)
	}
	good := relKeyFile(t, s.Priv, 0o600)
	for name, c := range map[string]struct {
		key    string
		damage func(dir string)
	}{
		"key others can read": {key: relKeyFile(t, s.Priv, 0o644)},
		"not ed25519":         {key: relKeyFile(t, ec, 0o600)},
		"not PEM":             {key: raw},
		"no key file":         {key: raw + "x"},
		"changed binary": {key: good, damage: func(dir string) {
			relWrite(t, filepath.Join(dir, "relnet_v0.8.0_linux_amd64"), []byte("other"))
		}},
		"prerelease": {key: good, damage: func(dir string) {
			relWrite(t, filepath.Join(dir, releasesig.ManifestName), bytes.ReplaceAll(rel.Manifest, []byte("v0.8.0"), []byte("v0.8.0-rc1")))
		}},
	} {
		dir := relDir(t, rel)
		if c.damage != nil {
			c.damage(dir)
		}
		if err := releaseSign(&bytes.Buffer{}, []string{"-key", c.key, dir}); err == nil {
			t.Errorf("%s: signed", name)
		}
		if _, err := os.Stat(filepath.Join(dir, releasesig.SigName)); !os.IsNotExist(err) {
			t.Errorf("%s: left a signature (%v)", name, err)
		}
	}
	if _, err := releasesig.Sign(ed25519.PrivateKey{1}, rel.Manifest); err == nil {
		t.Error("signed with a truncated key")
	}
}

// fakeGo stands in for the go command in build-release.sh: "build" writes a
// file with the ldflags in it; the rest goes to the real one.
const fakeGo = `#!/bin/sh
if [ "$1" != build ]; then exec go "$@"; fi
while [ $# -gt 0 ]; do
	case $1 in
	-ldflags) l=$2; shift ;;
	-o) o=$2; shift ;;
	esac
	shift
done
echo "$GOOS/$GOARCH $l" >"$o"
`

func runBuildRelease(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	g := filepath.Join(t.TempDir(), "go")
	if err := os.WriteFile(g, []byte(fakeGo), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{"../../scripts/build-release.sh"}, args...)...)
	cmd.Env = append(append(os.Environ(), "GO="+g, "ALLOW_DIRTY=1", "SKIP_PANEL=1"), env...)
	b, err := cmd.CombinedOutput()
	return string(b), err
}

func TestREL_BuildRelease(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go run")
	}
	s := sigfake.NewSigner()
	dir := filepath.Join(t.TempDir(), "out")
	out, err := runBuildRelease(t, nil, "-o", dir, "-k", relKeyFile(t, s.Priv, 0o600), "v0.8.0")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "agents will refuse this release") {
		t.Errorf("no warning about a key that is not compiled in:\n%s", out)
	}
	if err := releaseVerify(&bytes.Buffer{}, []string{"-key-pub", base64.StdEncoding.EncodeToString(s.Pub), dir}); err != nil {
		t.Fatal(err)
	}
	man, _ := os.ReadFile(filepath.Join(dir, releasesig.ManifestName))
	sig, _ := os.ReadFile(filepath.Join(dir, releasesig.SigName))
	m, err := s.Verifier().Verify(man, sig)
	if err != nil || m.Version != "v0.8.0" || len(m.Files) != 4 || m.CreatedAt.IsZero() {
		t.Fatalf("manifest %+v %v", m, err)
	}
	for _, p := range [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "amd64"}, {"darwin", "arm64"}} {
		if f, ok := m.For(p[0], p[1]); !ok || f.Name != "relnet_v0.8.0_"+p[0]+"_"+p[1] {
			t.Errorf("%v: %+v %v", p, f, ok)
		}
	}
	// Building again without a key drops the old signature.
	if out, err := runBuildRelease(t, nil, "-o", dir, "v0.8.1"); err != nil || !strings.Contains(out, "NOT signed") {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, releasesig.SigName)); !os.IsNotExist(err) {
		t.Fatalf("stale signature: %v", err)
	}
}

func TestREL_BuildReleaseRefuses(t *testing.T) {
	key := relKeyFile(t, sigfake.NewSigner().Priv, 0o600)
	const x = "-X relnet/internal/buildinfo.devKey=AAAA"
	for name, c := range map[string]struct {
		env  []string
		args []string
		want string
	}{
		"dev key in GOFLAGS": {[]string{"GOFLAGS='-ldflags=" + x + "'"}, []string{"v0.8.0"}, "dev key"},
		"dev key in LDFLAGS": {[]string{"LDFLAGS=" + x}, []string{"v0.8.0"}, "dev key"},
		"signed prerelease":  {nil, []string{"-k", key, "v0.8.0-rc1"}, "prerelease"},
		"missing key":        {nil, []string{"-k", key + "x", "v0.8.0"}, "key file"},
	} {
		dir := filepath.Join(t.TempDir(), "out")
		out, err := runBuildRelease(t, c.env, append([]string{"-o", dir}, c.args...)...)
		if err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%s: wrote %s", name, dir)
		}
	}
	// A prerelease builds, without a manifest.
	dir := t.TempDir()
	if out, err := runBuildRelease(t, nil, "-o", dir, "v0.0.0-test"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, releasesig.ManifestName)); !os.IsNotExist(err) {
		t.Fatalf("a prerelease has a manifest: %v", err)
	}
}

// relnet's own help names what runRelease knows.
func TestREL_Help(t *testing.T) {
	for _, s := range []string{"release sign -key FILE", "release status [-json]", "verify [-key-pub BASE64]"} {
		if !strings.Contains(usage, s) {
			t.Errorf("relnet help does not say %q", s)
		}
	}
}
