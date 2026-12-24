package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	cc "relnet/internal/controlclient"
	"relnet/internal/installer"
	"relnet/internal/releasesig"
)

const releaseUsage = `usage: relnet release sign -key FILE <dir>
       relnet release verify [-key-pub BASE64] <dir>
       relnet release status [-json]
       relnet release install-script
install-script prints install.sh with the release keys of this binary.
status is what the control has read from -update-source (server token).
<dir> is what scripts/build-release.sh writes: manifest.json and the binaries.
FILE is an ed25519 private key in PEM (PKCS#8), readable only by its owner:
  openssl genpkey -algorithm ed25519 -out FILE && chmod 600 FILE
Its public half, as internal/buildinfo/releasekey.go wants it:
  openssl pkey -in FILE -pubout -outform DER | tail -c 32 | base64`

// runRelease is `relnet release` (M8, R1; docs/PROTOCOL-M8.md "Manifiesto y
// firma").
//
//	relnet release sign -key FILE <dir>           writes <dir>/manifest.json.sig
//	relnet release verify [-key-pub B64] <dir>    signature, sizes and sha256
//	relnet release status                         what the control has stored
//	relnet release install-script                 install.sh with this binary's release keys
//
// The private key is the maintainer's and lives offline: sign only reads the
// file it is given and never creates a key.
func runRelease(args []string) {
	if len(args) == 0 {
		fail(errors.New(releaseUsage))
	}
	var err error
	switch args[0] {
	case "sign":
		err = releaseSign(os.Stderr, args[1:])
	case "verify":
		err = releaseVerify(os.Stdout, args[1:])
	case "install-script":
		_, err = io.WriteString(os.Stdout, installer.Script())
	case "status":
		fs := flag.NewFlagSet("release status", flag.ExitOnError)
		c, asJSON := apiFlags(fs)
		_ = fs.Parse(args[1:])
		var r *cc.Release
		if r, err = c.Release(context.Background()); err == nil && *asJSON {
			printJSON(r)
		} else if err == nil {
			printReleaseStatus(os.Stdout, r)
		}
	default:
		err = errors.New(releaseUsage)
	}
	if err != nil {
		fail(err)
	}
}

// printReleaseStatus is the text of `relnet release status`.
func printReleaseStatus(w io.Writer, r *cc.Release) {
	yes := map[bool]string{true: "yes", false: "no"}
	fmt.Fprintf(w, "latest:    %s\n", orDash(r.Latest))
	fmt.Fprintf(w, "manifest:  %s\n", orDash(r.Manifest))
	fmt.Fprintf(w, "signature: %s\n", map[bool]string{true: "verified", false: "not verified"}[r.Verified])
	fmt.Fprintf(w, "stored:    %s\n", yes[r.Cached])
	if r.CheckedAt != nil {
		fmt.Fprintf(w, "checked:   %s\n", r.CheckedAt.UTC().Format(time.RFC3339))
	}
	switch {
	case !r.Enabled:
		// U11: the server's text names -update-check-url (relnet version
		// -check); signed releases come from -update-source.
		fmt.Fprintln(w, "error:     signed releases not configured: start the control server with -update-source dir:/path or https://host/manifest.json")
	case r.Error != nil:
		fmt.Fprintf(w, "error:     %s\n", *r.Error)
	}
}

func releaseSign(w io.Writer, args []string) error {
	fs := flag.NewFlagSet("release sign", flag.ExitOnError)
	keyFile := fs.String("key", "", "ed25519 private key file (PEM, PKCS#8)")
	pos := parseInterleaved(fs, args)
	if len(pos) != 1 || *keyFile == "" {
		return errors.New(releaseUsage)
	}
	dir := pos[0]
	priv, err := readReleaseKey(*keyFile)
	if err != nil {
		return err
	}
	manifest, err := readCapped(filepath.Join(dir, releasesig.ManifestName), releasesig.MaxManifestSize)
	if err != nil {
		return err
	}
	sig, err := releasesig.Sign(priv, manifest)
	if err != nil {
		return err
	}
	// Never leave a signature over binaries that are not the ones here.
	pub := priv.Public().(ed25519.PublicKey)
	m, err := releasesig.Verify(map[string]ed25519.PublicKey{releasesig.KeyID(pub): pub}, manifest, sig)
	if err != nil {
		return err
	}
	if err := checkReleaseFiles(dir, m); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, releasesig.SigName), sig, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(w, "signed %s (%d files) with key %s, public %s\n", m.Version, len(m.Files), releasesig.KeyID(pub),
		base64.StdEncoding.EncodeToString(pub))
	return nil
}

func releaseVerify(w io.Writer, args []string) error {
	fs := flag.NewFlagSet("release verify", flag.ExitOnError)
	keyPub := fs.String("key-pub", "", "trust only this public key (base64) instead of the ones compiled into this binary")
	pos := parseInterleaved(fs, args)
	if len(pos) != 1 {
		return errors.New(releaseUsage)
	}
	v := releasesig.Compiled()
	if *keyPub != "" {
		b, err := base64.StdEncoding.DecodeString(*keyPub)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return errors.New("-key-pub: want the base64 of a 32-byte ed25519 public key")
		}
		v = releasesig.NewVerifier(releasesig.Keyring{Release: []ed25519.PublicKey{b}}, "")
	}
	dir := pos[0]
	manifest, err := readCapped(filepath.Join(dir, releasesig.ManifestName), releasesig.MaxManifestSize)
	if err != nil {
		return err
	}
	sig, err := readCapped(filepath.Join(dir, releasesig.SigName), releasesig.MaxSigSize)
	if err != nil {
		return err
	}
	m, err := v.Verify(manifest, sig)
	if err != nil {
		return err
	}
	if err := checkReleaseFiles(dir, m); err != nil {
		return err
	}
	fmt.Fprintf(w, "%s: signature and %d files OK\n", m.Version, len(m.Files))
	return nil
}

// checkReleaseFiles compares every binary of m in dir with its size and
// sha256.
func checkReleaseFiles(dir string, m *releasesig.Manifest) error {
	for _, f := range m.Files {
		r, err := os.Open(filepath.Join(dir, f.Name))
		if err != nil {
			return err
		}
		err = releasesig.CopyVerified(io.Discard, r, f)
		r.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	return nil
}

// readReleaseKey reads a PKCS#8 PEM ed25519 private key that only its owner
// can read.
func readReleaseKey(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: others can read this private key; chmod 600 it", path)
	}
	b, err := readCapped(path, 16<<10)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: not an unencrypted PKCS#8 PEM private key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an ed25519 key", path)
	}
	return priv, nil
}

// readCapped is a whole file, refused over max bytes.
func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: over %d bytes", path, max)
	}
	return b, nil
}
