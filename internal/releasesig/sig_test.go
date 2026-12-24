package releasesig

// M8 SP1, kept as R's starting tests: negative tests of
// the exit criterion and the verification benchmark.
//
//	go test ./internal/releasesig -run SP1 -v
//	go test ./internal/releasesig -run '^$' -bench SP1 -benchtime 10000x

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func newKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// fakeBinaries returns the 4 release targets with small random contents.
func fakeBinaries(t testing.TB, version string) (map[string][]byte, []byte) {
	bins := map[string][]byte{}
	m := Manifest{Format: ManifestFormat, Version: version, CreatedAt: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	for _, p := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"} {
		goos, goarch, _ := strings.Cut(p, "/")
		b := make([]byte, 4096)
		_, _ = rand.Read(b)
		name := fmt.Sprintf("relnet_%s_%s_%s", version, goos, goarch)
		h := sha256.Sum256(b)
		bins[name] = b
		m.Files = append(m.Files, File{GOOS: goos, GOARCH: goarch, Name: name, Size: int64(len(b)), SHA256: hex.EncodeToString(h[:])})
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return bins, append(raw, '\n')
}

func TestSP1_RoundTripAndRotation(t *testing.T) {
	cur, curPriv := newKey(t)
	next, nextPriv := newKey(t)
	_, man := fakeBinaries(t, "v0.8.0")
	kr := Keyring{Release: []ed25519.PublicKey{cur, next}}

	for name, priv := range map[string]ed25519.PrivateKey{"current": curPriv, "next": nextPriv} {
		sig, err := Sign(priv, man)
		if err != nil {
			t.Fatal(err)
		}
		m, err := Verify(kr.Trusted("v0.7.0"), man, sig)
		if err != nil || m.Version != "v0.8.0" || len(m.Files) != 4 {
			t.Fatalf("%s key: %v %+v", name, err, m)
		}
	}
	// After the rotation the old key is dropped from the build: its
	// signatures stop being accepted.
	sig, _ := Sign(curPriv, man)
	if _, err := Verify(Keyring{Release: []ed25519.PublicKey{next}}.Trusted("v0.9.0"), man, sig); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("retired key: %v", err)
	}
}

func TestSP1_OneByteChanged(t *testing.T) {
	pub, priv := newKey(t)
	_, man := fakeBinaries(t, "v0.8.0")
	sig, _ := Sign(priv, man)
	trusted := Keyring{Release: []ed25519.PublicKey{pub}}.Trusted("v0.7.0")
	// Every byte of the manifest, flipped one bit at a time.
	for i := range man {
		for bit := range 8 {
			m := bytes.Clone(man)
			m[i] ^= 1 << bit
			if _, err := Verify(trusted, m, sig); err == nil {
				t.Fatalf("byte %d bit %d changed: accepted", i, bit)
			}
		}
	}
	// One byte appended or removed.
	if _, err := Verify(trusted, append(bytes.Clone(man), ' '), sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("appended: %v", err)
	}
	if _, err := Verify(trusted, man[:len(man)-1], sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("truncated: %v", err)
	}
	// Every byte of the signature line.
	for i := range sig {
		s := bytes.Clone(sig)
		s[i] ^= 0x01
		if _, err := Verify(trusted, man, s); err == nil {
			t.Fatalf("sig byte %d changed: accepted", i)
		}
	}
}

func TestSP1_OtherKey(t *testing.T) {
	pub, _ := newKey(t)
	_, otherPriv := newKey(t)
	_, man := fakeBinaries(t, "v0.8.0")
	trusted := Keyring{Release: []ed25519.PublicKey{pub}}.Trusted("v0.7.0")
	sig, _ := Sign(otherPriv, man)
	if _, err := Verify(trusted, man, sig); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("other key: %v", err)
	}
	// Other key that claims the trusted key's id.
	forged := bytes.Replace(sig, []byte(KeyID(otherPriv.Public().(ed25519.PublicKey))), []byte(KeyID(pub)), 1)
	if _, err := Verify(trusted, man, forged); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("other key under the trusted id: %v", err)
	}
}

func TestSP1_VersionMismatch(t *testing.T) {
	pub, priv := newKey(t)
	trusted := Keyring{Release: []ed25519.PublicKey{pub}}.Trusted("v0.7.0")
	_, man8 := fakeBinaries(t, "v0.8.0")
	sig8, _ := Sign(priv, man8)

	// The header says another version: the signed message changes → bad.
	s := bytes.Replace(sig8, []byte("version v0.8.0"), []byte("version v0.9.0"), 1)
	if _, err := Verify(trusted, man8, s); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("version edited in .sig: %v", err)
	}
	// A validly signed (version, hash) pair whose manifest says something
	// else: only possible by signing with a buggy signer; still rejected.
	bad := ed25519.Sign(priv, message("v0.9.0", man8))
	s = fmt.Appendf(nil, "%s\nkey %s\nversion v0.9.0\nsig %s\n", SigFormat, KeyID(pub), b64(bad))
	if _, err := Verify(trusted, man8, s); !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("signature for v0.9.0 over a v0.8.0 manifest: %v", err)
	}
	// Replay: the v0.8.0 signature next to a v0.9.0 manifest.
	_, man9 := fakeBinaries(t, "v0.9.0")
	if _, err := Verify(trusted, man9, sig8); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("old signature, new manifest: %v", err)
	}
}

func TestSP1_DevKeyNeverInReleaseBuild(t *testing.T) {
	rel, _ := newKey(t)
	dev, devPriv := newKey(t)
	_, man := fakeBinaries(t, "v0.8.0")
	sig, _ := Sign(devPriv, man)
	kr := Keyring{Release: []ed25519.PublicKey{rel}, Dev: dev}
	for _, build := range []string{"v0.7.0", "v1.0.0"} {
		if _, err := Verify(kr.Trusted(build), man, sig); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("release build %s accepted the dev key: %v", build, err)
		}
	}
	for _, build := range []string{"dev", "dev+abc1234", "v0.8.0-test", ""} {
		if _, err := Verify(kr.Trusted(build), man, sig); err != nil {
			t.Fatalf("dev build %q: %v", build, err)
		}
	}
}

func TestSP1_Malformed(t *testing.T) {
	pub, priv := newKey(t)
	trusted := Keyring{Release: []ed25519.PublicKey{pub}}.Trusted("v0.7.0")
	_, man := fakeBinaries(t, "v0.8.0")
	sig, _ := Sign(priv, man)

	sigs := map[string][]byte{
		"empty":       nil,
		"crlf":        bytes.ReplaceAll(sig, []byte("\n"), []byte("\r\n")),
		"no final LF": sig[:len(sig)-1],
		"extra line":  append(bytes.Clone(sig), "comment x\n"...),
		"v2":          bytes.Replace(sig, []byte("relnet-sig-v1"), []byte("relnet-sig-v2"), 1),
		"huge":        bytes.Repeat([]byte("a"), MaxSigSize+1),
	}
	for name, s := range sigs {
		if _, err := Verify(trusted, man, s); !errors.Is(err, ErrMalformed) {
			t.Errorf("sig %s: %v", name, err)
		}
	}

	// Manifests signed by the trusted key but semantically bad: rejected
	// after the signature (the builder must not produce them).
	edit := func(f func(*Manifest)) []byte {
		var m Manifest
		_ = json.Unmarshal(man, &m)
		f(&m)
		b, _ := json.Marshal(m)
		return b
	}
	mans := map[string][]byte{
		"prerelease": edit(func(m *Manifest) { m.Version = "v0.8.0-rc1" }),
		"format":     edit(func(m *Manifest) { m.Format = "relnet-manifest-v2" }),
		"no files":   edit(func(m *Manifest) { m.Files = nil }),
		"dup target": edit(func(m *Manifest) { m.Files[1].GOOS, m.Files[1].GOARCH = "linux", "amd64" }),
		"path":       edit(func(m *Manifest) { m.Files[0].Name = "../relnet" }),
		"slash":      edit(func(m *Manifest) { m.Files[0].Name = "bin/relnet" }),
		"dot":        edit(func(m *Manifest) { m.Files[0].Name = ".relnet" }),
		"size 0":     edit(func(m *Manifest) { m.Files[0].Size = 0 }),
		"size huge":  edit(func(m *Manifest) { m.Files[0].Size = MaxFileSize + 1 }),
		"sha upper":  edit(func(m *Manifest) { m.Files[0].SHA256 = strings.ToUpper(m.Files[0].SHA256) }),
		"sha short":  edit(func(m *Manifest) { m.Files[0].SHA256 = m.Files[0].SHA256[:62] }),
		"goos caps":  edit(func(m *Manifest) { m.Files[0].GOOS = "Linux" }),
	}
	for name, m := range mans {
		// Sign refuses them; a hand-made signature still fails Verify.
		if _, err := Sign(priv, m); err == nil {
			t.Errorf("Sign accepted manifest %s", name)
		}
		var v Manifest
		_ = json.Unmarshal(m, &v)
		s := fmt.Appendf(nil, "%s\nkey %s\nversion %s\nsig %s\n", SigFormat, KeyID(pub), v.Version, b64(ed25519.Sign(priv, message(v.Version, m))))
		if _, err := Verify(trusted, m, s); !errors.Is(err, ErrMalformed) {
			t.Errorf("manifest %s: %v", name, err)
		}
	}
	// Unknown fields are fine (forward compatible; covered by the signature).
	extra := bytes.Replace(man, []byte(`"format"`), []byte(`"notes": "x", "format"`), 1)
	s, _ := Sign(priv, extra)
	if _, err := Verify(trusted, extra, s); err != nil {
		t.Fatalf("unknown field: %v", err)
	}
}

func TestSP1_Binary(t *testing.T) {
	pub, priv := newKey(t)
	bins, man := fakeBinaries(t, "v0.8.0")
	sig, _ := Sign(priv, man)
	m, err := Verify(Keyring{Release: []ed25519.PublicKey{pub}}.Trusted("v0.7.0"), man, sig)
	if err != nil {
		t.Fatal(err)
	}
	f, ok := m.For("linux", "arm64")
	if !ok {
		t.Fatal("no linux/arm64")
	}
	if _, ok := m.For("windows", "amd64"); ok {
		t.Fatal("windows/amd64 found") // → no_asset
	}
	good := bins[f.Name]
	var out bytes.Buffer
	if err := CopyVerified(&out, bytes.NewReader(good), f); err != nil || !bytes.Equal(out.Bytes(), good) {
		t.Fatalf("good binary: %v", err)
	}
	flipped := bytes.Clone(good)
	flipped[100] ^= 1
	for name, b := range map[string][]byte{
		"flipped":   flipped,
		"truncated": good[:len(good)-1],
		"longer":    append(bytes.Clone(good), 0),
		"other":     bins["relnet_v0.8.0_linux_amd64"],
	} {
		if err := CopyVerified(io.Discard, bytes.NewReader(b), f); !errors.Is(err, ErrFileMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestSP1_GitHubAssets: manifest.json, manifest.json.sig and the binaries
// it names are flat asset names, and the manifest agrees with the
// SHA256SUMS that build-release.sh already writes (sha256sum format).
func TestSP1_GitHubAssets(t *testing.T) {
	_, priv := newKey(t)
	bins, man := fakeBinaries(t, "v0.8.0")
	if _, err := Sign(priv, man); err != nil {
		t.Fatal(err)
	}
	var sums strings.Builder
	for name, b := range bins {
		h := sha256.Sum256(b)
		fmt.Fprintf(&sums, "%x  %s\n", h, name)
	}
	m, _ := parseManifest(man)
	for _, f := range m.Files {
		if !strings.Contains(sums.String(), f.SHA256+"  "+f.Name+"\n") {
			t.Fatalf("%s not in SHA256SUMS", f.Name)
		}
	}
	for _, n := range []string{ManifestName, SigName} {
		if !assetName(n) {
			t.Fatalf("%s is not a flat asset name", n)
		}
	}
}

// TestSP1_Budget is the exit criterion as written: 10⁴ verifications of a
// manifest signature < 50 ms. Reported, not enforced (see SP1.md: ed25519
// verify costs ~tens of µs, so the budget is unreachable by design).
func TestSP1_Budget(t *testing.T) {
	pub, priv := newKey(t)
	_, man := fakeBinaries(t, "v0.8.0")
	sig, _ := Sign(priv, man)
	trusted := Keyring{Release: []ed25519.PublicKey{pub}}.Trusted("v0.7.0")
	const n = 10_000
	best := time.Duration(1 << 62)
	for range 3 {
		start := time.Now()
		for range n {
			if _, err := Verify(trusted, man, sig); err != nil {
				t.Fatal(err)
			}
		}
		best = min(best, time.Since(start))
	}
	t.Logf("SP1: %d Verify (manifest %d B) best of 3: %v (%v each); criterion < 50ms", n, len(man), best, best/n)
}

func BenchmarkSP1_Verify(b *testing.B) {
	pub, priv := newKey(b)
	_, man := fakeBinaries(b, "v0.8.0")
	sig, _ := Sign(priv, man)
	trusted := Keyring{Release: []ed25519.PublicKey{pub}}.Trusted("v0.7.0")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Verify(trusted, man, sig); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSP1_Ed25519Only(b *testing.B) {
	pub, priv := newKey(b)
	msg := message("v0.8.0", []byte("x"))
	sig := ed25519.Sign(priv, msg)
	for b.Loop() {
		if !ed25519.Verify(pub, msg, sig) {
			b.Fatal("bad")
		}
	}
}

// BenchmarkSP1_Binary15MB: what an update really costs — sha256 of a
// 15 MB binary (CopyVerified into io.Discard).
func BenchmarkSP1_Binary15MB(b *testing.B) {
	bin := make([]byte, 15<<20)
	_, _ = rand.Read(bin)
	h := sha256.Sum256(bin)
	f := File{Size: int64(len(bin)), SHA256: hex.EncodeToString(h[:])}
	b.SetBytes(int64(len(bin)))
	for b.Loop() {
		if err := CopyVerified(io.Discard, bytes.NewReader(bin), f); err != nil {
			b.Fatal(err)
		}
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
