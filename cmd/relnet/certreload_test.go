package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writePair writes a self-signed certificate for cn and its key, with mtime at.
func writePair(t *testing.T, certFile, keyFile, cn string, at time.Time) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{cn}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	for f, b := range map[string]*pem.Block{certFile: {Type: "CERTIFICATE", Bytes: der}, keyFile: {Type: "PRIVATE KEY", Bytes: kd}} {
		if err := os.WriteFile(f, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(f, at, at); err != nil {
			t.Fatal(err)
		}
	}
}

func servedCN(t *testing.T, r *certReloader) string {
	t.Helper()
	c, err := r.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || c == nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.Subject.CommonName
}

// 3.2 (C-07): with -tls-cert the control serves a renewed certificate
// without a restart, looks at the files at most once per interval, and
// keeps the previous pair when the new one does not load.
func TestCertReloader(t *testing.T) {
	d := t.TempDir()
	cert, key := filepath.Join(d, "tls.crt"), filepath.Join(d, "tls.key")
	t0 := time.Now().Add(-time.Hour)
	writePair(t, cert, key, "old.example.com", t0)

	r, err := newCertReloader(cert, key, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r.now = func() time.Time { return now }
	r.checked = now
	if got := servedCN(t, r); got != "old.example.com" {
		t.Fatalf("serves %s", got)
	}

	writePair(t, cert, key, "new.example.com", t0.Add(time.Minute))
	now = now.Add(10 * time.Second)
	if got := servedCN(t, r); got != "old.example.com" {
		t.Fatalf("looked at the files before the interval: %s", got)
	}
	now = now.Add(30 * time.Second)
	if got := servedCN(t, r); got != "new.example.com" {
		t.Fatalf("the renewed certificate is not served: %s", got)
	}

	// Half written: a certificate that does not match its key.
	writePair(t, filepath.Join(d, "other.crt"), filepath.Join(d, "other.key"), "x", t0)
	b, _ := os.ReadFile(filepath.Join(d, "other.crt"))
	if err := os.WriteFile(cert, b, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(cert, t0.Add(2*time.Minute), t0.Add(2*time.Minute))
	now = now.Add(time.Minute)
	if got := servedCN(t, r); got != "new.example.com" {
		t.Fatalf("a broken pair replaced the good one: %s", got)
	}
	// Gone: the last good one stays.
	_ = os.Remove(cert)
	now = now.Add(time.Minute)
	if got := servedCN(t, r); got != "new.example.com" {
		t.Fatalf("a missing file replaced the good one: %s", got)
	}

	if _, err := newCertReloader(cert, key, time.Second); err == nil {
		t.Fatal("started without a certificate")
	}
}
