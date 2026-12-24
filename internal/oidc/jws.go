package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// The closed list of algorithms (Q5). The algorithm of a token is decided
// by the JWKS key type, never by its header: RSA → RS256, EC P-256 →
// ES256, OKP Ed25519 → EdDSA.
const (
	algRS256 = "RS256"
	algES256 = "ES256"
	algEdDSA = "EdDSA"
)

const (
	minRSABits = 2048
	maxRSABits = 8192
)

// verifyKey is a usable public signing key of the provider's JWKS.
type verifyKey struct {
	kid string
	alg string // implied by the key type
	pub crypto.PublicKey
}

// jwkJSON is a JWK (RFC 7517) as published in a JWKS.
type jwkJSON struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	Alg    string   `json:"alg"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
}

// parseKeySet keeps the signing keys of the allowed types. Keys for
// encryption (use "enc", key_ops without "verify"), other types or curves,
// and keys whose alg disagrees with their type are skipped; a malformed
// key of an allowed type, or an RSA key under 2048 bits, is an error.
func parseKeySet(b []byte) ([]verifyKey, error) {
	var set struct {
		Keys []jwkJSON `json:"keys"`
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, err
	}
	var out []verifyKey
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.KeyOps != nil && !contains(k.KeyOps, "verify") {
			continue
		}
		key, ok, err := k.parse()
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", k.Kid, err)
		}
		if !ok || (k.Alg != "" && k.Alg != key.alg) {
			continue
		}
		out = append(out, key)
	}
	return out, nil
}

// parse returns the key, or ok=false for a type relnet does not use.
func (k jwkJSON) parse() (verifyKey, bool, error) {
	switch k.Kty {
	case "RSA":
		n, err := b64url.DecodeString(k.N)
		if err != nil || len(n) == 0 || n[0] == 0 {
			return verifyKey{}, false, errors.New("bad RSA modulus")
		}
		e, err := b64url.DecodeString(k.E)
		if err != nil || len(e) == 0 || len(e) > 4 {
			return verifyKey{}, false, errors.New("bad RSA exponent")
		}
		ev := new(big.Int).SetBytes(e).Int64()
		if ev < 3 || ev%2 == 0 {
			return verifyKey{}, false, errors.New("bad RSA exponent")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(ev)}
		if bits := pub.N.BitLen(); bits < minRSABits || bits > maxRSABits {
			return verifyKey{}, false, fmt.Errorf("RSA key of %d bits (allowed %d-%d)", bits, minRSABits, maxRSABits)
		}
		return verifyKey{k.Kid, algRS256, pub}, true, nil
	case "EC":
		if k.Crv != "P-256" {
			return verifyKey{}, false, nil
		}
		x, err1 := b64url.DecodeString(k.X)
		y, err2 := b64url.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			return verifyKey{}, false, errors.New("bad P-256 point")
		}
		// Checks that the point is on the curve.
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return verifyKey{}, false, err
		}
		return verifyKey{k.Kid, algES256, pub}, true, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return verifyKey{}, false, nil
		}
		x, err := b64url.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return verifyKey{}, false, errors.New("bad Ed25519 key")
		}
		return verifyKey{k.Kid, algEdDSA, ed25519.PublicKey(x)}, true, nil
	}
	return verifyKey{}, false, nil
}

// jwsHeader is the protected header of a compact JWS.
type jwsHeader struct {
	Alg string
	Kid string
}

// parseJWSHeader reads the header of a compact JWS and refuses what relnet
// never accepts: anything but three parts, crit, and keys or key URLs in
// the header (jwk, jku, x5u, x5c).
func parseJWSHeader(token string) (jwsHeader, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return jwsHeader{}, fmt.Errorf("%w: not a compact JWS", ErrInvalidToken)
	}
	hb, err := b64url.DecodeString(parts[0])
	if err != nil {
		return jwsHeader{}, fmt.Errorf("%w: header encoding", ErrInvalidToken)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(hb, &raw); err != nil {
		return jwsHeader{}, fmt.Errorf("%w: header: %v", ErrInvalidToken, err)
	}
	for _, f := range []string{"crit", "jwk", "jku", "x5u", "x5c", "b64"} {
		if _, ok := raw[f]; ok {
			return jwsHeader{}, fmt.Errorf("%w: header parameter %q is not accepted", ErrInvalidToken, f)
		}
	}
	var h jwsHeader
	if err := json.Unmarshal(raw["alg"], &h.Alg); err != nil {
		return jwsHeader{}, fmt.Errorf("%w: missing alg", ErrInvalidToken)
	}
	if k, ok := raw["kid"]; ok {
		if err := json.Unmarshal(k, &h.Kid); err != nil {
			return jwsHeader{}, fmt.Errorf("%w: malformed kid", ErrInvalidToken)
		}
	}
	switch h.Alg {
	case algRS256, algES256, algEdDSA:
	default:
		return jwsHeader{}, fmt.Errorf("%w: algorithm %q is not accepted", ErrInvalidToken, h.Alg)
	}
	return h, nil
}

// verifyJWS checks the signature of token (header h) with the candidate
// keys and returns the decoded payload. The header's alg must equal the
// algorithm of the key's type.
func verifyJWS(token string, h jwsHeader, keys []verifyKey) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: not a compact JWS", ErrInvalidToken)
	}
	sig, err := b64url.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return nil, fmt.Errorf("%w: signature encoding", ErrInvalidToken)
	}
	input := []byte(parts[0] + "." + parts[1])
	sum := sha256.Sum256(input)
	for _, k := range keys {
		if k.alg != h.Alg {
			continue
		}
		var ok bool
		switch pub := k.pub.(type) {
		case *rsa.PublicKey:
			ok = rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil
		case *ecdsa.PublicKey:
			if len(sig) == 64 { // R || S, 32 bytes each (not ASN.1)
				r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
				ok = ecdsa.Verify(pub, sum[:], r, s)
			}
		case ed25519.PublicKey:
			ok = ed25519.Verify(pub, input, sig)
		}
		if ok {
			payload, err := b64url.DecodeString(parts[1])
			if err != nil {
				return nil, fmt.Errorf("%w: payload encoding", ErrInvalidToken)
			}
			return payload, nil
		}
	}
	return nil, fmt.Errorf("%w: bad signature", ErrInvalidToken)
}

// RandomString returns n random bytes, base64url without padding (n=32:
// 43 characters).
func RandomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b64url.EncodeToString(b)
}
