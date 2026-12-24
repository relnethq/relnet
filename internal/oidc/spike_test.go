package oidc

// M4 F0 spike SP5: can JWS verification for OIDC ID
// tokens be done correctly with the standard library alone (Q5)? A minimal
// verifier (this file only; the real one is stream S's) checks the RFC
// vectors — RFC 7515 A.2 (RS256), A.3 (ES256), RFC 8037 A.4 (EdDSA), the
// RFC 7517 A.1 JWK Set — and refuses the classic attacks: alg none, HS256
// with the RSA key as HMAC secret, unknown kid, truncated signature, crit,
// and keys smuggled in the header (jku, x5u, jwk), which must be ignored.
// Rule under test (PROTOCOL-M4 "OIDC"): the algorithm comes from the JWKS
// key type (RSA → RS256, EC P-256 → ES256, OKP Ed25519 → EdDSA); the
// header's alg must equal it, and nothing else is accepted.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

var b64u = base64.RawURLEncoding

// spikeJWK is a public JWK (RFC 7517) of the three key types allowed.
type spikeJWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type spikeKey struct {
	kid string
	alg string // implied by the key type
	pub crypto.PublicKey
}

// parseJWKS keeps only signing keys of the allowed types; anything else
// (use "enc", other curves, symmetric keys) is skipped.
func parseJWKS(b []byte) ([]spikeKey, error) {
	var set struct {
		Keys []spikeJWK `json:"keys"`
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, err
	}
	var out []spikeKey
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		key, err := k.parse()
		if err != nil {
			return nil, fmt.Errorf("jwk %q: %w", k.Kid, err)
		}
		if key.alg == "" || (k.Alg != "" && k.Alg != key.alg) {
			continue
		}
		out = append(out, key)
	}
	return out, nil
}

func (k spikeJWK) parse() (spikeKey, error) {
	dec := func(s string) ([]byte, error) { return b64u.DecodeString(s) }
	switch k.Kty {
	case "RSA":
		n, err := dec(k.N)
		if err != nil {
			return spikeKey{}, err
		}
		e, err := dec(k.E)
		if err != nil || len(e) > 4 {
			return spikeKey{}, errors.New("bad e")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 {
			return spikeKey{}, errors.New("RSA key under 2048 bits")
		}
		return spikeKey{k.Kid, "RS256", pub}, nil
	case "EC":
		if k.Crv != "P-256" {
			return spikeKey{}, nil
		}
		x, err1 := dec(k.X)
		y, err2 := dec(k.Y)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			return spikeKey{}, errors.New("bad P-256 point")
		}
		// ParseUncompressedPublicKey checks that the point is on the curve.
		raw := append(append([]byte{4}, x...), y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		if err != nil {
			return spikeKey{}, err
		}
		return spikeKey{k.Kid, "ES256", pub}, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return spikeKey{}, nil
		}
		x, err := dec(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return spikeKey{}, errors.New("bad Ed25519 key")
		}
		return spikeKey{k.Kid, "EdDSA", ed25519.PublicKey(x)}, nil
	}
	return spikeKey{}, nil // other key types: ignored
}

// verify checks a compact JWS against keys and returns its payload.
func verify(token string, keys []spikeKey) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	hb, err := b64u.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	var h map[string]json.RawMessage
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	var alg, kid string
	_ = json.Unmarshal(h["alg"], &alg)
	_ = json.Unmarshal(h["kid"], &kid)
	if _, ok := h["crit"]; ok {
		return nil, errors.New("crit header: no extensions are understood")
	}
	// jku, x5u, x5c and jwk are never followed or used: keys come only
	// from the provider's discovered JWKS.
	var cands []spikeKey
	for _, k := range keys {
		if kid == "" || k.kid == kid {
			cands = append(cands, k)
		}
	}
	if len(cands) == 0 {
		return nil, fmt.Errorf("unknown kid %q", kid)
	}
	sig, err := b64u.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	input := []byte(parts[0] + "." + parts[1])
	sum := sha256.Sum256(input)
	for _, k := range cands {
		if alg != k.alg {
			continue // the key decides the algorithm: none, HS256... never match
		}
		var ok bool
		switch pub := k.pub.(type) {
		case *rsa.PublicKey:
			ok = rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil
		case *ecdsa.PublicKey:
			if len(sig) == 64 { // JWS: R || S, 32 bytes each (not ASN.1)
				r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
				ok = ecdsa.Verify(pub, sum[:], r, s)
			}
		case ed25519.PublicKey:
			ok = ed25519.Verify(pub, input, sig)
		}
		if ok {
			return b64u.DecodeString(parts[1])
		}
	}
	return nil, fmt.Errorf("no key verifies this %q token", alg)
}

func join(s string) string { return strings.Join(strings.Fields(s), "") }

// RFC 7515 A.2 (RSA key) and A.3 (EC key), RFC 8037 A.2 (Ed25519).
var (
	rfcRSA = `{"kty":"RSA","n":"` + join(`ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx
           HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs
           D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH
           SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV
           MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8
           NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ`) + `","e":"AQAB"}`
	rfcEC      = `{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`
	rfcEd25519 = `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`

	rfcPayload = `eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ`
	rfcRS256   = "eyJhbGciOiJSUzI1NiJ9." + rfcPayload + "." + join(`
     cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7
     AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4
     BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K
     0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv
     hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB
     p0igcN_IoypGlUPQGe77Rw`)
	rfcES256 = "eyJhbGciOiJFUzI1NiJ9." + rfcPayload + "." + join(`
     DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSA
     pmWQxfKTUJqPP3-Kg6NU1Q`)
	rfcEdDSA = join(`eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCj
   P0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_Mu
   M0KAg`)

	// RFC 7517 A.1: an encryption EC key (skipped) and an RS256 key.
	rfcJWKS = `{"keys":[
	  {"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
	   "y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","use":"enc","kid":"1"},
	  {"kty":"RSA","n":"` + join(`0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx
     4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMs
     tn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2
     QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbI
     SD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqb
     w0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw`) + `","e":"AQAB","alg":"RS256","kid":"2011-04-29"}]}`
)

func set(jwks ...string) []spikeKey {
	keys, err := parseJWKS([]byte(`{"keys":[` + strings.Join(jwks, ",") + `]}`))
	if err != nil {
		panic(err)
	}
	return keys
}

func TestSpikeSP5RFCVectors(t *testing.T) {
	all := set(rfcRSA, rfcEC, rfcEd25519)
	for name, tc := range map[string]struct {
		token, want string
	}{
		"RS256 (RFC 7515 A.2)": {rfcRS256, `{"iss":"joe",` + "\r\n" + ` "exp":1300819380,` + "\r\n" + ` "http://example.com/is_root":true}`},
		"ES256 (RFC 7515 A.3)": {rfcES256, `{"iss":"joe",` + "\r\n" + ` "exp":1300819380,` + "\r\n" + ` "http://example.com/is_root":true}`},
		"EdDSA (RFC 8037 A.4)": {rfcEdDSA, "Example of Ed25519 signing"},
	} {
		got, err := verify(tc.token, all)
		if err != nil || string(got) != tc.want {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	// Each vector verifies only with its own key type.
	if _, err := verify(rfcRS256, set(rfcEC, rfcEd25519)); err == nil {
		t.Error("RS256 token verified without an RSA key")
	}
	if _, err := verify(rfcES256, set(rfcRSA)); err == nil {
		t.Error("ES256 token verified with an RSA key")
	}
}

func TestSpikeSP5JWKSet(t *testing.T) {
	keys, err := parseJWKS([]byte(rfcJWKS))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].kid != "2011-04-29" || keys[0].alg != "RS256" {
		t.Fatalf("RFC 7517 A.1: want only the RS256 signing key, got %+v", keys)
	}
	if n := keys[0].pub.(*rsa.PublicKey).N.BitLen(); n != 2048 {
		t.Fatalf("modulus %d bits", n)
	}
}

// signRS256 signs header.payload with priv (for the attack tokens).
func signRS256(t *testing.T, priv *rsa.PrivateKey, header, payload string) string {
	in := b64u.EncodeToString([]byte(header)) + "." + b64u.EncodeToString([]byte(payload))
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64u.EncodeToString(sig)
}

func rsaJWK(kid string, pub *rsa.PublicKey) string {
	e := big.NewInt(int64(pub.E)).Bytes()
	return fmt.Sprintf(`{"kty":"RSA","kid":%q,"n":%q,"e":%q}`, kid, b64u.EncodeToString(pub.N.Bytes()), b64u.EncodeToString(e))
}

func TestSpikeSP5Attacks(t *testing.T) {
	idp, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	evil, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := set(rsaJWK("k1", &idp.PublicKey))
	payload := `{"iss":"https://idp.example","sub":"1","aud":"relnet"}`
	good := signRS256(t, idp, `{"alg":"RS256","kid":"k1"}`, payload)
	if _, err := verify(good, keys); err != nil {
		t.Fatalf("good token: %v", err)
	}

	der, _ := x509.MarshalPKIXPublicKey(&idp.PublicKey)
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	hs := func(secret []byte) string {
		in := b64u.EncodeToString([]byte(`{"alg":"HS256","kid":"k1"}`)) + "." + b64u.EncodeToString([]byte(payload))
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(in))
		return in + "." + b64u.EncodeToString(m.Sum(nil))
	}
	parts := strings.Split(good, ".")
	evilJWK := rsaJWK("k1", &evil.PublicKey)

	for name, token := range map[string]string{
		"alg none":                  b64u.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`)) + "." + b64u.EncodeToString([]byte(payload)) + ".",
		"alg none, no kid":          b64u.EncodeToString([]byte(`{"alg":"none"}`)) + "." + b64u.EncodeToString([]byte(payload)) + ".",
		"HS256 with the PEM key":    hs(pemKey),
		"HS256 with the DER key":    hs(der),
		"HS256 with the modulus":    hs(idp.PublicKey.N.Bytes()),
		"unknown kid":               signRS256(t, idp, `{"alg":"RS256","kid":"k2"}`, payload),
		"truncated signature":       parts[0] + "." + parts[1] + "." + parts[2][:len(parts[2])-8],
		"empty signature":           parts[0] + "." + parts[1] + ".",
		"tampered payload":          parts[0] + "." + b64u.EncodeToString([]byte(`{"iss":"https://idp.example","sub":"2","aud":"relnet"}`)) + "." + parts[2],
		"crit":                      signRS256(t, idp, `{"alg":"RS256","kid":"k1","crit":["exp"],"exp":1}`, payload),
		"jwk in header (attacker)":  signRS256(t, evil, `{"alg":"RS256","kid":"k1","jwk":`+evilJWK+`}`, payload),
		"jku in header (attacker)":  signRS256(t, evil, `{"alg":"RS256","kid":"k1","jku":"https://evil.example/jwks"}`, payload),
		"x5u in header (attacker)":  signRS256(t, evil, `{"alg":"RS256","kid":"k1","x5u":"https://evil.example/cert"}`, payload),
		"other key, same kid":       signRS256(t, evil, `{"alg":"RS256","kid":"k1"}`, payload),
		"RS256 header on EdDSA key": signRS256(t, idp, `{"alg":"EdDSA","kid":"k1"}`, payload),
		"two parts":                 parts[0] + "." + parts[1],
	} {
		if _, err := verify(token, keys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A key the provider publishes with use "enc" never verifies a token.
	enc := strings.Replace(rsaJWK("k1", &idp.PublicKey), `{"kty"`, `{"use":"enc","kty"`, 1)
	if _, err := verify(good, set(enc)); err == nil {
		t.Error("enc key used for a signature")
	}
	// Small RSA keys are refused when the JWKS is read.
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := parseJWKS([]byte(`{"keys":[` + rsaJWK("s", &small.PublicKey) + `]}`)); err == nil {
		t.Error("1024-bit RSA key accepted")
	}
}
