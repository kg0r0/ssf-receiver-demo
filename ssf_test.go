package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func signJWT(t *testing.T, key *rsa.PrivateKey, kid, alg string, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signing := enc(map[string]string{"alg": alg, "kid": kid, "typ": "secevent+jwt"}) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifySET(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	r := NewReceiver("x")
	r.Config.Issuer = "https://ssf.caep.dev"
	r.keys["k1"] = &key.PublicKey

	good := map[string]any{"iss": "https://ssf.caep.dev", "jti": "1", "events": map[string]any{}}

	if _, err := r.VerifySET(signJWT(t, key, "k1", "RS256", good)); err != nil {
		t.Errorf("valid SET rejected: %v", err)
	}
	if _, err := r.VerifySET(signJWT(t, key, "k1", "RS256", map[string]any{"iss": "https://evil.example"})); err == nil {
		t.Error("wrong issuer accepted")
	}
	if _, err := r.VerifySET(signJWT(t, key, "k1", "none", good)); err == nil {
		t.Error("unsupported alg accepted")
	}

	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := r.VerifySET(signJWT(t, other, "k1", "RS256", good)); err == nil {
		t.Error("bad signature accepted")
	}
}
