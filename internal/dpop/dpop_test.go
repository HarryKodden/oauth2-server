package dpop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func newECProof(t *testing.T, claims map[string]interface{}) (proof string, jkt string, priv *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	jwk := &jose.JSONWebKey{Key: &priv.PublicKey, Algorithm: string(jose.ES256), Use: "sig"}
	jkt, err = Thumbprint(jwk)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: priv}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"typ": JWTType,
			"jwk": jwk,
		},
	})
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	serialized, err := obj.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return serialized, jkt, priv
}

func TestVerifyValidProof(t *testing.T) {
	v := NewVerifier(2 * time.Minute)
	htu := "https://as.example.com/token"
	proof, jkt, _ := newECProof(t, map[string]interface{}{
		"jti": "proof-1",
		"htm": http.MethodPost,
		"htu": htu,
		"iat": time.Now().Unix(),
	})

	got, err := v.Verify(proof, http.MethodPost, htu, "")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.JKT != jkt {
		t.Fatalf("jkt = %s, want %s", got.JKT, jkt)
	}
}

func TestVerifyReplayRejected(t *testing.T) {
	v := NewVerifier(2 * time.Minute)
	htu := "https://as.example.com/token"
	proof, _, _ := newECProof(t, map[string]interface{}{
		"jti": "replay-jti",
		"htm": http.MethodPost,
		"htu": htu,
		"iat": time.Now().Unix(),
	})
	if _, err := v.Verify(proof, http.MethodPost, htu, ""); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	if _, err := v.Verify(proof, http.MethodPost, htu, ""); err == nil {
		t.Fatal("expected replay error")
	}
}

func TestVerifyHTMMismatch(t *testing.T) {
	v := NewVerifier(2 * time.Minute)
	htu := "https://as.example.com/token"
	proof, _, _ := newECProof(t, map[string]interface{}{
		"jti": "htm-1",
		"htm": http.MethodPost,
		"htu": htu,
		"iat": time.Now().Unix(),
	})
	if _, err := v.Verify(proof, http.MethodGet, htu, ""); err == nil {
		t.Fatal("expected htm mismatch")
	}
}

func TestVerifyATH(t *testing.T) {
	v := NewVerifier(2 * time.Minute)
	htu := "https://as.example.com/userinfo"
	token := "access-token-value"
	good, _, _ := newECProof(t, map[string]interface{}{
		"jti": "ath-good",
		"htm": http.MethodGet,
		"htu": htu,
		"iat": time.Now().Unix(),
		"ath": AccessTokenHash(token),
	})
	if _, err := v.Verify(good, http.MethodGet, htu, token); err != nil {
		t.Fatalf("verify with ath: %v", err)
	}
	bad, _, _ := newECProof(t, map[string]interface{}{
		"jti": "ath-bad",
		"htm": http.MethodGet,
		"htu": htu,
		"iat": time.Now().Unix(),
		"ath": AccessTokenHash(token),
	})
	if _, err := v.Verify(bad, http.MethodGet, htu, "other-token"); err == nil {
		t.Fatal("expected ath mismatch for wrong token")
	}
}

func TestVerifyHeaderAndHTTPURI(t *testing.T) {
	v := NewVerifier(2 * time.Minute)
	base := "https://as.example.com"
	htu := HTTPURI(base, "/token")
	proof, _, _ := newECProof(t, map[string]interface{}{
		"jti": "hdr-1",
		"htm": http.MethodPost,
		"htu": htu,
		"iat": time.Now().Unix(),
	})
	req := httptest.NewRequest(http.MethodPost, "https://as.example.com/token?x=1", nil)
	req.Header.Set(HeaderName, proof)
	got, err := v.VerifyHeader(req, HTTPURIFromRequest(base, req), "")
	if err != nil {
		t.Fatalf("VerifyHeader: %v", err)
	}
	if got.HTM != http.MethodPost {
		t.Fatalf("htm = %s", got.HTM)
	}
}

func TestVerifyHeaderRejectsMultipleDPoP(t *testing.T) {
	v := NewVerifier(2 * time.Minute)
	htu := "https://as.example.com/userinfo"
	p1, _, _ := newECProof(t, map[string]interface{}{
		"jti": "m1", "htm": http.MethodGet, "htu": htu, "iat": time.Now().Unix(),
	})
	p2, _, _ := newECProof(t, map[string]interface{}{
		"jti": "m2", "htm": http.MethodGet, "htu": htu, "iat": time.Now().Unix(),
	})
	req := httptest.NewRequest(http.MethodGet, htu, nil)
	req.Header.Add(HeaderName, p1)
	req.Header.Add(HeaderName, p2)
	if _, err := v.VerifyHeader(req, htu, ""); err != ErrMultipleProofs {
		t.Fatalf("expected ErrMultipleProofs, got %v", err)
	}
}

func TestHTUEqualDefaultPort(t *testing.T) {
	if !htuEqual("https://as.example.com:443/userinfo", "https://as.example.com/userinfo") {
		t.Fatal("expected :443 https default port to match")
	}
	if !htuEqual("http://as.example.com:80/userinfo", "http://as.example.com/userinfo") {
		t.Fatal("expected :80 http default port to match")
	}
	if htuEqual("https://as.example.com:8443/userinfo", "https://as.example.com/userinfo") {
		t.Fatal("non-default port must not match")
	}
}

func TestRS256Rejected(t *testing.T) {
	for _, a := range SupportedAlgs {
		if strings.EqualFold(a, "RS256") {
			t.Fatal("RS256 must not be in SupportedAlgs for FAPI2")
		}
	}
	if isSupportedAlg("RS256") {
		t.Fatal("RS256 must be unsupported")
	}
}
func TestHTTPURIFromRequestPrefersPublicBaseURL(t *testing.T) {
	// Behind TLS termination the Go server often sees plain http; clients use https.
	req := httptest.NewRequest(http.MethodPost, "http://oauth2-server.example/token", nil)
	req.Host = "oauth2-server.example"
	got := HTTPURIFromRequest("https://oauth2-server.example", req)
	want := "https://oauth2-server.example/token"
	if got != want {
		t.Fatalf("HTTPURIFromRequest = %q, want %q", got, want)
	}
}

func TestParseAuthorization(t *testing.T) {
	scheme, token, ok := ParseAuthorization("DPoP abc.def.ghi")
	if !ok || scheme != "DPoP" || token != "abc.def.ghi" {
		t.Fatalf("got %s %s %v", scheme, token, ok)
	}
	if _, _, ok := ParseAuthorization("Bearer"); ok {
		t.Fatal("expected failure")
	}
}

func TestAccessTokenHashStable(t *testing.T) {
	h1 := AccessTokenHash("tok")
	h2 := AccessTokenHash("tok")
	if h1 != h2 || h1 == "" {
		t.Fatalf("hash unstable: %s %s", h1, h2)
	}
	// Sanity: known encoding length for sha256 base64url without padding
	if len(h1) != base64.RawURLEncoding.EncodedLen(32) {
		t.Fatalf("unexpected hash length %d", len(h1))
	}
}

func TestNonceRequired(t *testing.T) {
	v := NewVerifier(2 * time.Minute)
	v.RequireNonce = true
	htu := "https://as.example/token"
	proof, _, _ := newECProof(t, map[string]interface{}{
		"jti": "n1",
		"htm": "POST",
		"htu": htu,
		"iat": float64(time.Now().Unix()),
	})
	_, err := v.Verify(proof, "POST", htu, "")
	if err != ErrUseNonce {
		t.Fatalf("expected ErrUseNonce, got %v", err)
	}

	nonce := v.Nonces.Issue()
	proof2, _, _ := newECProof(t, map[string]interface{}{
		"jti":   "n2",
		"htm":   "POST",
		"htu":   htu,
		"iat":   float64(time.Now().Unix()),
		"nonce": nonce,
	})
	if _, err := v.Verify(proof2, "POST", htu, ""); err != nil {
		t.Fatalf("expected success with nonce: %v", err)
	}

	// Replay of same nonce must fail
	proof3, _, _ := newECProof(t, map[string]interface{}{
		"jti":   "n3",
		"htm":   "POST",
		"htu":   htu,
		"iat":   float64(time.Now().Unix()),
		"nonce": nonce,
	})
	_, err = v.Verify(proof3, "POST", htu, "")
	if err != ErrUseNonce {
		t.Fatalf("expected ErrUseNonce on reused nonce, got %v", err)
	}
}

func TestExtractJKTFromProof(t *testing.T) {
	proof, jkt, _ := newECProof(t, map[string]interface{}{
		"jti": "e1",
		"htm": "GET",
		"htu": "https://as.example/authorize",
		"iat": float64(time.Now().Unix()),
	})
	got, err := ExtractJKTFromProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	if got != jkt {
		t.Fatalf("jkt mismatch: got %s want %s", got, jkt)
	}
}
