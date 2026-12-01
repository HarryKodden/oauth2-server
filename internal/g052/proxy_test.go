package g052

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"oauth2-server/pkg/config"
	"strings"
	"testing"
)

func TestPeekIssuer(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://as2.example.org","sub":"u1"}`))
	tok := "eyJhbGciOiJub25lIn0." + payload + ".sig"
	iss, ok := PeekIssuer(tok)
	if !ok || iss != "https://as2.example.org" {
		t.Fatalf("got %q ok=%v", iss, ok)
	}
	if _, ok := PeekIssuer("opaque-token"); ok {
		t.Fatal("opaque should fail")
	}
}

func TestApplyClaimTransformsProtectsIss(t *testing.T) {
	ri := &config.RemoteIssuerConfig{
		ClaimRenaming: map[string]string{"iss": "issuer", "sub": "subject"},
		DropClaims:    []string{"iss", "extra"},
		ClaimMapping:  map[string]string{"sub": "iss"},
	}
	out := ApplyClaimTransforms(map[string]interface{}{
		"active": true,
		"iss":    "https://as2.example.org",
		"sub":    "alice",
		"extra":  "x",
	}, ri)
	if out["iss"] != "https://as2.example.org" {
		t.Fatalf("iss changed: %v", out["iss"])
	}
	if out["subject"] != "alice" {
		t.Fatalf("sub rename failed: %v", out)
	}
	if _, ok := out["extra"]; ok {
		t.Fatal("extra should be dropped")
	}
}

func TestIntrospectRemoteBasicAuth(t *testing.T) {
	var sawAuth string
	var sawToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		vals, _ := url.ParseQuery(string(body))
		sawToken = vals.Get("token")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"active": true,
			"iss":    "https://as2.example.org",
			"sub":    "bob",
		})
	}))
	defer srv.Close()

	p := &Proxy{HTTP: srv.Client()}
	ri := &config.RemoteIssuerConfig{
		IssuerURL:             "https://as2.example.org",
		IntrospectionEndpoint: srv.URL,
		ClientID:              "as1",
		ClientSecret:          "s3cret",
		ClaimRenaming:         map[string]string{"sub": "subject"},
	}
	out, err := p.IntrospectRemote(context.Background(), ri, "foreign.jwt.token", "access_token")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sawAuth, "Basic ") {
		t.Fatalf("expected basic auth, got %q", sawAuth)
	}
	if sawToken != "foreign.jwt.token" {
		t.Fatalf("token=%q", sawToken)
	}
	if out["subject"] != "bob" || out["iss"] != "https://as2.example.org" {
		t.Fatalf("unexpected response: %#v", out)
	}
}

