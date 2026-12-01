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
			"groups": []string{"all-users"},
		})
	}))
	defer srv.Close()

	p := &Proxy{HTTP: srv.Client()}
	ri := &config.RemoteIssuerConfig{
		IssuerURL:             "https://as2.example.org",
		IntrospectionEndpoint: srv.URL,
		ClientID:              "as1",
		ClientSecret:          "s3cret",
		ClaimMapping: config.ClaimMapping{
			Strings: map[string]map[string]string{
				"sub": {"bob": "robert"},
			},
			StringArrays: map[string]map[string][]string{
				"groups": {"all-users": {"users"}},
			},
		},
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
	if out["sub"] != "robert" || out["iss"] != "https://as2.example.org" {
		t.Fatalf("unexpected response: %#v", out)
	}
	groups, _ := out["groups"].([]string)
	if len(groups) != 1 || groups[0] != "users" {
		t.Fatalf("groups mapping: %#v", out["groups"])
	}
}
