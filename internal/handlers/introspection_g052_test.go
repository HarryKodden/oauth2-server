package handlers

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"oauth2-server/pkg/config"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

func jwtWithIss(iss string) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + iss + `","sub":"u"}`))
	return "eyJhbGciOiJub25lIn0." + payload + ".sig"
}

func TestG052UnknownIssuerInactive(t *testing.T) {
	h := &IntrospectionHandler{
		Config: &config.Config{PublicBaseURL: "https://as1.example"},
		Log:    logrus.New(),
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/introspect", strings.NewReader(url.Values{
		"token": {jwtWithIss("https://unknown.example")},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	if !h.tryG052ProxiedIntrospection(rr, req, jwtWithIss("https://unknown.example"), "") {
		t.Fatal("expected handled")
	}
	var body map[string]interface{}
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	if body["active"] != false {
		t.Fatalf("got %#v", body)
	}
}

func TestG052RemoteProxySuccess(t *testing.T) {
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "as1-rs" || pass != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"active": true,
			"iss":    "https://as2.example.org",
			"sub":    "alice",
			"scope":  "openid",
		})
	}))
	defer remote.Close()

	h := &IntrospectionHandler{
		Config: &config.Config{
			PublicBaseURL: "https://as1.example",
			RemoteIssuers: []config.RemoteIssuerConfig{{
				IssuerURL:             "https://as2.example.org",
				IntrospectionEndpoint: remote.URL,
				ClientID:              "as1-rs",
				ClientSecret:          "secret",
				ClaimMapping: config.ClaimMapping{
					Strings: map[string]map[string]string{
						"sub": {"alice": "ALICE"},
					},
				},
			}},
		},
		Log: logrus.New(),
	}

	tok := jwtWithIss("https://as2.example.org")
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/introspect", nil)

	if !h.tryG052ProxiedIntrospection(rr, req, tok, "access_token") {
		t.Fatal("expected handled")
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["active"] != true {
		t.Fatalf("inactive: %#v", body)
	}
	if body["iss"] != "https://as2.example.org" {
		t.Fatalf("iss=%v", body["iss"])
	}
	if body["sub"] != "ALICE" {
		t.Fatalf("claim value mapping failed: %#v", body)
	}
}

func TestLocalProxyResponseForcesLocalIss(t *testing.T) {
	h := &IntrospectionHandler{
		Config: &config.Config{PublicBaseURL: "https://as1.example/"},
		Log:    logrus.New(),
	}
	upstreamPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://idp.upstream","sub":"u1","scope":"openid"}`))
	upstreamAT := "hdr." + upstreamPayload + ".sig"
	mapping := map[string]interface{}{
		"client_id": "rp1",
		"upstream_tokens": map[string]interface{}{
			"access_token": upstreamAT,
			"scope":        "openid profile",
		},
	}
	out := h.buildLocalProxyIntrospectionResponse(mapping, "proxy-at")
	if out["iss"] != "https://as1.example" {
		t.Fatalf("iss=%v", out["iss"])
	}
	if out["sub"] != "u1" {
		t.Fatalf("sub=%v", out["sub"])
	}
}
