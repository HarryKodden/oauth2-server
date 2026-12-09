package handlers

import (
	"strings"
	"testing"

	"oauth2-server/pkg/config"

	"github.com/ory/fosite"
)

func TestBuildUserInfoClaims_ProfileScopeIncludesOIDCCKeys(t *testing.T) {
	user := &config.UserConfig{
		ID:       "tester",
		Username: "tester",
		Name:     "EOSC Tester",
		Email:    "tester@eosc.local",
	}
	claims := BuildUserInfoClaims(user, "tester", fosite.Arguments{"openid", "profile"})

	required := []string{
		"sub", "name", "given_name", "family_name", "middle_name", "nickname",
		"preferred_username", "profile", "picture", "website", "gender",
		"birthdate", "zoneinfo", "locale", "updated_at",
	}
	for _, key := range required {
		if _, ok := claims[key]; !ok {
			t.Fatalf("missing profile claim %q; got %#v", key, claims)
		}
	}
	if _, ok := claims["email"]; ok {
		t.Fatalf("email must not be returned without email scope; got %#v", claims)
	}
	if claims["name"] != "EOSC Tester" {
		t.Fatalf("name=%v", claims["name"])
	}
	if claims["given_name"] != "EOSC" {
		t.Fatalf("given_name=%v", claims["given_name"])
	}
	if claims["family_name"] != "Tester" {
		t.Fatalf("family_name=%v", claims["family_name"])
	}
	if claims["preferred_username"] != "tester" {
		t.Fatalf("preferred_username=%v", claims["preferred_username"])
	}
	if _, ok := claims["updated_at"].(int64); !ok {
		t.Fatalf("updated_at should be int64, got %T", claims["updated_at"])
	}
	for _, key := range []string{"middle_name", "profile", "picture", "website", "gender", "birthdate"} {
		s, ok := claims[key].(string)
		if !ok || strings.TrimSpace(s) == "" {
			t.Fatalf("%s must be a non-empty string, got %#v", key, claims[key])
		}
	}
	if claims["birthdate"] != "1990-01-01" {
		t.Fatalf("birthdate default=%v", claims["birthdate"])
	}
}

func TestBuildUserInfoClaims_EmailScope(t *testing.T) {
	user := &config.UserConfig{
		ID:       "tester",
		Username: "tester",
		Name:     "EOSC Tester",
		Email:    "tester@eosc.local",
	}
	claims := BuildUserInfoClaims(user, "tester", fosite.Arguments{"openid", "email"})

	if claims["email"] != "tester@eosc.local" {
		t.Fatalf("email=%v", claims["email"])
	}
	if claims["email_verified"] != true {
		t.Fatalf("email_verified=%v", claims["email_verified"])
	}
	if _, ok := claims["name"]; ok {
		t.Fatalf("name must not be returned without profile scope; got %#v", claims)
	}
}

func TestBuildUserInfoClaims_EntitlementsScope(t *testing.T) {
	user := &config.UserConfig{
		ID:           "tester",
		Username:     "tester",
		Name:         "EOSC Tester",
		Entitlements: []string{"urn:geant:eosc.local:group:testers"},
	}
	claims := BuildUserInfoClaims(user, "tester", fosite.Arguments{"openid", "entitlements"})
	ents, ok := claims["entitlements"].([]string)
	if !ok || len(ents) != 1 || ents[0] != "urn:geant:eosc.local:group:testers" {
		t.Fatalf("entitlements=%#v", claims["entitlements"])
	}
}

func TestSplitDisplayName(t *testing.T) {
	g, f := splitDisplayName("Jane Mary Doe")
	if g != "Jane" || f != "Mary Doe" {
		t.Fatalf("got %q %q", g, f)
	}
	g, f = splitDisplayName("Madonna")
	if g != "Madonna" || f != "" {
		t.Fatalf("got %q %q", g, f)
	}
}
