package g052

import (
	"oauth2-server/pkg/config"
	"reflect"
	"testing"
)

func TestApplyClaimTransformsValueMapping(t *testing.T) {
	ri := &config.RemoteIssuerConfig{
		ClaimRenaming: map[string]string{
			"weird_groups": "groups",
			"user_id":      "username",
		},
		ClaimMapping: config.ClaimMapping{
			Strings: map[string]map[string]string{
				"sub": {
					"one-sub": "other-sub",
				},
			},
			StringArrays: map[string]map[string][]string{
				"scope": {
					"old": {"new-a", "new-b"},
				},
				"weird_groups": {
					"all-users":     {"users"},
					"special-users": {"admins", "dev"},
				},
				"aud": {
					"api": {"api.read", "api.write"},
				},
			},
		},
		DropClaims: []string{"nonce", "iss"}, // iss must not drop
	}

	out := ApplyClaimTransforms(map[string]interface{}{
		"active":       true,
		"iss":          "https://as2.example.org",
		"sub":          "one-sub",
		"scope":        "openid old profile",
		"aud":          []interface{}{"api", "other"},
		"weird_groups": []interface{}{"all-users", "special-users", "keep"},
		"user_id":      "alice",
		"nonce":        "n1",
		"exp":          float64(99),
	}, ri)

	if out["iss"] != "https://as2.example.org" {
		t.Fatalf("iss changed: %v", out["iss"])
	}
	if out["exp"] != float64(99) {
		t.Fatalf("exp changed: %v", out["exp"])
	}
	if out["sub"] != "other-sub" {
		t.Fatalf("sub mapping: %v", out["sub"])
	}
	if out["scope"] != "openid new-a new-b profile" {
		t.Fatalf("scope mapping: %q", out["scope"])
	}
	aud, ok := out["aud"].([]string)
	if !ok || !reflect.DeepEqual(aud, []string{"api.read", "api.write", "other"}) {
		t.Fatalf("aud mapping: %#v", out["aud"])
	}
	groups, ok := out["groups"].([]string)
	if !ok || !reflect.DeepEqual(groups, []string{"users", "admins", "dev", "keep"}) {
		t.Fatalf("groups mapping/rename: %#v", out["groups"])
	}
	if out["username"] != "alice" {
		t.Fatalf("user_id rename: %#v", out["username"])
	}
	if _, ok := out["nonce"]; ok {
		t.Fatal("nonce should be dropped")
	}
	if _, ok := out["weird_groups"]; ok {
		t.Fatal("weird_groups should be renamed away")
	}
}

func TestApplyClaimTransformsProtectsIss(t *testing.T) {
	ri := &config.RemoteIssuerConfig{
		ClaimRenaming: map[string]string{"iss": "issuer", "sub": "subject"},
		DropClaims:    []string{"iss", "extra"},
		ClaimMapping: config.ClaimMapping{
			Strings: map[string]map[string]string{
				"sub": {"alice": "ALICE"},
			},
		},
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
	// sub is a standard claim: value-mapped, not renamed via claim_renaming
	if out["sub"] != "ALICE" {
		t.Fatalf("sub value map failed: %v", out)
	}
	if _, ok := out["subject"]; ok {
		t.Fatalf("standard sub should not be renamed via claim_renaming: %v", out)
	}
	if _, ok := out["extra"]; ok {
		t.Fatal("extra should be dropped")
	}
}
