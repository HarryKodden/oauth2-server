package handlers

import (
	"testing"

	"oauth2-server/pkg/config"
)

func TestMergeUpstreamKeepsPrivateKeyJWT(t *testing.T) {
	local := localDiscoveryMetadata("https://as.example")
	upstream := map[string]interface{}{
		"token_endpoint_auth_methods_supported": []interface{}{
			"client_secret_basic",
			"client_secret_post",
			"none",
		},
		"code_challenge_methods_supported":        []interface{}{"plain", "S256"},
		"id_token_signing_alg_values_supported":  []interface{}{"RS256"},
		"userinfo_signing_alg_values_supported":  []interface{}{"RS256"},
	}

	mergeUpstreamDiscoveryMetadata(local, upstream)
	applyDiscoveryExtensions(local, &config.Config{})

	methods := asStringSlice(local["token_endpoint_auth_methods_supported"])
	if !contains(methods, "private_key_jwt") {
		t.Fatalf("expected private_key_jwt after upstream merge, got %#v", methods)
	}
	if !contains(methods, "client_secret_basic") {
		t.Fatalf("expected upstream client_secret_basic to remain, got %#v", methods)
	}

	pkce := asStringSlice(local["code_challenge_methods_supported"])
	if len(pkce) != 1 || pkce[0] != "S256" {
		t.Fatalf("expected S256-only PKCE (not overwritten by upstream), got %#v", pkce)
	}

	idAlgs := asStringSlice(local["id_token_signing_alg_values_supported"])
	for _, want := range []string{"PS256", "ES256", "RS256"} {
		if !contains(idAlgs, want) {
			t.Fatalf("expected %s in id_token_signing_alg_values_supported, got %#v", want, idAlgs)
		}
	}

	if local["pushed_authorization_request_endpoint"] != "https://as.example/par" {
		t.Fatalf("PAR endpoint = %v", local["pushed_authorization_request_endpoint"])
	}
	if local["authorization_response_iss_parameter_supported"] != true {
		t.Fatal("expected authorization_response_iss_parameter_supported=true")
	}
	if local["require_pushed_authorization_requests"] != true {
		t.Fatal("expected require_pushed_authorization_requests=true")
	}
}
