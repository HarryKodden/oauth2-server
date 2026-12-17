package handlers

import (
	"encoding/json"
	"net/http"
	"oauth2-server/internal/dpop"
	"oauth2-server/pkg/config"
)

// DiscoveryHandler manages OpenID Connect Discovery requests (/.well-known/openid-configuration)
type DiscoveryHandler struct {
	Configuration *config.Config
}

// NewDiscoveryHandler creates a new discovery handler
func NewDiscoveryHandler(configuration *config.Config) *DiscoveryHandler {
	return &DiscoveryHandler{
		Configuration: configuration,
	}
}

// ServeHTTP handles OpenID Connect Discovery requests
func (h *DiscoveryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")

	upstream, ok := h.proxyUpstreamMetadata(w)
	if !ok {
		return
	}

	baseURL := h.Configuration.GetEffectiveBaseURL(r)
	wellKnown := localDiscoveryMetadata(baseURL)
	applyDiscoveryExtensions(wellKnown, h.Configuration)
	if upstream != nil {
		mergeUpstreamDiscoveryMetadata(wellKnown, upstream)
	}

	json.NewEncoder(w).Encode(wellKnown)
}

func (h *DiscoveryHandler) proxyUpstreamMetadata(w http.ResponseWriter) (map[string]interface{}, bool) {
	if !h.Configuration.IsProxyMode() {
		return nil, true
	}
	upstream := h.Configuration.UpstreamProvider.Metadata
	if upstream == nil {
		http.Error(w, "Internal server error: No upstream metadata", http.StatusInternalServerError)
		return nil, false
	}
	return upstream, true
}

func applyDiscoveryExtensions(wellKnown map[string]interface{}, cfg *config.Config) {
	// RFC 9207 — always advertise issuer in authorization responses
	wellKnown["authorization_response_iss_parameter_supported"] = true
	// RFC 9126 — PAR is required for FAPI2 / modern AS profiles
	wellKnown["require_pushed_authorization_requests"] = true

	if cfg.DPoP != nil && cfg.DPoP.Enabled {
		wellKnown["dpop_signing_alg_values_supported"] = dpop.SupportedAlgs
		if cfg.DPoP.NonceRequired {
			wellKnown["dpop_nonce_required"] = true
		}
	}
	if cfg.CIMD != nil && cfg.CIMD.Enabled {
		wellKnown["client_id_metadata_document_supported"] = true
	}
}

func copyUpstreamDiscoveryKey(wellKnown, upstream map[string]interface{}, key string) {
	if v, ok := upstream[key]; ok {
		wellKnown[key] = v
	}
}

func mergeUpstreamDiscoveryMetadata(wellKnown, upstream map[string]interface{}) {
	for _, key := range []string{
		"scopes_supported",
		"claims_supported",
		"response_types_supported",
		// code_challenge_methods_supported: keep local (S256) — do not overwrite with upstream
		"subject_types_supported",
		// id_token / userinfo signing algs: union below (must keep PS256/ES256 for FAPI2)
		"id_token_encryption_alg_values_supported",
		"id_token_encryption_enc_values_supported",
		"response_modes_supported",
		// token_endpoint_auth_methods_supported: union below (must keep private_key_jwt)
		"acr_values_supported",
		"display_values_supported",
		"claim_types_supported",
		"claims_locales_supported",
		"ui_locales_supported",
	} {
		copyUpstreamDiscoveryKey(wellKnown, upstream, key)
	}
	// Union local capabilities with upstream so proxy mode does not drop AS-local methods/algs
	mergeStringSliceUnion(wellKnown, upstream, "token_endpoint_auth_methods_supported")
	mergeStringSliceUnion(wellKnown, upstream, "token_endpoint_auth_signing_alg_values_supported")
	mergeStringSliceUnion(wellKnown, upstream, "introspection_endpoint_auth_signing_alg_values_supported")
	mergeStringSliceUnion(wellKnown, upstream, "id_token_signing_alg_values_supported")
	mergeStringSliceUnion(wellKnown, upstream, "userinfo_signing_alg_values_supported")
	mergeUpstreamGrantTypes(wellKnown, upstream)
}

func asStringSlice(v interface{}) []string {
	switch vals := v.(type) {
	case []string:
		out := make([]string, len(vals))
		copy(out, vals)
		return out
	case []interface{}:
		out := make([]string, 0, len(vals))
		for _, item := range vals {
			s, ok := item.(string)
			if !ok {
				continue
			}
			out = append(out, s)
		}
		return out
	default:
		return nil
	}
}

// mergeStringSliceUnion keeps local values and adds any upstream entries not already present.
func mergeStringSliceUnion(wellKnown, upstream map[string]interface{}, key string) {
	local := asStringSlice(wellKnown[key])
	up := asStringSlice(upstream[key])
	if len(up) == 0 {
		return
	}
	merged := append([]string{}, local...)
	for _, item := range up {
		if !contains(merged, item) {
			merged = append(merged, item)
		}
	}
	wellKnown[key] = merged
}

func mergeUpstreamGrantTypes(wellKnown, upstream map[string]interface{}) {
	upstreamGrantTypes := asStringSlice(upstream["grant_types_supported"])
	if len(upstreamGrantTypes) == 0 {
		return
	}
	mergedGrantTypes := append([]string{}, upstreamGrantTypes...)
	if !contains(mergedGrantTypes, "urn:ietf:params:oauth:grant-type:token-exchange") {
		mergedGrantTypes = append(mergedGrantTypes, "urn:ietf:params:oauth:grant-type:token-exchange")
	}
	wellKnown["grant_types_supported"] = mergedGrantTypes
}

func localDiscoveryMetadata(baseURL string) map[string]interface{} {
	return map[string]interface{}{
		"issuer":                                baseURL,
		"authorization_endpoint":                baseURL + "/authorize",
		"pushed_authorization_request_endpoint": baseURL + "/par",
		"token_endpoint":                        baseURL + "/token",
		"jwks_uri":                              baseURL + "/.well-known/jwks.json",
		"registration_endpoint":                 baseURL + "/register",
		"revocation_endpoint":                   baseURL + "/revoke",
		"introspection_endpoint":                baseURL + "/introspect",
		"userinfo_endpoint":                     baseURL + "/userinfo",
		"authorization_introspection_endpoint":  baseURL + "/authorization-introspection",
		"device_authorization_endpoint":         baseURL + "/device/authorize",
		"device_verification_uri":               baseURL + "/device",
		"device_verification_uri_complete":      baseURL + "/device?user_code={user_code}",
		"scopes_supported": []string{
			"openid", "profile", "email", "offline_access",
			"api:read", "api:write", "admin",
		},
		"response_types_supported": []string{
			"code", "token", "id_token",
			"code token", "code id_token", "token id_token",
			"code token id_token",
		},
		"grant_types_supported": []string{
			"authorization_code",
			"client_credentials",
			"refresh_token",
			"urn:ietf:params:oauth:grant-type:device_code",
			"urn:ietf:params:oauth:grant-type:token-exchange",
		},
		"token_exchange_grant_types_supported": []string{
			"urn:ietf:params:oauth:grant-type:token-exchange",
		},
		"subject_token_types_supported": []string{
			"urn:ietf:params:oauth:token-type:access_token",
			"urn:ietf:params:oauth:token-type:refresh_token",
			"urn:ietf:params:oauth:token-type:id_token",
		},
		"actor_token_types_supported": []string{
			"urn:ietf:params:oauth:token-type:access_token",
		},
		"token_endpoint_auth_methods_supported": []string{
			"client_secret_basic",
			"client_secret_post",
			"private_key_jwt",
			"client_secret_jwt",
			"none",
		},
		"token_endpoint_auth_signing_alg_values_supported": []string{
			"RS256", "RS384", "RS512",
			"ES256", "ES384", "ES512",
			"PS256", "PS384", "PS512",
			"HS256", "HS384", "HS512",
		},
		"introspection_endpoint_auth_methods_supported": []string{
			"client_secret_basic",
			"client_secret_post",
			"private_key_jwt",
			"client_secret_jwt",
			"none",
		},
		"introspection_endpoint_auth_signing_alg_values_supported": []string{
			"RS256", "RS384", "RS512",
			"ES256", "ES384", "ES512",
			"PS256", "PS384", "PS512",
			"HS256", "HS384", "HS512",
		},
		"code_challenge_methods_supported": []string{
			"S256",
		},
		"authorization_response_iss_parameter_supported": true,
		"require_pushed_authorization_requests":          true,
		"subject_types_supported": []string{
			"public", "pairwise",
		},
		"id_token_signing_alg_values_supported": []string{
			"PS256", "ES256", "RS256",
		},
		"id_token_encryption_alg_values_supported": []string{
			"RSA1_5", "RSA-OAEP", "A128KW", "A192KW", "A256KW",
		},
		"id_token_encryption_enc_values_supported": []string{
			"A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512",
			"A128GCM", "A192GCM", "A256GCM",
		},
		"userinfo_signing_alg_values_supported": []string{
			"PS256", "ES256", "RS256",
		},
		"request_object_signing_alg_values_supported": []string{
			"RS256", "HS256",
		},
		"response_modes_supported": []string{
			"query", "fragment", "form_post",
		},
		"claims_supported": []string{
			"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce",
			"name", "given_name", "family_name", "middle_name", "nickname",
			"preferred_username", "profile", "picture", "website",
			"email", "email_verified", "gender", "birthdate", "zoneinfo",
			"locale", "phone_number", "phone_number_verified", "address",
			"updated_at",
		},
		"claims_parameter_supported":            true,
		"request_parameter_supported":           true,
		"request_uri_parameter_supported":       false,
		"require_request_uri_registration":      false,
		"claims_locales_supported":              []string{"en-US", "en-GB", "de-DE", "fr-FR"},
		"ui_locales_supported":                  []string{"en-US", "en-GB", "de-DE", "fr-FR"},
		"display_values_supported":              []string{"page", "popup", "touch", "wap"},
		"acr_values_supported":                  []string{"0", "1", "2"},
		"frontchannel_logout_supported":         true,
		"frontchannel_logout_session_supported": true,
		"backchannel_logout_supported":          false,
		"backchannel_logout_session_supported":  false,
		"revocation_endpoint_auth_methods_supported": []string{
			"client_secret_basic", "client_secret_post",
			"private_key_jwt", "client_secret_jwt",
		},
		"op_policy_uri": baseURL + "/policy",
		"op_tos_uri":    baseURL + "/terms",
	}
}
