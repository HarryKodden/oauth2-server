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
	if cfg.DPoP != nil && cfg.DPoP.Enabled {
		wellKnown["dpop_signing_alg_values_supported"] = dpop.SupportedAlgs
		if cfg.DPoP.NonceRequired {
			wellKnown["dpop_nonce_required"] = true
		}
	}
	if cfg.CIMD.Enabled {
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
		"code_challenge_methods_supported",
		"subject_types_supported",
		"id_token_signing_alg_values_supported",
		"id_token_encryption_alg_values_supported",
		"id_token_encryption_enc_values_supported",
		"userinfo_signing_alg_values_supported",
		"response_modes_supported",
		"token_endpoint_auth_methods_supported",
		"token_endpoint_auth_signing_alg_values_supported",
		"introspection_endpoint_auth_signing_alg_values_supported",
		"acr_values_supported",
		"display_values_supported",
		"claim_types_supported",
		"claims_locales_supported",
		"ui_locales_supported",
	} {
		copyUpstreamDiscoveryKey(wellKnown, upstream, key)
	}
	mergeUpstreamGrantTypes(wellKnown, upstream)
}

func mergeUpstreamGrantTypes(wellKnown, upstream map[string]interface{}) {
	upstreamGrantTypes, ok := upstream["grant_types_supported"]
	if !ok {
		return
	}
	grantTypesList, ok := upstreamGrantTypes.([]interface{})
	if !ok {
		return
	}
	mergedGrantTypes := make([]string, 0, len(grantTypesList)+1)
	for _, gt := range grantTypesList {
		gtStr, ok := gt.(string)
		if !ok {
			continue
		}
		mergedGrantTypes = append(mergedGrantTypes, gtStr)
	}
	if !contains(mergedGrantTypes, "urn:ietf:params:oauth:grant-type:token-exchange") {
		mergedGrantTypes = append(mergedGrantTypes, "urn:ietf:params:oauth:grant-type:token-exchange")
	}
	wellKnown["grant_types_supported"] = mergedGrantTypes
}

func localDiscoveryMetadata(baseURL string) map[string]interface{} {
	return map[string]interface{}{
		"issuer":                                baseURL,
		"authorization_endpoint":                baseURL + "/authorize",
		"pushed_authorization_request_endpoint": baseURL + "/authorize",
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
			"plain", "S256",
		},
		"subject_types_supported": []string{
			"public", "pairwise",
		},
		"id_token_signing_alg_values_supported": []string{
			"RS256", "HS256",
		},
		"id_token_encryption_alg_values_supported": []string{
			"RSA1_5", "RSA-OAEP", "A128KW", "A192KW", "A256KW",
		},
		"id_token_encryption_enc_values_supported": []string{
			"A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512",
			"A128GCM", "A192GCM", "A256GCM",
		},
		"userinfo_signing_alg_values_supported": []string{
			"RS256", "HS256",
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
