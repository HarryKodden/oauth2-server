package config

import (
	"encoding/json"
	"fmt"
	"strings"
)

// initialClientJSON is the JSON shape accepted by INITIAL_CLIENTS.
// Field names mirror ClientConfig / dynamic registration where practical.
type initialClientJSON struct {
	ID                                string                   `json:"id"`
	ClientID                          string                   `json:"client_id"`
	Secret                            string                   `json:"secret"`
	ClientSecret                      string                   `json:"client_secret"`
	Name                              string                   `json:"name"`
	Description                       string                   `json:"description"`
	RedirectURIs                      []string                 `json:"redirect_uris"`
	GrantTypes                        []string                 `json:"grant_types"`
	ResponseTypes                     []string                 `json:"response_types"`
	Scopes                            []string                 `json:"scopes"`
	Claims                            []string                 `json:"claims"`
	ForceAuthentication               bool                     `json:"force_authentication"`
	ForceConsent                      bool                     `json:"force_consent"`
	Audience                          []string                 `json:"audience"`
	TokenEndpointAuthMethod           string                   `json:"token_endpoint_auth_method"`
	TokenEndpointAuthSigningAlgorithm string                   `json:"token_endpoint_auth_signing_alg"`
	JwksURI                           string                   `json:"jwks_uri"`
	Jwks                              json.RawMessage          `json:"jwks"`
	Public                            bool                     `json:"public"`
	EnabledFlows                      []string                 `json:"enabled_flows"`
	Enabled                           *bool                    `json:"enabled"`
	AttestationConfig                 *ClientAttestationConfig `json:"attestation_config"`
}

// ParseInitialClientsJSON parses INITIAL_CLIENTS multiline JSON.
// Accepted forms:
//  1. JSON array:  [ { "id": "webapp", ... }, ... ]
//  2. JSON object: { "webapp": { "secret": "...", ... }, ... }
//     Object keys are used as client IDs when the body omits id/client_id.
func ParseInitialClientsJSON(raw string) ([]ClientConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	switch raw[0] {
	case '[':
		return parseInitialClientsArray(raw)
	case '{':
		return parseInitialClientsObject(raw)
	default:
		return nil, fmt.Errorf("INITIAL_CLIENTS: expected JSON array or object, got %q", raw[:1])
	}
}

func parseInitialClientsArray(raw string) ([]ClientConfig, error) {
	var items []initialClientJSON
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return nil, fmt.Errorf("INITIAL_CLIENTS: invalid JSON array: %w", err)
	}
	out := make([]ClientConfig, 0, len(items))
	for i, item := range items {
		client, err := item.toClientConfig("")
		if err != nil {
			return nil, fmt.Errorf("INITIAL_CLIENTS[%d]: %w", i, err)
		}
		out = append(out, client)
	}
	return out, nil
}

func parseInitialClientsObject(raw string) ([]ClientConfig, error) {
	var asMap map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &asMap); err != nil {
		return nil, fmt.Errorf("INITIAL_CLIENTS: invalid JSON object: %w", err)
	}
	if len(asMap) == 0 {
		return nil, nil
	}
	if looksLikeSingleClientObject(asMap) {
		return parseSingleInitialClient(raw)
	}
	return parseInitialClientsMap(asMap)
}

func parseSingleInitialClient(raw string) ([]ClientConfig, error) {
	var item initialClientJSON
	if err := json.Unmarshal([]byte(raw), &item); err != nil {
		return nil, fmt.Errorf("INITIAL_CLIENTS: invalid client object: %w", err)
	}
	client, err := item.toClientConfig("")
	if err != nil {
		return nil, fmt.Errorf("INITIAL_CLIENTS: %w", err)
	}
	return []ClientConfig{client}, nil
}

func parseInitialClientsMap(asMap map[string]json.RawMessage) ([]ClientConfig, error) {
	out := make([]ClientConfig, 0, len(asMap))
	for id, body := range asMap {
		var item initialClientJSON
		if err := json.Unmarshal(body, &item); err != nil {
			return nil, fmt.Errorf("INITIAL_CLIENTS[%s]: invalid client object: %w", id, err)
		}
		client, err := item.toClientConfig(id)
		if err != nil {
			return nil, fmt.Errorf("INITIAL_CLIENTS[%s]: %w", id, err)
		}
		out = append(out, client)
	}
	return out, nil
}

func looksLikeSingleClientObject(fields map[string]json.RawMessage) bool {
	clientFieldHints := []string{
		"id", "client_id", "secret", "client_secret", "redirect_uris",
		"grant_types", "token_endpoint_auth_method", "jwks", "jwks_uri", "public",
	}
	for _, key := range clientFieldHints {
		if _, ok := fields[key]; ok {
			return true
		}
	}
	return false
}

func (item initialClientJSON) toClientConfig(fallbackID string) (ClientConfig, error) {
	id := firstNonEmpty(item.ID, item.ClientID, fallbackID)
	if id == "" {
		return ClientConfig{}, fmt.Errorf("client id is required")
	}

	authMethod := item.defaultTokenAuthMethod()
	grantTypes := defaultStringSlice(item.GrantTypes, []string{"authorization_code", "refresh_token"})
	if item.AttestationConfig != nil && item.AttestationConfig.ClientID == "" {
		item.AttestationConfig.ClientID = id
	}

	return ClientConfig{
		ID:                                id,
		Secret:                            firstNonEmpty(item.Secret, item.ClientSecret),
		Name:                              firstNonEmpty(item.Name, "Initial Client "+id),
		Description:                       item.Description,
		RedirectURIs:                      item.RedirectURIs,
		GrantTypes:                        grantTypes,
		ResponseTypes:                     defaultStringSlice(item.ResponseTypes, []string{"code"}),
		Scopes:                            defaultStringSlice(item.Scopes, []string{"openid", "profile", "email"}),
		Claims:                            item.Claims,
		ForceAuthentication:               item.ForceAuthentication,
		ForceConsent:                      item.ForceConsent,
		Audience:                          item.Audience,
		TokenEndpointAuthMethod:           authMethod,
		TokenEndpointAuthSigningAlgorithm: item.TokenEndpointAuthSigningAlgorithm,
		JwksURI:                           item.JwksURI,
		Jwks:                              item.jwksString(),
		Public:                            item.Public || authMethod == "none",
		EnabledFlows:                      defaultStringSlice(item.EnabledFlows, grantTypes),
		Enabled:                           item.Enabled,
		AttestationConfig:                 item.AttestationConfig,
	}, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func defaultStringSlice(values, defaults []string) []string {
	if len(values) == 0 {
		return defaults
	}
	return values
}

func (item initialClientJSON) defaultTokenAuthMethod() string {
	if item.TokenEndpointAuthMethod != "" {
		return item.TokenEndpointAuthMethod
	}
	if item.Public {
		return "none"
	}
	if item.JwksURI != "" || len(item.Jwks) > 0 {
		return "private_key_jwt"
	}
	return "client_secret_basic"
}

func (item initialClientJSON) jwksString() string {
	if len(item.Jwks) > 0 && string(item.Jwks) != "null" {
		return string(item.Jwks)
	}
	return ""
}

// mergeClientsByID upserts clients into the existing slice (matched by ID).
func mergeClientsByID(existing []ClientConfig, incoming []ClientConfig) []ClientConfig {
	if len(incoming) == 0 {
		return existing
	}
	index := make(map[string]int, len(existing))
	for i, client := range existing {
		index[client.ID] = i
	}
	for _, client := range incoming {
		if i, ok := index[client.ID]; ok {
			existing[i] = client
			continue
		}
		index[client.ID] = len(existing)
		existing = append(existing, client)
	}
	return existing
}
