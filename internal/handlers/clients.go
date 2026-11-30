package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"oauth2-server/internal/store/types"
	"oauth2-server/pkg/config"
	"strings"
	"time"

	"github.com/ory/fosite"
	"gopkg.in/yaml.v3"
)

// ClientMetadata represents the client registration request
type ClientMetadata struct {
	ClientID                          string                          `json:"client_id,omitempty"`
	ClientSecret                      string                          `json:"client_secret,omitempty"`
	RedirectURIs                      []string                        `json:"redirect_uris"`
	TokenEndpointAuthMethod           string                          `json:"token_endpoint_auth_method,omitempty"`
	TokenEndpointAuthSigningAlgorithm string                          `json:"token_endpoint_auth_signing_alg,omitempty"`
	GrantTypes                        []string                        `json:"grant_types,omitempty"`
	ResponseTypes                     []string                        `json:"response_types,omitempty"`
	ClientName                        string                          `json:"client_name,omitempty"`
	ClientURI                         string                          `json:"client_uri,omitempty"`
	LogoURI                           string                          `json:"logo_uri,omitempty"`
	Scope                             string                          `json:"scope,omitempty"`
	Claims                            string                          `json:"claims,omitempty"`
	Contacts                          []string                        `json:"contacts,omitempty"`
	TermsOfServiceURI                 string                          `json:"tos_uri,omitempty"`
	PolicyURI                         string                          `json:"policy_uri,omitempty"`
	JwksURI                           string                          `json:"jwks_uri,omitempty"`
	Jwks                              json.RawMessage                 `json:"jwks,omitempty"`
	SoftwareID                        string                          `json:"software_id,omitempty"`
	SoftwareVersion                   string                          `json:"software_version,omitempty"`
	ForceAuthentication               bool                            `json:"force_authentication,omitempty"`
	ForceConsent                      bool                            `json:"force_consent,omitempty"`
	Audience                          []string                        `json:"audience,omitempty"`
	AttestationConfig                 *config.ClientAttestationConfig `json:"attestation_config,omitempty"`
	Public                            bool                            `json:"public,omitempty"`
}

// ClientResponse represents the client registration response
type ClientResponse struct {
	ClientID                          string                          `json:"client_id"`
	ClientSecret                      string                          `json:"client_secret,omitempty"`
	ClientSecretExpiresAt             int64                           `json:"client_secret_expires_at"`
	RegistrationAccessToken           string                          `json:"registration_access_token,omitempty"`
	RegistrationClientURI             string                          `json:"registration_client_uri,omitempty"`
	ClientIdIssuedAt                  int64                           `json:"client_id_issued_at"`
	RedirectURIs                      []string                        `json:"redirect_uris"`
	TokenEndpointAuthMethod           string                          `json:"token_endpoint_auth_method,omitempty"`
	TokenEndpointAuthSigningAlgorithm string                          `json:"token_endpoint_auth_signing_alg,omitempty"`
	GrantTypes                        []string                        `json:"grant_types,omitempty"`
	ResponseTypes                     []string                        `json:"response_types,omitempty"`
	ClientName                        string                          `json:"client_name,omitempty"`
	ClientURI                         string                          `json:"client_uri,omitempty"`
	LogoURI                           string                          `json:"logo_uri,omitempty"`
	Scope                             string                          `json:"scope,omitempty"`
	Claims                            string                          `json:"claims,omitempty"`
	Contacts                          []string                        `json:"contacts,omitempty"`
	TermsOfServiceURI                 string                          `json:"tos_uri,omitempty"`
	PolicyURI                         string                          `json:"policy_uri,omitempty"`
	JwksURI                           string                          `json:"jwks_uri,omitempty"`
	Jwks                              json.RawMessage                 `json:"jwks,omitempty"`
	SoftwareID                        string                          `json:"software_id,omitempty"`
	SoftwareVersion                   string                          `json:"software_version,omitempty"`
	ForceAuthentication               bool                            `json:"force_authentication,omitempty"`
	ForceConsent                      bool                            `json:"force_consent,omitempty"`
	Audience                          []string                        `json:"audience,omitempty"`
	AttestationConfig                 *config.ClientAttestationConfig `json:"attestation_config,omitempty"`
	Public                            bool                            `json:"public,omitempty"`
}

// HandleClients handles client management requests (GET, PUT, PATCH, DELETE)
func (h *RegistrationHandler) HandleClients(w http.ResponseWriter, r *http.Request) {
	// Parse the path to extract client ID if present
	remaining := strings.TrimPrefix(r.URL.Path, "/clients")
	var clientID string
	if remaining == "" || remaining == "/" {
		clientID = ""
	} else if strings.HasPrefix(remaining, "/") {
		clientID = strings.TrimPrefix(remaining, "/")
		h.log.Printf("🔍 [CLIENTS] Client ID from path: %s", clientID)
	} else {
		// This shouldn't happen with proper routing, but handle gracefully
		clientID = remaining
		h.log.Printf("🔍 [CLIENTS] Unexpected path format, client ID: %s", clientID)
	}

	// Handle different methods
	switch r.Method {
	case "GET":
		h.handleGetClients(w, r, clientID)
	case "PUT":
		h.handlePutClient(w, r, clientID)
	case "PATCH":
		h.handlePatchClient(w, r, clientID)
	case "DELETE":
		h.handleDeleteClient(w, r, clientID)
	default:
		h.log.Errorf("❌ [CLIENTS] Invalid method: %s", r.Method)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
}

// handleGetClients handles GET requests for listing or retrieving clients.
//
// Query params on GET /clients/:
//   - full=1|true     — return full ClientResponse objects from the runtime store
//   - format=config   — return config.yaml-shaped clients (JSON by default, YAML if Accept includes yaml)
func (h *RegistrationHandler) handleGetClients(w http.ResponseWriter, r *http.Request, clientID string) {
	if clientID == "" {
		h.handleListClients(w, r)
		return
	}

	h.log.Printf("🔍 [CLIENTS] Retrieving details for client: %s", clientID)
	client, err := h.storage.GetClient(r.Context(), clientID)
	if err != nil {
		h.log.Errorf("❌ [CLIENTS] Client not found: %s", clientID)
		http.Error(w, "Client not found", http.StatusNotFound)
		return
	}

	response := h.buildClientResponse(r.Context(), client)
	h.log.Printf("✅ [CLIENTS] Retrieved details for client: %s", clientID)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		h.log.Errorf("❌ [CLIENTS] Failed to encode response: %v", err)
		http.Error(w, "Failed to encode response", http.StatusInternalServerError)
	}
}

func (h *RegistrationHandler) handleListClients(w http.ResponseWriter, r *http.Request) {
	full := queryTruthy(r.URL.Query().Get("full"))
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	wantConfig := format == "config"
	wantYAML := strings.Contains(strings.ToLower(r.Header.Get("Accept")), "yaml") ||
		strings.EqualFold(r.URL.Query().Get("output"), "yaml")

	h.log.Printf("🔍 [CLIENTS] Listing registered clients (full=%v format=%s)", full || wantConfig, format)

	clients, err := h.storage.ListClients(r.Context())
	if err != nil {
		h.log.Errorf("❌ [CLIENTS] Failed to list clients: %v", err)
		http.Error(w, "Failed to list clients", http.StatusInternalServerError)
		return
	}

	if !full && !wantConfig {
		clientIDs := make([]string, 0, len(clients))
		for _, client := range clients {
			if client != nil && client.GetID() != "" {
				clientIDs = append(clientIDs, client.GetID())
			}
		}
		h.log.Printf("✅ [CLIENTS] Found %d registered clients", len(clientIDs))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"client_ids": clientIDs,
			"count":      len(clientIDs),
		})
		return
	}

	details := make([]ClientResponse, 0, len(clients))
	for _, client := range clients {
		if client == nil || client.GetID() == "" {
			continue
		}
		details = append(details, h.buildClientResponse(r.Context(), client))
	}
	h.log.Printf("✅ [CLIENTS] Exported %d registered clients", len(details))

	if wantConfig {
		cfgClients := make([]config.ClientConfig, 0, len(details))
		for _, d := range details {
			cfgClients = append(cfgClients, clientResponseToConfig(d))
		}
		payload := struct {
			Clients []config.ClientConfig `json:"clients" yaml:"clients"`
		}{Clients: cfgClients}

		if wantYAML {
			w.Header().Set("Content-Type", "application/yaml")
			enc := yaml.NewEncoder(w)
			enc.SetIndent(2)
			if err := enc.Encode(payload); err != nil {
				h.log.Errorf("❌ [CLIENTS] Failed to encode YAML: %v", err)
				http.Error(w, "Failed to encode response", http.StatusInternalServerError)
			}
			_ = enc.Close()
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"clients": details,
		"count":   len(details),
	})
}

func (h *RegistrationHandler) buildClientResponse(ctx context.Context, client fosite.Client) ClientResponse {
	clientID := client.GetID()

	var clientSecret string
	if !client.IsPublic() {
		if secret, ok := GetClientSecret(ctx, clientID, h.storage, h.secretManager); ok {
			clientSecret = secret
		} else if h.config != nil {
			// Fall back to secrets from the startup config for clients that
			// were seeded without StoreClientSecret.
			for _, c := range h.config.Clients {
				if c.ID == clientID && c.Secret != "" {
					clientSecret = c.Secret
					break
				}
			}
		}
	}

	var attestationConfig *config.ClientAttestationConfig
	if att, ok := GetClientAttestationConfig(ctx, clientID, h.storage); ok {
		attestationConfig = att
	} else if h.config != nil && h.config.Attestation != nil {
		for i := range h.config.Attestation.Clients {
			if h.config.Attestation.Clients[i].ClientID == clientID {
				cfg := h.config.Attestation.Clients[i]
				attestationConfig = &cfg
				break
			}
		}
	}

	var (
		claims              string
		forceAuthentication bool
		forceConsent        bool
		authMethod          = "client_secret_basic"
		signingAlg          string
		jwksURI             string
		jwks                json.RawMessage
	)
	if customClient, ok := client.(*types.CustomClient); ok {
		if customClient.Claims != nil {
			claims = strings.Join(customClient.Claims, " ")
		}
		forceAuthentication = customClient.ForceAuthentication
		forceConsent = customClient.ForceConsent
		authMethod = customClient.GetTokenEndpointAuthMethod()
		signingAlg = customClient.TokenEndpointAuthSigningAlgorithm
		jwksURI = customClient.JSONWebKeysURI
		if customClient.JSONWebKeys != nil {
			if raw, err := json.Marshal(customClient.JSONWebKeys); err == nil {
				jwks = raw
			}
		}
	} else if client.IsPublic() {
		authMethod = "none"
	}

	return ClientResponse{
		ClientID:                          clientID,
		ClientSecret:                      clientSecret,
		ClientSecretExpiresAt:             0,
		ClientIdIssuedAt:                  time.Now().Unix(),
		RedirectURIs:                      client.GetRedirectURIs(),
		TokenEndpointAuthMethod:           authMethod,
		TokenEndpointAuthSigningAlgorithm: signingAlg,
		GrantTypes:                        client.GetGrantTypes(),
		ResponseTypes:                     client.GetResponseTypes(),
		Scope:                             strings.Join(client.GetScopes(), " "),
		Claims:                            claims,
		JwksURI:                           jwksURI,
		Jwks:                              jwks,
		ForceAuthentication:               forceAuthentication,
		ForceConsent:                      forceConsent,
		Audience:                          client.GetAudience(),
		AttestationConfig:                 attestationConfig,
		Public:                            client.IsPublic(),
	}
}

func clientResponseToConfig(d ClientResponse) config.ClientConfig {
	scopes := filterEmpty(strings.Fields(d.Scope))
	claims := filterEmpty(strings.Fields(d.Claims))
	jwks := ""
	if len(d.Jwks) > 0 {
		jwks = string(d.Jwks)
	}
	return config.ClientConfig{
		ID:                                d.ClientID,
		Secret:                            d.ClientSecret,
		Name:                              d.ClientName,
		RedirectURIs:                      d.RedirectURIs,
		GrantTypes:                        d.GrantTypes,
		ResponseTypes:                     d.ResponseTypes,
		Scopes:                            scopes,
		Claims:                            claims,
		ForceAuthentication:               d.ForceAuthentication,
		ForceConsent:                      d.ForceConsent,
		Audience:                          d.Audience,
		TokenEndpointAuthMethod:           d.TokenEndpointAuthMethod,
		TokenEndpointAuthSigningAlgorithm: d.TokenEndpointAuthSigningAlgorithm,
		JwksURI:                           d.JwksURI,
		Jwks:                              jwks,
		Public:                            d.Public,
		AttestationConfig:                 d.AttestationConfig,
	}
}

func queryTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func filterEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// handleDeleteClient handles DELETE requests for removing clients
func (h *RegistrationHandler) handleDeleteClient(w http.ResponseWriter, r *http.Request, clientID string) {
	if clientID == "" {
		h.log.Errorf("❌ [CLIENTS] Client ID required for deletion")
		http.Error(w, "Client ID required", http.StatusBadRequest)
		return
	}

	h.log.Printf("🔍 [CLIENTS] Deleting client: %s", clientID)

	// Check if client exists
	_, err := h.storage.GetClient(r.Context(), clientID)
	if err != nil {
		h.log.Errorf("❌ [CLIENTS] Client not found: %s", clientID)
		http.Error(w, "Client not found", http.StatusNotFound)
		return
	}

	// Delete the client
	if err := h.storage.DeleteClient(r.Context(), clientID); err != nil {
		h.log.Errorf("❌ [CLIENTS] Failed to delete client: %v", err)
		http.Error(w, "Failed to delete client", http.StatusInternalServerError)
		return
	}

	// Also delete client secret and attestation config if they exist
	if err := h.storage.DeleteClientSecret(r.Context(), clientID); err != nil {
		h.log.Warnf("⚠️ [CLIENTS] Failed to delete client secret for %s: %v", clientID, err)
	}

	if err := h.storage.DeleteAttestationConfig(r.Context(), clientID); err != nil {
		h.log.Warnf("⚠️ [CLIENTS] Failed to delete attestation config for %s: %v", clientID, err)
	}

	h.log.Printf("✅ [CLIENTS] Successfully deleted client: %s", clientID)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	response := map[string]interface{}{
		"message":   "Client deleted successfully",
		"client_id": clientID,
	}

	if err := json.NewEncoder(w).Encode(response); err != nil {
		h.log.Errorf("❌ [CLIENTS] Failed to encode response: %v", err)
		// Headers already written, can't send error
		return
	}
}
