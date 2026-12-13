package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"oauth2-server/internal/store/types"
	"oauth2-server/pkg/config"
)

// ClientPatchMetadata supports selective updates. Pointer fields are applied only when present.
type ClientPatchMetadata struct {
	ClientSecret                      *string                         `json:"client_secret,omitempty"`
	RedirectURIs                      *[]string                       `json:"redirect_uris,omitempty"`
	TokenEndpointAuthMethod           *string                         `json:"token_endpoint_auth_method,omitempty"`
	TokenEndpointAuthSigningAlgorithm *string                         `json:"token_endpoint_auth_signing_alg,omitempty"`
	GrantTypes                        *[]string                       `json:"grant_types,omitempty"`
	ResponseTypes                     *[]string                       `json:"response_types,omitempty"`
	ClientName                        *string                         `json:"client_name,omitempty"`
	ClientURI                         *string                         `json:"client_uri,omitempty"`
	LogoURI                           *string                         `json:"logo_uri,omitempty"`
	Scope                             *string                         `json:"scope,omitempty"`
	Claims                            *string                         `json:"claims,omitempty"`
	Contacts                          *[]string                       `json:"contacts,omitempty"`
	TermsOfServiceURI                 *string                         `json:"tos_uri,omitempty"`
	PolicyURI                         *string                         `json:"policy_uri,omitempty"`
	JwksURI                           *string                         `json:"jwks_uri,omitempty"`
	Jwks                              json.RawMessage                 `json:"jwks,omitempty"`
	SoftwareID                        *string                         `json:"software_id,omitempty"`
	SoftwareVersion                   *string                         `json:"software_version,omitempty"`
	ForceAuthentication               *bool                           `json:"force_authentication,omitempty"`
	ForceConsent                      *bool                           `json:"force_consent,omitempty"`
	Audience                          *[]string                       `json:"audience,omitempty"`
	AttestationConfig                 *config.ClientAttestationConfig `json:"attestation_config,omitempty"`
	Public                            *bool                           `json:"public,omitempty"`
	ClearAttestationConfig            *bool                           `json:"clear_attestation_config,omitempty"`
}

type clientPersistResult struct {
	Response      ClientResponse
	PlainSecret   string
	RotatedSecret bool
}

// handlePutClient replaces all client metadata (RFC 7592-style).
// client_secret: if provided, rotates; if omitted, keeps the existing secret.
func (h *RegistrationHandler) handlePutClient(w http.ResponseWriter, r *http.Request, clientID string) {
	if clientID == "" {
		http.Error(w, "Client ID required", http.StatusBadRequest)
		return
	}

	if _, err := h.storage.GetClient(r.Context(), clientID); err != nil {
		h.log.Errorf("❌ [CLIENTS] PUT client not found: %s", clientID)
		http.Error(w, "Client not found", http.StatusNotFound)
		return
	}

	var metadata ClientMetadata
	if err := json.NewDecoder(r.Body).Decode(&metadata); err != nil {
		h.log.Errorf("❌ [CLIENTS] PUT invalid body: %v", err)
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	// Path is authoritative for client identity.
	metadata.ClientID = clientID

	rotateSecret := metadata.ClientSecret != ""
	result, err := h.persistClientMetadata(r.Context(), clientID, metadata, rotateSecret, true)
	if err != nil {
		h.writeClientPersistError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(result.Response); err != nil {
		h.log.Errorf("❌ [CLIENTS] PUT encode failed: %v", err)
	}
	h.log.Printf("✅ [CLIENTS] PUT updated client %s (secret_rotated=%v)", clientID, result.RotatedSecret)
}

// handlePatchClient selectively updates client fields.
func (h *RegistrationHandler) handlePatchClient(w http.ResponseWriter, r *http.Request, clientID string) {
	if clientID == "" {
		http.Error(w, "Client ID required", http.StatusBadRequest)
		return
	}

	base, err := h.metadataFromExistingClient(r.Context(), clientID)
	if err != nil {
		h.log.Errorf("❌ [CLIENTS] PATCH client not found: %s", clientID)
		http.Error(w, "Client not found", http.StatusNotFound)
		return
	}

	var patch ClientPatchMetadata
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		h.log.Errorf("❌ [CLIENTS] PATCH invalid body: %v", err)
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	metadata, rotateSecret, err := applyClientPatch(base, patch)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	metadata.ClientID = clientID

	result, err := h.persistClientMetadata(r.Context(), clientID, metadata, rotateSecret, false)
	if err != nil {
		h.writeClientPersistError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(result.Response); err != nil {
		h.log.Errorf("❌ [CLIENTS] PATCH encode failed: %v", err)
	}
	h.log.Printf("✅ [CLIENTS] PATCH updated client %s (secret_rotated=%v)", clientID, result.RotatedSecret)
}

func applyClientPatch(base ClientMetadata, patch ClientPatchMetadata) (ClientMetadata, bool, error) {
	out := base
	rotateSecret, err := applyClientPatchSecret(&out, patch)
	if err != nil {
		return ClientMetadata{}, false, err
	}
	applyClientPatchOAuthFields(&out, patch)
	applyClientPatchProfileFields(&out, patch)
	applyClientPatchDocumentFields(&out, patch)
	applyClientPatchFlags(&out, patch)
	return out, rotateSecret, nil
}

func applyClientPatchSecret(out *ClientMetadata, patch ClientPatchMetadata) (bool, error) {
	if patch.ClientSecret == nil {
		return false, nil
	}
	if strings.TrimSpace(*patch.ClientSecret) == "" {
		return false, fmt.Errorf("client_secret cannot be empty when provided")
	}
	out.ClientSecret = *patch.ClientSecret
	return true, nil
}

func applyClientPatchOAuthFields(out *ClientMetadata, patch ClientPatchMetadata) {
	if patch.RedirectURIs != nil {
		out.RedirectURIs = *patch.RedirectURIs
	}
	if patch.TokenEndpointAuthMethod != nil {
		out.TokenEndpointAuthMethod = *patch.TokenEndpointAuthMethod
	}
	if patch.TokenEndpointAuthSigningAlgorithm != nil {
		out.TokenEndpointAuthSigningAlgorithm = *patch.TokenEndpointAuthSigningAlgorithm
	}
	if patch.GrantTypes != nil {
		out.GrantTypes = *patch.GrantTypes
	}
	if patch.ResponseTypes != nil {
		out.ResponseTypes = *patch.ResponseTypes
	}
}

func applyClientPatchProfileFields(out *ClientMetadata, patch ClientPatchMetadata) {
	if patch.ClientName != nil {
		out.ClientName = *patch.ClientName
	}
	if patch.ClientURI != nil {
		out.ClientURI = *patch.ClientURI
	}
	if patch.LogoURI != nil {
		out.LogoURI = *patch.LogoURI
	}
	if patch.Scope != nil {
		out.Scope = *patch.Scope
	}
	if patch.Claims != nil {
		out.Claims = *patch.Claims
	}
	if patch.Contacts != nil {
		out.Contacts = *patch.Contacts
	}
}

func applyClientPatchDocumentFields(out *ClientMetadata, patch ClientPatchMetadata) {
	if patch.TermsOfServiceURI != nil {
		out.TermsOfServiceURI = *patch.TermsOfServiceURI
	}
	if patch.PolicyURI != nil {
		out.PolicyURI = *patch.PolicyURI
	}
	if patch.JwksURI != nil {
		out.JwksURI = *patch.JwksURI
	}
	if len(patch.Jwks) > 0 && string(patch.Jwks) != "null" {
		out.Jwks = patch.Jwks
	}
	if patch.SoftwareID != nil {
		out.SoftwareID = *patch.SoftwareID
	}
	if patch.SoftwareVersion != nil {
		out.SoftwareVersion = *patch.SoftwareVersion
	}
}

func applyClientPatchFlags(out *ClientMetadata, patch ClientPatchMetadata) {
	if patch.ForceAuthentication != nil {
		out.ForceAuthentication = *patch.ForceAuthentication
	}
	if patch.ForceConsent != nil {
		out.ForceConsent = *patch.ForceConsent
	}
	if patch.Audience != nil {
		out.Audience = *patch.Audience
	}
	if patch.Public != nil {
		out.Public = *patch.Public
	}
	if patch.ClearAttestationConfig != nil && *patch.ClearAttestationConfig {
		out.AttestationConfig = nil
		return
	}
	if patch.AttestationConfig != nil {
		out.AttestationConfig = patch.AttestationConfig
	}
}

func (h *RegistrationHandler) metadataFromExistingClient(ctx context.Context, clientID string) (ClientMetadata, error) {
	client, err := h.storage.GetClient(ctx, clientID)
	if err != nil {
		return ClientMetadata{}, err
	}

	meta := ClientMetadata{
		ClientID:      clientID,
		RedirectURIs:  client.GetRedirectURIs(),
		GrantTypes:    append([]string(nil), client.GetGrantTypes()...),
		ResponseTypes: append([]string(nil), client.GetResponseTypes()...),
		Scope:         strings.Join(client.GetScopes(), " "),
		Audience:      append([]string(nil), client.GetAudience()...),
		Public:        client.IsPublic(),
	}

	if custom, ok := client.(*types.CustomClient); ok {
		meta.TokenEndpointAuthMethod = custom.GetTokenEndpointAuthMethod()
		meta.TokenEndpointAuthSigningAlgorithm = custom.TokenEndpointAuthSigningAlgorithm
		meta.JwksURI = custom.JSONWebKeysURI
		meta.ForceAuthentication = custom.ForceAuthentication
		meta.ForceConsent = custom.ForceConsent
		if len(custom.Claims) > 0 {
			meta.Claims = strings.Join(custom.Claims, " ")
		}
		if custom.JSONWebKeys != nil {
			if raw, err := json.Marshal(custom.JSONWebKeys); err == nil {
				meta.Jwks = raw
			}
		}
	} else if client.IsPublic() {
		meta.TokenEndpointAuthMethod = "none"
	} else {
		meta.TokenEndpointAuthMethod = "client_secret_basic"
	}

	if att, ok := GetClientAttestationConfig(ctx, clientID, h.storage); ok {
		meta.AttestationConfig = att
	}

	return meta, nil
}

type clientPersistHTTPError struct {
	Status  int
	Message string
}

func (e *clientPersistHTTPError) Error() string { return e.Message }

func (h *RegistrationHandler) writeClientPersistError(w http.ResponseWriter, err error) {
	if httpErr, ok := err.(*clientPersistHTTPError); ok {
		http.Error(w, httpErr.Message, httpErr.Status)
		return
	}
	msg := err.Error()
	status := http.StatusBadRequest
	if strings.HasPrefix(msg, "failed to ") {
		status = http.StatusInternalServerError
	}
	h.log.Errorf("❌ [CLIENTS] persist error: %v", err)
	http.Error(w, msg, status)
}
