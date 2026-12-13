package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"oauth2-server/internal/auth"
	"oauth2-server/internal/store/types"
	"oauth2-server/internal/utils"
	"oauth2-server/pkg/config"

	"github.com/go-jose/go-jose/v3"
	"github.com/ory/fosite"
)

type registrationBuildState struct {
	metadata      ClientMetadata
	clientID      string
	isUpdate      bool
	isPublic      bool
	clientSecret  string
	hashedSecret  []byte
	attestation   *config.ClientAttestationConfig
	grantTypes    []string
	responseTypes []string
	authMethod    string
	parsedJWKS    *jose.JSONWebKeySet
	scopes        []string
	audience      []string
	claims        []string
	signingAlg    string
}

func (h *RegistrationHandler) HandleRegistration(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		h.log.Errorf("❌ [REGISTRATION] Invalid method: %s", r.Method)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h.log.Printf("✅ [REGISTRATION] Method is POST, proceeding to parse request body")

	st, ok := h.decodeRegistrationRequest(w, r)
	if !ok {
		return
	}
	if !h.resolveRegistrationIdentity(w, r, st) {
		return
	}
	if !h.resolveRegistrationSecret(w, r, st) {
		return
	}
	h.resolveRegistrationAttestationPointer(st)
	if !h.validateRegistrationAuthAndJWKS(w, r, st) {
		return
	}
	h.buildRegistrationScopesAudienceClaims(st)
	if !h.storeRegisteredClient(w, r, st) {
		return
	}
	h.writeRegistrationResponse(w, st)
}

func (h *RegistrationHandler) decodeRegistrationRequest(w http.ResponseWriter, r *http.Request) (*registrationBuildState, bool) {
	var metadata ClientMetadata
	h.log.Printf("🔍 [REGISTRATION] Attempting to decode JSON request body")
	if err := json.NewDecoder(r.Body).Decode(&metadata); err != nil {
		h.log.Errorf("❌ [REGISTRATION] Failed to decode request body: %v", err)
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return nil, false
	}
	h.log.Printf("✅ [REGISTRATION] Successfully decoded request body")
	h.log.Printf("🔍 [REGISTRATION] ClientID: '%s'", metadata.ClientID)
	h.log.Printf("🔍 [REGISTRATION] TokenEndpointAuthMethod: '%s'", metadata.TokenEndpointAuthMethod)
	h.log.Printf("🔍 [REGISTRATION] GrantTypes: %v", metadata.GrantTypes)
	h.log.Printf("🔍 [REGISTRATION] ResponseTypes: %v", metadata.ResponseTypes)
	h.log.Printf("🔍 [REGISTRATION] RedirectURIs: %v", metadata.RedirectURIs)
	h.log.Printf("🔍 [REGISTRATION] Scope: '%s'", metadata.Scope)
	h.log.Printf("🔍 [REGISTRATION] AttestationConfig present: %v", metadata.AttestationConfig != nil)
	return &registrationBuildState{metadata: metadata}, true
}

func (h *RegistrationHandler) resolveRegistrationIdentity(w http.ResponseWriter, r *http.Request, st *registrationBuildState) bool {
	if st.metadata.ClientID != "" {
		st.clientID = st.metadata.ClientID
		h.log.Printf("🔍 [REGISTRATION] Client ID provided: %s", st.clientID)
		if _, err := h.storage.GetClient(r.Context(), st.clientID); err == nil {
			st.isUpdate = true
			h.log.Printf("🔄 [REGISTRATION] Updating existing client: %s", st.clientID)
		} else {
			h.log.Printf("📝 [REGISTRATION] Creating new client with provided ID: %s", st.clientID)
		}
	} else {
		h.log.Printf("🔍 [REGISTRATION] No client ID provided, generating new one")
		clientID, err := generateRandomString(32)
		if err != nil {
			h.log.Errorf("❌ [REGISTRATION] Failed to generate client ID: %v", err)
			http.Error(w, "Failed to generate client ID", http.StatusInternalServerError)
			return false
		}
		st.clientID = clientID
		h.log.Printf("🆕 [REGISTRATION] Generated new client ID: %s", st.clientID)
	}
	h.log.Printf("✅ [REGISTRATION] Client ID determined: %s (isUpdate: %v)", st.clientID, st.isUpdate)

	st.isPublic = st.metadata.Public
	if !st.metadata.Public {
		st.isPublic = st.metadata.TokenEndpointAuthMethod == "none"
	}
	h.log.Printf("🔍 [REGISTRATION] Client is public: %v (explicit: %v, auth_method: %s, has_attestation: %v)", st.isPublic, st.metadata.Public, st.metadata.TokenEndpointAuthMethod, st.metadata.AttestationConfig != nil)
	return true
}

func (h *RegistrationHandler) resolveRegistrationSecret(w http.ResponseWriter, r *http.Request, st *registrationBuildState) bool {
	if !st.isUpdate && !st.isPublic {
		return h.hashNewRegistrationSecret(w, st)
	}
	if st.isUpdate && !st.isPublic {
		h.log.Printf("🔍 [REGISTRATION] Update operation - retrieving existing client secret")
		existingClient, err := h.storage.GetClient(r.Context(), st.clientID)
		if err != nil {
			h.log.Errorf("❌ [REGISTRATION] Existing client not found in storage: %v", err)
			http.Error(w, "Client not found", http.StatusNotFound)
			return false
		}
		st.hashedSecret = existingClient.GetHashedSecret()
		h.log.Printf("✅ [REGISTRATION] Retrieved existing hashed secret")
		h.log.Printf("✅ [REGISTRATION] Client secret handling completed")
		return true
	}
	h.log.Printf("🔍 [REGISTRATION] Public client - no secret needed")
	st.hashedSecret = nil
	h.log.Printf("✅ [REGISTRATION] Client secret handling completed")
	return true
}

func (h *RegistrationHandler) hashNewRegistrationSecret(w http.ResponseWriter, st *registrationBuildState) bool {
	if st.metadata.ClientSecret != "" {
		h.log.Printf("🔍 [REGISTRATION] Using provided client secret")
		st.clientSecret = st.metadata.ClientSecret
	} else {
		h.log.Printf("🔍 [REGISTRATION] Generating client secret for new confidential client")
		clientSecret, err := generateRandomString(64)
		if err != nil {
			h.log.Errorf("❌ [REGISTRATION] Failed to generate client secret: %v", err)
			http.Error(w, "Failed to generate client secret", http.StatusInternalServerError)
			return false
		}
		st.clientSecret = clientSecret
		h.log.Printf("✅ [REGISTRATION] Generated client secret (length: %d)", len(st.clientSecret))
	}
	h.log.Printf("🔍 [REGISTRATION] Hashing client secret")
	hashedSecret, err := utils.HashSecret(st.clientSecret)
	if err != nil {
		h.log.Errorf("❌ [REGISTRATION] Failed to hash client secret: %v", err)
		http.Error(w, "Failed to hash client secret", http.StatusInternalServerError)
		return false
	}
	st.hashedSecret = hashedSecret
	h.log.Printf("✅ [REGISTRATION] Client secret hashed successfully")
	h.log.Printf("✅ [REGISTRATION] Client secret handling completed")
	return true
}

func (h *RegistrationHandler) resolveRegistrationAttestationPointer(st *registrationBuildState) {
	if st.metadata.AttestationConfig != nil {
		h.log.Printf("🔍 [REGISTRATION] Attestation config provided in request")
		st.attestation = st.metadata.AttestationConfig
	} else if st.isUpdate {
		h.log.Printf("⚠️  [REGISTRATION] Update without attestation config - existing config will be lost")
		h.log.Printf("⚠️  [REGISTRATION] Updating client without attestation config - existing attestation config will be lost")
	}
	h.log.Printf("✅ [REGISTRATION] Attestation config handling completed")

	st.grantTypes = st.metadata.GrantTypes
	if len(st.grantTypes) == 0 {
		st.grantTypes = []string{"authorization_code"}
		h.log.Printf("🔍 [REGISTRATION] Applied default grant types: %v", st.grantTypes)
	}
	st.responseTypes = st.metadata.ResponseTypes
	if len(st.responseTypes) == 0 {
		st.responseTypes = []string{"code"}
		h.log.Printf("🔍 [REGISTRATION] Applied default response types: %v", st.responseTypes)
	}
	h.log.Printf("✅ [REGISTRATION] Grant types: %v, Response types: %v", st.grantTypes, st.responseTypes)

	st.authMethod = st.metadata.TokenEndpointAuthMethod
	if st.authMethod == "" {
		if st.isPublic {
			st.authMethod = "none"
		} else {
			st.authMethod = "client_secret_basic"
		}
		st.metadata.TokenEndpointAuthMethod = st.authMethod
	}
	h.log.Printf("🔍 [REGISTRATION] Checking attestation validation for auth method: '%s'", st.authMethod)
}

func (h *RegistrationHandler) validateRegistrationAuthAndJWKS(w http.ResponseWriter, r *http.Request, st *registrationBuildState) bool {
	if st.authMethod == "private_key_jwt" && len(st.metadata.Jwks) == 0 && st.metadata.JwksURI == "" {
		h.log.Errorf("❌ [REGISTRATION] private_key_jwt requires jwks or jwks_uri")
		http.Error(w, "private_key_jwt requires jwks or jwks_uri", http.StatusBadRequest)
		return false
	}
	if st.authMethod == "client_secret_jwt" && st.isPublic {
		h.log.Errorf("❌ [REGISTRATION] client_secret_jwt requires a confidential client")
		http.Error(w, "client_secret_jwt requires a confidential client with a secret", http.StatusBadRequest)
		return false
	}
	parsedJWKS, err := auth.ParseClientJWKS(st.metadata.Jwks)
	if err != nil {
		h.log.Errorf("❌ [REGISTRATION] Invalid jwks: %v", err)
		http.Error(w, "Invalid jwks: "+err.Error(), http.StatusBadRequest)
		return false
	}
	st.parsedJWKS = parsedJWKS
	return h.applyRegistrationAttestationAuth(w, r, st)
}

func (h *RegistrationHandler) applyRegistrationAttestationAuth(w http.ResponseWriter, r *http.Request, st *registrationBuildState) bool {
	if st.authMethod != "attest_jwt_client_auth" && st.authMethod != "attest_tls_client_auth" {
		h.log.Printf("🔍 [REGISTRATION] No attestation validation required for auth method: '%s'", st.authMethod)
		h.log.Printf("🔍 [REGISTRATION] Final registration details - Grant Types: %v, Response Types: %v", st.grantTypes, st.responseTypes)
		return true
	}
	h.log.Printf("🔍 [REGISTRATION] Attestation-based auth method detected, validating config")
	if st.metadata.AttestationConfig == nil {
		h.log.Errorf("❌ [REGISTRATION] Attestation config required but not provided")
		http.Error(w, "Attestation configuration required for attestation-based authentication", http.StatusBadRequest)
		return false
	}
	h.log.Printf("🔍 [REGISTRATION] Validating attestation configuration")
	if err := st.metadata.AttestationConfig.Validate(); err != nil {
		h.log.Errorf("❌ [REGISTRATION] Invalid attestation configuration: %v", err)
		http.Error(w, "Invalid attestation configuration: "+err.Error(), http.StatusBadRequest)
		return false
	}
	h.log.Printf("✅ [REGISTRATION] Attestation configuration validated")
	if st.metadata.AttestationConfig.ClientID != "" && st.metadata.AttestationConfig.ClientID != st.clientID {
		h.log.Errorf("❌ [REGISTRATION] Attestation config client_id mismatch: config=%s, client=%s", st.metadata.AttestationConfig.ClientID, st.clientID)
		http.Error(w, "Attestation config client_id must match the registered client_id", http.StatusBadRequest)
		return false
	}
	if st.metadata.AttestationConfig.ClientID == "" {
		st.metadata.AttestationConfig.ClientID = st.clientID
		h.log.Printf("🔍 [REGISTRATION] Set attestation config client_id to: %s", st.clientID)
	}
	h.log.Printf("🔍 [REGISTRATION] Resolving trust anchors: %v", st.metadata.AttestationConfig.TrustAnchors)
	if err := h.resolveTrustAnchors(r.Context(), st.metadata.AttestationConfig); err != nil {
		h.log.Errorf("❌ [REGISTRATION] Failed to resolve trust anchors: %v", err)
		http.Error(w, "Failed to resolve trust anchors: "+err.Error(), http.StatusBadRequest)
		return false
	}
	h.log.Printf("✅ [REGISTRATION] Trust anchors resolved: %v", st.metadata.AttestationConfig.TrustAnchors)
	st.attestation = st.metadata.AttestationConfig
	if !contains(st.grantTypes, "client_credentials") {
		st.grantTypes = append(st.grantTypes, "client_credentials")
		h.log.Printf("✅ [REGISTRATION] Added client_credentials grant type for attestation client")
	}
	h.log.Printf("🔍 [REGISTRATION] Final registration details - Grant Types: %v, Response Types: %v", st.grantTypes, st.responseTypes)
	return true
}

func (h *RegistrationHandler) buildRegistrationScopesAudienceClaims(st *registrationBuildState) {
	if st.metadata.Scope != "" {
		st.scopes = splitScope(st.metadata.Scope)
		h.log.Printf("🔍 [REGISTRATION] Split scope string '%s' into: %v", st.metadata.Scope, st.scopes)
	} else {
		h.log.Printf("🔍 [REGISTRATION] No scope provided")
	}
	if !contains(st.scopes, "openid") {
		st.scopes = append(st.scopes, "openid")
		h.log.Printf("🔍 [REGISTRATION] Added 'openid' to scopes: %v", st.scopes)
	}
	if len(st.metadata.Audience) != 0 {
		st.audience = st.metadata.Audience
		h.log.Printf("🔍 [REGISTRATION] Using provided audience: %v", st.audience)
	} else {
		h.log.Printf("🔍 [REGISTRATION] No audience provided")
	}
	privilegedID := ""
	if h.config != nil {
		privilegedID = h.config.Security.PrivilegedClientID
	}
	h.log.Printf("🔍 [REGISTRATION] Checking privileged client addition: isPublic=%v, hasAttestation=%v, config=%v, privileged_id='%s'", st.isPublic, st.attestation != nil, h.config != nil, privilegedID)
	if privilegedID != "" && !contains(st.audience, privilegedID) {
		st.audience = append(st.audience, privilegedID)
		h.log.Printf("🔍 [REGISTRATION] Added privileged client %s to audience for client: %v", privilegedID, st.audience)
	} else if privilegedID != "" {
		h.log.Printf("🔍 [REGISTRATION] Privileged client %s already in audience", privilegedID)
	}
	h.log.Printf("🔍 [REGISTRATION] Final client scopes: %v", st.scopes)
	h.log.Printf("🔍 [REGISTRATION] Final client audience: %v", st.audience)
	if st.metadata.Claims != "" {
		st.claims = splitScope(st.metadata.Claims)
		h.log.Printf("🔍 [REGISTRATION] Split claims string '%s' into: %v", st.metadata.Claims, st.claims)
	} else {
		h.log.Printf("🔍 [REGISTRATION] No claims provided")
	}
	h.log.Printf("🔍 [REGISTRATION] Final client claims: %v", st.claims)
	st.signingAlg = defaultTokenEndpointSigningAlg(st.metadata.TokenEndpointAuthSigningAlgorithm, st.authMethod)
}

func (h *RegistrationHandler) storeRegisteredClient(w http.ResponseWriter, r *http.Request, st *registrationBuildState) bool {
	h.log.Printf("🔍 [REGISTRATION] Creating store.CustomClient")
	var clientSecretBytes []byte
	if !st.isPublic {
		clientSecretBytes = st.hashedSecret
	}
	newClient := &types.CustomClient{
		DefaultClient: &fosite.DefaultClient{
			ID:            st.clientID,
			Secret:        clientSecretBytes,
			RedirectURIs:  st.metadata.RedirectURIs,
			GrantTypes:    st.grantTypes,
			ResponseTypes: st.responseTypes,
			Scopes:        st.scopes,
			Audience:      st.audience,
			Public:        st.isPublic,
		},
		Claims:                            st.claims,
		ForceAuthentication:               st.metadata.ForceAuthentication,
		ForceConsent:                      st.metadata.ForceConsent,
		JSONWebKeysURI:                    st.metadata.JwksURI,
		JSONWebKeys:                       st.parsedJWKS,
		TokenEndpointAuthMethod:           st.authMethod,
		TokenEndpointAuthSigningAlgorithm: st.signingAlg,
	}
	h.log.Printf("✅ [REGISTRATION] store.CustomClient created successfully")
	h.log.Printf("🔍 [REGISTRATION] Client details: ID=%s, Public=%v, GrantTypes=%v, ResponseTypes=%v, Scopes=%v, Claims=%v, Audience=%v",
		newClient.ID, newClient.Public, newClient.GrantTypes, newClient.ResponseTypes, newClient.Scopes, newClient.Claims, newClient.Audience)

	h.log.Printf("🔍 [REGISTRATION] Storing client in storage")
	if st.isUpdate {
		if err := h.storage.UpdateClient(r.Context(), st.clientID, newClient); err != nil {
			h.log.Errorf("❌ [REGISTRATION] Failed to update client: %v", err)
			http.Error(w, "Failed to update client", http.StatusInternalServerError)
			return false
		}
		h.log.Printf("✅ [REGISTRATION] Client updated successfully")
	} else if err := h.storage.CreateClient(r.Context(), newClient); err != nil {
		h.log.Errorf("❌ [REGISTRATION] Failed to create client: %v", err)
		http.Error(w, "Failed to create client", http.StatusInternalServerError)
		return false
	} else {
		h.log.Printf("✅ [REGISTRATION] Client created successfully")
	}
	return h.storeRegistrationSecretsAndAttestation(w, r, st)
}

func (h *RegistrationHandler) storeRegistrationSecretsAndAttestation(w http.ResponseWriter, r *http.Request, st *registrationBuildState) bool {
	if st.attestation != nil {
		h.log.Printf("🔍 [REGISTRATION] Registering attestation config with attestation manager")
		h.attestationManager.AddClientConfig(st.clientID, st.attestation)
		h.log.Printf("✅ [REGISTRATION] Attestation config registered with attestation manager")
	}
	if !st.isUpdate && !st.isPublic && st.clientSecret != "" {
		encryptedSecret, err := h.secretManager.EncryptSecret(st.clientSecret)
		if err != nil {
			h.log.Errorf("❌ [REGISTRATION] Failed to encrypt client secret: %v", err)
			http.Error(w, "Failed to encrypt client secret", http.StatusInternalServerError)
			return false
		}
		if err := h.storage.StoreClientSecret(r.Context(), st.clientID, encryptedSecret); err != nil {
			h.log.Errorf("❌ [REGISTRATION] Failed to store encrypted client secret: %v", err)
			http.Error(w, "Failed to store client secret", http.StatusInternalServerError)
			return false
		}
		h.log.Printf("✅ [REGISTRATION] Encrypted client secret stored for client: %s", st.clientID)
	}
	if st.attestation != nil {
		if err := h.storage.StoreAttestationConfig(r.Context(), st.clientID, st.attestation); err != nil {
			h.log.Errorf("❌ [REGISTRATION] Failed to store attestation config: %v", err)
			http.Error(w, "Failed to store attestation config", http.StatusInternalServerError)
			return false
		}
		h.log.Printf("✅ [REGISTRATION] Attestation config stored for client: %s", st.clientID)
	}
	return true
}

func (h *RegistrationHandler) writeRegistrationResponse(w http.ResponseWriter, st *registrationBuildState) {
	h.log.Printf("🔍 [REGISTRATION] Preparing response")
	now := time.Now().Unix()
	responseSecret := st.clientSecret
	if st.isPublic {
		responseSecret = ""
	}
	response := ClientResponse{
		ClientID:                          st.clientID,
		ClientSecret:                      responseSecret,
		ClientSecretExpiresAt:             0,
		ClientIdIssuedAt:                  now,
		RegistrationAccessToken:           "",
		RegistrationClientURI:             "",
		RedirectURIs:                      st.metadata.RedirectURIs,
		TokenEndpointAuthMethod:           st.authMethod,
		TokenEndpointAuthSigningAlgorithm: st.signingAlg,
		GrantTypes:                        st.grantTypes,
		ResponseTypes:                     st.responseTypes,
		ClientName:                        st.metadata.ClientName,
		ClientURI:                         st.metadata.ClientURI,
		LogoURI:                           st.metadata.LogoURI,
		Scope:                             strings.Join(st.scopes, " "),
		Claims:                            strings.Join(st.claims, " "),
		Contacts:                          st.metadata.Contacts,
		TermsOfServiceURI:                 st.metadata.TermsOfServiceURI,
		PolicyURI:                         st.metadata.PolicyURI,
		JwksURI:                           st.metadata.JwksURI,
		Jwks:                              st.metadata.Jwks,
		SoftwareID:                        st.metadata.SoftwareID,
		SoftwareVersion:                   st.metadata.SoftwareVersion,
		ForceAuthentication:               st.metadata.ForceAuthentication,
		ForceConsent:                      st.metadata.ForceConsent,
		Audience:                          st.audience,
		AttestationConfig:                 st.attestation,
		Public:                            st.isPublic,
	}
	h.log.Printf("✅ [REGISTRATION] Response prepared successfully")
	if st.isUpdate {
		h.log.Printf("✅ [REGISTRATION] Updated existing client: %s", st.clientID)
	} else {
		h.log.Printf("✅ [REGISTRATION] Registered new client: %s", st.clientID)
	}
	h.log.Printf("🔍 [REGISTRATION] Setting response headers and encoding JSON")
	w.Header().Set("Content-Type", "application/json")
	if st.isUpdate {
		w.WriteHeader(http.StatusOK)
		h.log.Printf("🔍 [REGISTRATION] Set status code to 200 (OK)")
	} else {
		w.WriteHeader(http.StatusCreated)
		h.log.Printf("🔍 [REGISTRATION] Set status code to 201 (Created)")
	}
	h.log.Printf("🔍 [REGISTRATION] Encoding response JSON")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		h.log.Errorf("❌ [REGISTRATION] Failed to encode response JSON: %v", err)
		return
	}
	h.log.Printf("✅ [REGISTRATION] Client Secret: %s", st.clientSecret)
	h.log.Printf("✅ [REGISTRATION] Response JSON encoded and sent successfully")
	h.log.Printf("🎉 [REGISTRATION] Client registration completed successfully")
}
