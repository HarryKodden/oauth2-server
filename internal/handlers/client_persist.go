package handlers

import (
	"context"
	"fmt"
	"strings"

	"oauth2-server/internal/auth"
	"oauth2-server/internal/store/types"
	"oauth2-server/internal/utils"
	"oauth2-server/pkg/config"

	"github.com/go-jose/go-jose/v3"
	"github.com/ory/fosite"
)

func (h *RegistrationHandler) persistClientMetadata(ctx context.Context, clientID string, metadata ClientMetadata, rotateSecret bool, fullReplace bool) (*clientPersistResult, error) {
	isPublic, authMethod := resolveClientPublicAndAuthMethod(metadata)
	grantTypes, responseTypes, err := persistGrantAndResponseTypes(metadata, fullReplace)
	if err != nil {
		return nil, err
	}
	if err := validatePersistClientAuth(authMethod, isPublic, metadata); err != nil {
		return nil, err
	}
	parsedJWKS, err := auth.ParseClientJWKS(metadata.Jwks)
	if err != nil {
		return nil, fmt.Errorf("invalid jwks: %w", err)
	}
	finalAttestationConfig, grantTypes, err := h.resolvePersistAttestation(ctx, clientID, authMethod, metadata, grantTypes)
	if err != nil {
		return nil, err
	}
	scopes, audience, claims := persistScopesAudienceClaims(h.config, metadata)
	existing, err := h.storage.GetClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	clientSecret, hashedSecret, rotated, err := h.resolvePersistSecret(ctx, clientID, existing, metadata, isPublic, rotateSecret)
	if err != nil {
		return nil, err
	}
	signingAlg := defaultTokenEndpointSigningAlg(metadata.TokenEndpointAuthSigningAlgorithm, authMethod)
	newClient := buildPersistCustomClient(clientID, metadata, isPublic, hashedSecret, grantTypes, responseTypes, scopes, audience, claims, parsedJWKS, authMethod, signingAlg)
	if err := h.storage.UpdateClient(ctx, clientID, newClient); err != nil {
		return nil, fmt.Errorf("failed to update client: %w", err)
	}
	if err := h.persistSecretAndAttestation(ctx, clientID, isPublic, rotated, clientSecret, finalAttestationConfig); err != nil {
		return nil, err
	}
	responseSecret := persistResponseSecret(isPublic, rotated, clientSecret)
	return &clientPersistResult{
		Response:      buildPersistClientResponse(clientID, metadata, authMethod, signingAlg, grantTypes, responseTypes, scopes, claims, audience, finalAttestationConfig, isPublic, responseSecret),
		PlainSecret:   clientSecret,
		RotatedSecret: rotated,
	}, nil
}

func resolveClientPublicAndAuthMethod(metadata ClientMetadata) (isPublic bool, authMethod string) {
	isPublic = metadata.Public
	if !metadata.Public {
		isPublic = metadata.TokenEndpointAuthMethod == "none"
	}
	authMethod = metadata.TokenEndpointAuthMethod
	if authMethod == "" {
		if isPublic {
			authMethod = "none"
		} else {
			authMethod = "client_secret_basic"
		}
	}
	if authMethod == "none" {
		isPublic = true
	}
	return isPublic, authMethod
}

func persistGrantAndResponseTypes(metadata ClientMetadata, fullReplace bool) ([]string, []string, error) {
	grantTypes := metadata.GrantTypes
	if len(grantTypes) == 0 {
		if !fullReplace {
			return nil, nil, fmt.Errorf("grant_types cannot be empty")
		}
		grantTypes = []string{"authorization_code"}
	}
	responseTypes := metadata.ResponseTypes
	if len(responseTypes) == 0 {
		responseTypes = []string{"code"}
	}
	return grantTypes, responseTypes, nil
}

func validatePersistClientAuth(authMethod string, isPublic bool, metadata ClientMetadata) error {
	if authMethod == "private_key_jwt" && len(metadata.Jwks) == 0 && metadata.JwksURI == "" {
		return fmt.Errorf("private_key_jwt requires jwks or jwks_uri")
	}
	if authMethod == "client_secret_jwt" && isPublic {
		return fmt.Errorf("client_secret_jwt requires a confidential client with a secret")
	}
	return nil
}

func ensureClientCredentialsGrant(grantTypes []string) []string {
	if contains(grantTypes, "client_credentials") {
		return grantTypes
	}
	return append(grantTypes, "client_credentials")
}

func (h *RegistrationHandler) validateAttestationConfigForClient(ctx context.Context, clientID string, att *config.ClientAttestationConfig) (*config.ClientAttestationConfig, error) {
	if att == nil {
		return nil, fmt.Errorf("attestation configuration required for attestation-based authentication")
	}
	if err := att.Validate(); err != nil {
		return nil, fmt.Errorf("invalid attestation configuration: %w", err)
	}
	if att.ClientID != "" && att.ClientID != clientID {
		return nil, fmt.Errorf("attestation config client_id must match the registered client_id")
	}
	if att.ClientID == "" {
		att.ClientID = clientID
	}
	if err := h.resolveTrustAnchors(ctx, att); err != nil {
		return nil, err
	}
	return att, nil
}

func (h *RegistrationHandler) resolvePersistAttestation(ctx context.Context, clientID, authMethod string, metadata ClientMetadata, grantTypes []string) (*config.ClientAttestationConfig, []string, error) {
	if authMethod == "attest_jwt_client_auth" || authMethod == "attest_tls_client_auth" {
		cfg, err := h.validateAttestationConfigForClient(ctx, clientID, metadata.AttestationConfig)
		if err != nil {
			return nil, grantTypes, err
		}
		return cfg, ensureClientCredentialsGrant(grantTypes), nil
	}
	if metadata.AttestationConfig == nil {
		return nil, grantTypes, nil
	}
	finalAttestationConfig := metadata.AttestationConfig
	if finalAttestationConfig.ClientID == "" {
		finalAttestationConfig.ClientID = clientID
	}
	return finalAttestationConfig, grantTypes, nil
}

func persistScopesAudienceClaims(cfg *config.Config, metadata ClientMetadata) (scopes, audience, claims []string) {
	if metadata.Scope != "" {
		scopes = splitScope(metadata.Scope)
	}
	if !contains(scopes, "openid") {
		scopes = append(scopes, "openid")
	}
	audience = append([]string(nil), metadata.Audience...)
	if cfg != nil {
		privileged := cfg.Security.PrivilegedClientID
		if privileged != "" && !contains(audience, privileged) {
			audience = append(audience, privileged)
		}
	}
	if metadata.Claims != "" {
		claims = splitScope(metadata.Claims)
	}
	return scopes, audience, claims
}

func (h *RegistrationHandler) resolvePersistSecret(ctx context.Context, clientID string, existing fosite.Client, metadata ClientMetadata, isPublic, rotateSecret bool) (clientSecret string, hashedSecret []byte, rotated bool, err error) {
	if isPublic {
		return "", nil, false, nil
	}
	if rotateSecret {
		clientSecret = metadata.ClientSecret
		if clientSecret == "" {
			return "", nil, false, fmt.Errorf("client_secret required when rotating secret")
		}
		hashedSecret, err = utils.HashSecret(clientSecret)
		if err != nil {
			return "", nil, false, fmt.Errorf("failed to hash client secret: %w", err)
		}
		return clientSecret, hashedSecret, true, nil
	}
	hashedSecret = existing.GetHashedSecret()
	if secret, ok := GetClientSecret(ctx, clientID, h.storage, h.secretManager); ok {
		clientSecret = secret
	}
	return clientSecret, hashedSecret, false, nil
}

func defaultTokenEndpointSigningAlg(signingAlg, authMethod string) string {
	if signingAlg != "" {
		return signingAlg
	}
	switch authMethod {
	case "client_secret_jwt":
		return "HS256"
	case "private_key_jwt":
		return "RS256"
	default:
		return signingAlg
	}
}

func persistHashedSecretBytes(isPublic bool, hashedSecret []byte) []byte {
	if isPublic {
		return nil
	}
	return hashedSecret
}

func buildPersistCustomClient(clientID string, metadata ClientMetadata, isPublic bool, hashedSecret []byte, grantTypes, responseTypes, scopes, audience, claims []string, parsedJWKS *jose.JSONWebKeySet, authMethod, signingAlg string) *types.CustomClient {
	return &types.CustomClient{
		DefaultClient: &fosite.DefaultClient{
			ID:            clientID,
			Secret:        persistHashedSecretBytes(isPublic, hashedSecret),
			RedirectURIs:  metadata.RedirectURIs,
			GrantTypes:    grantTypes,
			ResponseTypes: responseTypes,
			Scopes:        scopes,
			Audience:      audience,
			Public:        isPublic,
		},
		Claims:                            claims,
		ForceAuthentication:               metadata.ForceAuthentication,
		ForceConsent:                      metadata.ForceConsent,
		JSONWebKeysURI:                    metadata.JwksURI,
		JSONWebKeys:                       parsedJWKS,
		TokenEndpointAuthMethod:           authMethod,
		TokenEndpointAuthSigningAlgorithm: signingAlg,
	}
}

func (h *RegistrationHandler) persistSecretAndAttestation(ctx context.Context, clientID string, isPublic, rotated bool, clientSecret string, finalAttestationConfig *config.ClientAttestationConfig) error {
	if err := h.persistRotatedSecret(ctx, clientID, isPublic, rotated, clientSecret); err != nil {
		return err
	}
	if finalAttestationConfig == nil {
		_ = h.storage.DeleteAttestationConfig(ctx, clientID)
		return nil
	}
	if h.attestationManager != nil {
		h.attestationManager.AddClientConfig(clientID, finalAttestationConfig)
	}
	if err := h.storage.StoreAttestationConfig(ctx, clientID, finalAttestationConfig); err != nil {
		return fmt.Errorf("failed to store attestation config: %w", err)
	}
	return nil
}

func (h *RegistrationHandler) persistRotatedSecret(ctx context.Context, clientID string, isPublic, rotated bool, clientSecret string) error {
	if isPublic {
		_ = h.storage.DeleteClientSecret(ctx, clientID)
		return nil
	}
	if !rotated {
		return nil
	}
	encryptedSecret, err := h.secretManager.EncryptSecret(clientSecret)
	if err != nil {
		return fmt.Errorf("failed to encrypt client secret: %w", err)
	}
	if err := h.storage.StoreClientSecret(ctx, clientID, encryptedSecret); err != nil {
		return fmt.Errorf("failed to store client secret: %w", err)
	}
	return nil
}

func persistResponseSecret(isPublic, rotated bool, clientSecret string) string {
	if isPublic || !rotated {
		return ""
	}
	return clientSecret
}

func buildPersistClientResponse(clientID string, metadata ClientMetadata, authMethod, signingAlg string, grantTypes, responseTypes, scopes, claims, audience []string, finalAttestationConfig *config.ClientAttestationConfig, isPublic bool, responseSecret string) ClientResponse {
	return ClientResponse{
		ClientID:                          clientID,
		ClientSecret:                      responseSecret,
		ClientSecretExpiresAt:             0,
		ClientIdIssuedAt:                  0,
		RedirectURIs:                      metadata.RedirectURIs,
		TokenEndpointAuthMethod:           authMethod,
		TokenEndpointAuthSigningAlgorithm: signingAlg,
		GrantTypes:                        grantTypes,
		ResponseTypes:                     responseTypes,
		ClientName:                        metadata.ClientName,
		ClientURI:                         metadata.ClientURI,
		LogoURI:                           metadata.LogoURI,
		Scope:                             strings.Join(scopes, " "),
		Claims:                            strings.Join(claims, " "),
		Contacts:                          metadata.Contacts,
		TermsOfServiceURI:                 metadata.TermsOfServiceURI,
		PolicyURI:                         metadata.PolicyURI,
		JwksURI:                           metadata.JwksURI,
		Jwks:                              metadata.Jwks,
		SoftwareID:                        metadata.SoftwareID,
		SoftwareVersion:                   metadata.SoftwareVersion,
		ForceAuthentication:               metadata.ForceAuthentication,
		ForceConsent:                      metadata.ForceConsent,
		Audience:                          audience,
		AttestationConfig:                 finalAttestationConfig,
		Public:                            isPublic,
	}
}
