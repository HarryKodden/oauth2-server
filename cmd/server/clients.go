package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/go-jose/go-jose/v3"
	"github.com/ory/fosite"

	"oauth2-server/internal/auth"
	"oauth2-server/internal/store/storages"
	"oauth2-server/internal/store/types"
	"oauth2-server/internal/utils"
	"oauth2-server/pkg/config"
)

func loadExistingSQLiteClients() {
	sqliteStore, ok := dataStore.(*storages.SQLiteStore)
	if !ok {
		return
	}
	log.Printf("🔍 Loading existing clients from database...")
	clients, err := sqliteStore.GetAllClients(context.Background())
	if err != nil {
		log.Printf("⚠️ Failed to load clients from database: %v", err)
		return
	}
	for _, client := range clients {
		customStorage.Clients[client.GetID()] = client
		log.Printf("✅ Loaded client from database: %s", client.GetID())
	}
	log.Printf("✅ Loaded %d clients from database", len(clients))
}

func registerConfiguredClient(client config.ClientConfig) error {
	hashedSecret, err := utils.HashSecret(client.Secret)
	if err != nil {
		return fmt.Errorf("failed to hash secret for client %s: %w", client.ID, err)
	}

	log.Println("Registering client:", client.ID)

	client.Audience = audienceWithPrivileged(client)
	storePrivilegedSecret(client)

	authMethod, signingAlg := clientAuthSettings(client)
	newClient := &types.CustomClient{
		DefaultClient: &fosite.DefaultClient{
			ID:            client.ID,
			Secret:        hashedSecret,
			RedirectURIs:  client.RedirectURIs,
			GrantTypes:    grantTypesForMode(client),
			ResponseTypes: client.ResponseTypes,
			Scopes:        client.Scopes,
			Audience:      client.Audience,
			Public:        client.Public,
		},
		Claims:                            client.Claims,
		ForceAuthentication:               client.ForceAuthentication,
		ForceConsent:                      client.ForceConsent,
		JSONWebKeysURI:                    client.JwksURI,
		JSONWebKeys:                       parseOptionalClientJWKS(client),
		TokenEndpointAuthMethod:           authMethod,
		TokenEndpointAuthSigningAlgorithm: signingAlg,
	}

	customStorage.Clients[client.ID] = newClient
	if err := customStorage.CreateClient(context.Background(), newClient); err != nil {
		log.Printf("⚠️ Failed to persist client %s to storage: %v", client.ID, err)
	}
	return nil
}

func audienceWithPrivileged(client config.ClientConfig) []string {
	audience := client.Audience
	if len(audience) == 0 {
		audience = []string{client.ID}
	}
	if !client.Public {
		return audience
	}
	privilegedID := configuration.Security.PrivilegedClientID
	if privilegedID == "" || containsString(audience, privilegedID) {
		return audience
	}
	return append(audience, privilegedID)
}

func storePrivilegedSecret(client config.ClientConfig) {
	if client.ID != configuration.Security.PrivilegedClientID {
		return
	}
	privilegedClientSecrets[client.ID] = client.Secret
	log.Printf("✅ Stored plain text secret for privileged client: %s", client.ID)
}

func grantTypesForMode(client config.ClientConfig) []string {
	grantTypes := client.GrantTypes
	if !configuration.IsProxyMode() {
		return grantTypes
	}
	if containsString(grantTypes, "client_credentials") {
		return grantTypes
	}
	log.Printf("✅ Added client_credentials grant type to pre-configured client %s for proxy mode", client.ID)
	return append(grantTypes, "client_credentials")
}

func clientAuthSettings(client config.ClientConfig) (authMethod, signingAlg string) {
	authMethod = client.TokenEndpointAuthMethod
	if authMethod == "" {
		if client.Public {
			authMethod = "none"
		} else {
			authMethod = "client_secret_basic"
		}
	}
	signingAlg = client.TokenEndpointAuthSigningAlgorithm
	if signingAlg != "" {
		return authMethod, signingAlg
	}
	switch authMethod {
	case "client_secret_jwt":
		signingAlg = "HS256"
	case "private_key_jwt":
		signingAlg = "RS256"
	}
	return authMethod, signingAlg
}

func parseOptionalClientJWKS(client config.ClientConfig) *jose.JSONWebKeySet {
	if client.Jwks == "" {
		return nil
	}
	parsed, err := auth.ParseClientJWKS(json.RawMessage(client.Jwks))
	if err != nil {
		log.Printf("⚠️ Invalid jwks for client %s: %v", client.ID, err)
		return nil
	}
	return parsed
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
