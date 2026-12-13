package auth

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"

	"oauth2-server/internal/attestation"
	"oauth2-server/internal/store"
	"oauth2-server/internal/utils"
	"oauth2-server/pkg/config"

	"github.com/ory/fosite"
)

type fositeClientKey string

const proxyTokenContextKey = "proxy_token"

// ClientAuthStrategy implements a composite client authentication strategy
// that handles attestation-based authentication and standard OAuth2 client authentication
type ClientAuthStrategy struct {
	AttestationManager *attestation.VerifierManager
	Storage            store.Storage
	Config             *config.Config
	AssertionVerifier  *AssertionVerifier
}

// NewClientAuthStrategy creates a new composite client authentication strategy
func NewClientAuthStrategy(
	attestationManager *attestation.VerifierManager,
	storage store.Storage,
	cfg *config.Config,
	assertionVerifier *AssertionVerifier,
) fosite.ClientAuthenticationStrategy {
	strategy := &ClientAuthStrategy{
		AttestationManager: attestationManager,
		Storage:            storage,
		Config:             cfg,
		AssertionVerifier:  assertionVerifier,
	}
	return strategy.AuthenticateClient
}

// AuthenticateClient implements the fosite.ClientAuthenticationStrategy interface
// It handles attestation authentication and standard OAuth2 client authentication methods
func (s *ClientAuthStrategy) AuthenticateClient(ctx context.Context, r *http.Request, form url.Values) (fosite.Client, error) {
	if client, handled, err := s.tryProxyFormClient(ctx, form); handled {
		return client, err
	}

	clientID := form.Get("client_id")
	if client, handled, err := s.tryProxyGrantClient(ctx, clientID); handled {
		return client, err
	}
	if client, ok := clientFromRequestContext(ctx); ok {
		return wrapPublicForProxy(ctx, client), nil
	}
	if client, err := s.tryAttestationAuth(ctx, form, clientID); client != nil || err != nil {
		return client, err
	}
	return s.authenticateStandard(ctx, r, form)
}

func (s *ClientAuthStrategy) tryProxyFormClient(ctx context.Context, form url.Values) (fosite.Client, bool, error) {
	if ctx.Value(proxyTokenContextKey) == nil {
		return nil, false, nil
	}
	clientID := form.Get("client_id")
	if clientID == "" {
		return nil, false, nil
	}
	client, err := s.Storage.GetClient(ctx, clientID)
	if err != nil {
		return nil, true, fosite.ErrInvalidClient.WithHint("Unknown client")
	}
	if client.IsPublic() {
		return &PublicClientWrapper{Client: client}, true, nil
	}
	return client, true, nil
}

func (s *ClientAuthStrategy) tryProxyGrantClient(ctx context.Context, clientID string) (fosite.Client, bool, error) {
	if ctx.Value(proxyTokenContextKey) == nil || clientID == "" {
		return nil, false, nil
	}
	client, err := s.Storage.GetClient(ctx, clientID)
	if err != nil {
		return nil, true, fosite.ErrInvalidClient.WithHint("Unknown client")
	}
	if !hasClientCredentialsGrant(client) {
		grantWrappedClient := &GrantTypeWrapper{
			Client:          client,
			ExtraGrantTypes: []string{"client_credentials"},
		}
		if client.IsPublic() {
			return &PublicClientWrapper{Client: grantWrappedClient}, true, nil
		}
		return grantWrappedClient, true, nil
	}
	if client.IsPublic() {
		return &PublicClientWrapper{Client: client}, true, nil
	}
	return client, true, nil
}

func hasClientCredentialsGrant(client fosite.Client) bool {
	for _, gt := range client.GetGrantTypes() {
		if gt == "client_credentials" {
			return true
		}
	}
	return false
}

func clientFromRequestContext(ctx context.Context) (fosite.Client, bool) {
	client := ctx.Value(fositeClientKey("client"))
	if client == nil {
		return nil, false
	}
	fositeClient, ok := client.(fosite.Client)
	return fositeClient, ok
}

func wrapPublicForProxy(ctx context.Context, client fosite.Client) fosite.Client {
	if ctx.Value(proxyTokenContextKey) != nil && client.IsPublic() {
		return &PublicClientWrapper{Client: client}
	}
	return client
}

func (s *ClientAuthStrategy) tryAttestationAuth(ctx context.Context, form url.Values, clientID string) (fosite.Client, error) {
	if clientID == "" || s.AttestationManager == nil || !s.AttestationManager.IsAttestationEnabled(clientID) {
		return nil, nil
	}
	authMethod := s.determineAuthMethod(form)
	if authMethod == "" {
		return nil, nil
	}
	return s.authenticateWithAttestation(ctx, form, authMethod)
}

// GrantTypeWrapper wraps a fosite client to add extra grant types
type GrantTypeWrapper struct {
	fosite.Client
	ExtraGrantTypes []string
}

// GetGrantTypes returns the client's grant types plus any extra ones
func (w *GrantTypeWrapper) GetGrantTypes() fosite.Arguments {
	original := w.Client.GetGrantTypes()
	return append(original, w.ExtraGrantTypes...)
}

// PublicClientWrapper wraps a fosite client to override IsPublic for proxy token creation
type PublicClientWrapper struct {
	fosite.Client
}

// IsPublic returns false for proxy token creation to allow client_credentials grant
func (w *PublicClientWrapper) IsPublic() bool {
	return false
}

// GetHashedSecret returns a fake secret for proxy token creation
func (w *PublicClientWrapper) GetHashedSecret() []byte {
	return []byte("$2a$10$fakehashforproxyclient")
}

// GetTokenEndpointAuthMethod returns client_secret_basic for proxy token creation
func (w *PublicClientWrapper) GetTokenEndpointAuthMethod() string {
	return "client_secret_basic"
}

// AttestationClientWrapper wraps a fosite client to override IsPublic for attestation-authenticated clients
type AttestationClientWrapper struct {
	fosite.Client
	attestationAuthenticated bool
}

// IsPublic returns false for attestation-authenticated clients to allow client_credentials grant
func (w *AttestationClientWrapper) IsPublic() bool {
	if w.attestationAuthenticated {
		return false
	}
	return w.Client.IsPublic()
}

// authenticateWithAttestation handles attestation-based client authentication
func (s *ClientAuthStrategy) authenticateWithAttestation(ctx context.Context, form url.Values, authMethod string) (fosite.Client, error) {
	clientID := form.Get("client_id")

	// Get the appropriate verifier
	verifier, err := s.AttestationManager.GetVerifier(clientID, authMethod)
	if err != nil {
		return nil, err
	}

	// Perform attestation verification based on method
	var result *attestation.AttestationResult

	switch authMethod {
	case "attest_jwt_client_auth":
		// Extract JWT from client_assertion parameter
		clientAssertion := form.Get("client_assertion")
		if clientAssertion == "" {
			return nil, fosite.ErrInvalidRequest.WithHint("Missing client_assertion for JWT attestation")
		}

		if jwtVerifier, ok := verifier.(attestation.AttestationVerifier); ok {
			result, err = jwtVerifier.VerifyAttestation(clientAssertion)
		} else {
			return nil, fosite.ErrServerError.WithHint("Invalid JWT verifier")
		}

	case "attest_tls_client_auth":
		// For TLS attestation, we would need the TLS connection state
		// This would require access to the http.Request
		// For now, we'll skip TLS attestation in this strategy
		return nil, fosite.ErrInvalidRequest.WithHint("TLS attestation not supported")

	default:
		return nil, fosite.ErrInvalidRequest.WithHintf("Unsupported attestation method: %s", authMethod)
	}

	if err != nil {
		return nil, fosite.ErrInvalidClient.WithHint("Attestation verification failed")
	}

	if !result.Valid {
		return nil, fosite.ErrInvalidClient.WithHint("Invalid attestation")
	}

	// Enforce that attestation audience includes this authorization server when configured.
	if s.AssertionVerifier != nil && len(s.AssertionVerifier.AcceptedAudiences) > 0 {
		if !attestationAudienceAccepted(result.Audiences, s.AssertionVerifier.AcceptedAudiences) {
			return nil, fosite.ErrInvalidClient.WithHint("Attestation audience does not match this authorization server")
		}
	}

	// Get the client from store
	client, err := s.Storage.GetClient(ctx, result.ClientID)
	if err != nil {
		return nil, fosite.ErrInvalidClient.WithHint("Unknown client")
	}

	// Store attestation result in request context for later use
	attestation.WithAttestationResult(ctx, result)

	// Wrap the client to override IsPublic for attestation authentication
	wrappedClient := &AttestationClientWrapper{
		Client:                   client,
		attestationAuthenticated: true,
	}

	return wrappedClient, nil
}

func attestationAudienceAccepted(got, accepted []string) bool {
	for _, want := range accepted {
		if want == "" {
			continue
		}
		for _, a := range got {
			if a == want {
				return true
			}
		}
	}
	return false
}

// authenticateStandard handles standard OAuth2 client authentication methods
func (s *ClientAuthStrategy) authenticateStandard(ctx context.Context, r *http.Request, form url.Values) (fosite.Client, error) {
	clientID := form.Get("client_id")

	if client, handled, err := s.authenticateBasic(ctx, r, clientID); handled {
		return client, err
	}
	if client, handled, err := s.authenticateClientSecretPost(ctx, clientID, form.Get("client_secret")); handled {
		return client, err
	}
	if client, handled, err := s.authenticateJWTAssertion(ctx, form, clientID); handled {
		return client, err
	}
	if client, handled, err := s.authenticatePublicClient(ctx, clientID); handled {
		return client, err
	}
	return nil, fosite.ErrInvalidClient.WithHint("Client authentication failed")
}

func (s *ClientAuthStrategy) authenticateBasic(ctx context.Context, r *http.Request, formClientID string) (fosite.Client, bool, error) {
	auth := r.Header.Get("Authorization")
	if auth == "" || !strings.HasPrefix(auth, "Basic ") {
		return nil, false, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(auth[6:])
	if err != nil {
		return nil, false, nil
	}
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return nil, false, nil
	}
	reqClientID, clientSecret := parts[0], parts[1]
	if formClientID != "" && formClientID != reqClientID {
		return nil, true, fosite.ErrInvalidClient.WithHint("Client ID mismatch between form and authorization header")
	}
	return s.verifyClientSecret(ctx, reqClientID, clientSecret)
}

func (s *ClientAuthStrategy) authenticateClientSecretPost(ctx context.Context, clientID, clientSecret string) (fosite.Client, bool, error) {
	if clientID == "" || clientSecret == "" {
		return nil, false, nil
	}
	return s.verifyClientSecret(ctx, clientID, clientSecret)
}

func (s *ClientAuthStrategy) verifyClientSecret(ctx context.Context, clientID, clientSecret string) (fosite.Client, bool, error) {
	client, err := s.Storage.GetClient(ctx, clientID)
	if err != nil {
		return nil, true, fosite.ErrInvalidClient.WithHint("Unknown client")
	}
	if !utils.ValidateSecret(clientSecret, client.GetHashedSecret()) {
		return nil, true, fosite.ErrInvalidClient.WithHint("Invalid client credentials")
	}
	return client, true, nil
}

func (s *ClientAuthStrategy) authenticateJWTAssertion(ctx context.Context, form url.Values, clientID string) (fosite.Client, bool, error) {
	clientAssertionType := form.Get("client_assertion_type")
	clientAssertion := form.Get("client_assertion")
	if clientAssertionType != clientAssertionJWTBearerType || clientAssertion == "" {
		return nil, false, nil
	}
	if s.AssertionVerifier == nil {
		return nil, true, fosite.ErrServerError.WithHint("JWT client assertion authentication is not configured")
	}
	client, err := s.AssertionVerifier.Authenticate(ctx, clientAssertionType, clientAssertion, clientID)
	return client, true, err
}

func (s *ClientAuthStrategy) authenticatePublicClient(ctx context.Context, clientID string) (fosite.Client, bool, error) {
	if clientID == "" {
		return nil, false, nil
	}
	client, err := s.Storage.GetClient(ctx, clientID)
	if err != nil {
		return nil, true, fosite.ErrInvalidClient.WithHint("Unknown client")
	}
	if client.IsPublic() || len(client.GetHashedSecret()) == 0 {
		return client, true, nil
	}
	return nil, false, nil
}

// determineAuthMethod determines the attestation authentication method from the form
func (s *ClientAuthStrategy) determineAuthMethod(form url.Values) string {
	if form.Get("client_assertion_type") != clientAssertionJWTBearerType {
		return ""
	}
	if s.supportsJWTAttestation(form.Get("client_id")) {
		return "attest_jwt_client_auth"
	}
	if strings.Contains(form.Get("client_assertion"), "att_") {
		return "attest_jwt_client_auth"
	}
	return ""
}

func (s *ClientAuthStrategy) supportsJWTAttestation(clientID string) bool {
	if s.AttestationManager == nil || !s.AttestationManager.IsAttestationEnabled(clientID) {
		return false
	}
	supportedMethods, err := s.AttestationManager.GetSupportedMethods(clientID)
	if err != nil {
		return false
	}
	for _, method := range supportedMethods {
		if method == "attest_jwt_client_auth" {
			return true
		}
	}
	return false
}
