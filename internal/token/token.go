package token

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"oauth2-server/internal/attestation"
	"oauth2-server/internal/cimd"
	"oauth2-server/internal/handlers"
	"oauth2-server/internal/metrics"
	"oauth2-server/internal/store"
	"oauth2-server/pkg/config"
	"strings"
	"time"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
	"github.com/ory/fosite/handler/rfc8693"
	"github.com/ory/fosite/token/jwt"
	"github.com/sirupsen/logrus"
)

// Context key type for request context
type contextKey string

const proxyTokenContextKey contextKey = "proxy_token"

// TokenHandler manages OAuth2 token requests using pure fosite implementation
type TokenHandler struct {
	OAuth2Provider              fosite.OAuth2Provider
	Configuration               *config.Config
	Log                         *logrus.Logger
	Metrics                     *metrics.MetricsCollector
	AttestationManager          *attestation.VerifierManager
	Storage                     store.Storage
	SecretManager               *store.SecretManager
	AuthCodeToStateMap          *map[string]string
	AuthCodeToNonceMap          *map[string]string // authorization_code -> original_nonce
	AuthCodeToDPoPJKTMap        *map[string]string // authorization_code -> dpop_jkt (proxy binding)
	AuthCodeToClientIDMap       *map[string]string
	AuthCodeIssuedAtMap         *map[string]time.Time
	DeviceCodeToUpstreamMap     *map[string]handlers.DeviceCodeMapping
	AccessTokenToIssuerStateMap *map[string]string
	AccessTokenStrategy         interface{} // Will be oauth2.AccessTokenStrategy
	RefreshTokenStrategy        interface{} // Will be oauth2.RefreshTokenStrategy
	// Signer is used to sign ID tokens (PS256) when proxying upstream id_tokens
	Signer *jwt.DefaultSigner
	// ClientAuth authenticates confidential clients on proxy token paths (skips fosite NewAccessRequest).
	ClientAuth fosite.ClientAuthenticationStrategy
}

// NewTokenHandler creates a new TokenHandler
func NewTokenHandler(
	provider fosite.OAuth2Provider,
	config *config.Config,
	logger *logrus.Logger,
	metricsCollector *metrics.MetricsCollector,
	attestationManager *attestation.VerifierManager,
	storage store.Storage,
	secretManager *store.SecretManager,
	authCodeToStateMap *map[string]string,
	authCodeToNonceMap *map[string]string,
	authCodeToDPoPJKTMap *map[string]string,
	authCodeToClientIDMap *map[string]string,
	authCodeIssuedAtMap *map[string]time.Time,
	deviceCodeToUpstreamMap *map[string]handlers.DeviceCodeMapping,
	accessTokenToIssuerStateMap *map[string]string,
	accessTokenStrategy interface{},
	refreshTokenStrategy interface{},
	signer *jwt.DefaultSigner,
	clientAuth fosite.ClientAuthenticationStrategy,
) *TokenHandler {
	return &TokenHandler{
		OAuth2Provider:              provider,
		Configuration:               config,
		Log:                         logger,
		Metrics:                     metricsCollector,
		AttestationManager:          attestationManager,
		Storage:                     storage,
		SecretManager:               secretManager,
		AuthCodeToStateMap:          authCodeToStateMap,
		AuthCodeToNonceMap:          authCodeToNonceMap,
		AuthCodeToDPoPJKTMap:        authCodeToDPoPJKTMap,
		AuthCodeToClientIDMap:       authCodeToClientIDMap,
		AuthCodeIssuedAtMap:         authCodeIssuedAtMap,
		DeviceCodeToUpstreamMap:     deviceCodeToUpstreamMap,
		AccessTokenToIssuerStateMap: accessTokenToIssuerStateMap,
		AccessTokenStrategy:         accessTokenStrategy,
		RefreshTokenStrategy:        refreshTokenStrategy,
		Signer:                      signer,
		ClientAuth:                  clientAuth,
	}
}

// ServeHTTP implements the http.Handler interface for the token endpoint
func (h *TokenHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if err := recover(); err != nil {
			h.Log.Errorf("❌ [TOKEN] Panic in ServeHTTP: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
		}
	}()
	h.Log.Infof("🔍 [TOKEN] ServeHTTP called with method: %s, path: %s", r.Method, r.URL.Path)
	h.HandleTokenRequest(w, r)
}

// HandleTokenRequest processes OAuth2 token requests using pure fosite
func (h *TokenHandler) HandleTokenRequest(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if err := recover(); err != nil {
			h.Log.Errorf("❌ [TOKEN] Panic in HandleTokenRequest: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
		}
	}()
	h.Log.Infof("🔍 [TOKEN] HandleTokenRequest called - REQUEST RECEIVED")
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseForm(); err != nil {
		h.Log.Errorf("❌ Failed to parse form: %v", err)
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	h.Log.Debugf("🔍 [TOKEN] Form parsed successfully, form values: %v", r.Form)

	if !h.registerCIMDClientForTokenRequest(w, r) {
		return
	}

	grantType := r.FormValue("grant_type")
	h.Log.Infof("🔍 [TOKEN] Extracted grant_type: '%s'", grantType)
	h.Log.Infof("🔍 [TOKEN] Processing grant_type: %s, IsProxyMode: %t", grantType, h.Configuration.IsProxyMode())

	ensureClientIDFromBasicAuth(r)
	clientID := r.FormValue("client_id")

	h.Log.Infof("🔍 [TOKEN] HandleTokenRequest: grantType='%s', clientID='%s', IsProxyMode=%t", grantType, clientID, h.Configuration.IsProxyMode())

	// Check if proxy mode is enabled and if we should proxy this request
	// Token exchange is handled by our proxy path so we can fall back when the upstream does not support RFC 8693.
	h.Log.Debugf("🔍 Token: Checking proxy mode: IsProxyMode=%t, grantType='%s'", h.Configuration.IsProxyMode(), grantType)
	if h.dispatchProxyGrant(w, r, grantType) {
		return
	}

	ensureClientIDFromBasicAuth(r)

	h.Log.Debugf("🔍 Token request - Grant Type: %s, Client ID: %s", grantType, clientID)

	ctx := r.Context()
	session, oidcSession := h.newAccessSessionForGrant(ctx, r, grantType, clientID)

	h.Log.Debugf("🔍 [DEBUG] Request details before NewAccessRequest:")
	h.Log.Debugf("🔍 [DEBUG] Grant Type: %s", grantType)
	h.Log.Debugf("🔍 [DEBUG] Client ID: %s", clientID)
	h.Log.Debugf("🔍 [DEBUG] Session Subject: '%s', Username: '%s'", session.GetSubject(), session.GetUsername())

	accessRequest, err := h.OAuth2Provider.NewAccessRequest(ctx, r, session)
	if err != nil {
		h.writeNewAccessRequestError(ctx, w, accessRequest, grantType, err)
		return
	}

	h.grantAuthorizationCodeScopesFromRequestSession(grantType, accessRequest, oidcSession)

	h.Log.Debugf("🔍 Token: Session after NewAccessRequest - Subject: '%s', Username: '%s'",
		session.GetSubject(), session.GetUsername())
	if ds, ok := session.(*openid.DefaultSession); ok && ds.Claims != nil {
		h.Log.Debugf("🔍 Token: Session Claims - Subject: '%s', Issuer: '%s'",
			ds.Claims.Subject, ds.Claims.Issuer)
	}

	h.grantAuthorizationCodeScopesFromStorage(ctx, r, grantType, session, accessRequest, oidcSession)
	h.grantClientCredentialsScopesAndAudiences(grantType, accessRequest, oidcSession)

	boundJKT := h.lookupBoundDPoPJKT(r, accessRequest.GetSession())
	dpopJKT, dpopErr := h.processDPoPForTokenRequest(r, accessRequest.GetSession(), boundJKT)
	if dpopErr != nil {
		h.writeTokenDPoPError(ctx, w, accessRequest, grantType, clientID, dpopErr)
		return
	}

	if ds, ok := accessRequest.GetSession().(*openid.DefaultSession); ok {
		handlers.StripIDTokenInternalClaims(ds, accessRequest.GetRequestForm())
	}

	accessResponse, err := h.OAuth2Provider.NewAccessResponse(ctx, accessRequest)
	if err != nil {
		h.writeNewAccessResponseError(ctx, w, accessRequest, grantType, err)
		return
	}

	handlers.ApplyDPoPToAccessResponse(accessResponse, dpopJKT)
	if dpopJKT != "" {
		w.Header().Set("DPoP-Nonce", h.getDPoPVerifier().Nonces.Issue())
	}

	h.OAuth2Provider.WriteAccessResponse(ctx, w, accessRequest, accessResponse)
	h.recordSuccessfulTokenMetrics(accessRequest, accessResponse, grantType)
	h.Log.Debugf("✅ Token request handled successfully by fosite")
}

func (h *TokenHandler) registerCIMDClientForTokenRequest(w http.ResponseWriter, r *http.Request) bool {
	if !h.Configuration.CIMD.Enabled {
		return true
	}
	cid := r.FormValue("client_id")
	if cid == "" || !cimd.IsCIMDClientID(cid, h.Configuration) {
		return true
	}
	h.Log.Printf("🔍 CIMD: Detected CIMD client_id on token endpoint: %s", cid)
	if h.Configuration.CIMD.AlwaysRetrieved {
		h.refreshCIMDClientMetadata(r, cid)
		return true
	}
	if _, err := h.Storage.GetClient(r.Context(), cid); err != nil {
		return h.registerMissingCIMDClient(w, r, cid)
	}
	return true
}

func (h *TokenHandler) refreshCIMDClientMetadata(r *http.Request, cid string) {
	h.Log.Printf("🔄 CIMD: AlwaysRetrieved enabled, attempting to re-fetch and register metadata for %s", cid)
	if _, err := cimd.RegisterClientFromMetadata(r.Context(), h.Configuration, h.Storage, cid); err != nil {
		h.Log.Warnf("⚠️ CIMD: Failed to re-retrieve metadata for %s: %v", cid, err)
		return
	}
	h.Log.Printf("✅ CIMD: Re-retrieved and updated metadata for %s", cid)
}

func (h *TokenHandler) registerMissingCIMDClient(w http.ResponseWriter, r *http.Request, cid string) bool {
	h.Log.Printf("🔄 CIMD: Client %s not found, attempting to fetch and register metadata", cid)
	if _, err := cimd.RegisterClientFromMetadata(r.Context(), h.Configuration, h.Storage, cid); err != nil {
		h.Log.Printf("❌ CIMD: Failed to register client from metadata %s: %v", cid, err)
		h.OAuth2Provider.WriteAccessError(r.Context(), w, nil, fosite.ErrInvalidClient.WithHint("Failed to register client metadata"))
		return false
	}
	h.Log.Printf("✅ CIMD: Registered client %s from metadata", cid)
	return true
}

func ensureClientIDFromBasicAuth(r *http.Request) {
	if r.FormValue("client_id") != "" {
		return
	}
	if username, _, ok := r.BasicAuth(); ok {
		r.Form.Set("client_id", username)
		return
	}
	// private_key_jwt / client_secret_jwt often omit form client_id; peek assertion.
	if assertion := r.FormValue("client_assertion"); assertion != "" {
		if cid := clientIDFromAssertionJWT(assertion); cid != "" {
			r.Form.Set("client_id", cid)
		}
	}
}

// authenticateProxyTokenClient runs client authentication for proxy grant paths that
// bypass fosite.NewAccessRequest (which would otherwise authenticate).
func (h *TokenHandler) authenticateProxyTokenClient(w http.ResponseWriter, r *http.Request) bool {
	if h.ClientAuth == nil {
		return true
	}
	form := r.PostForm
	if len(form) == 0 {
		form = r.Form
	}
	client, err := h.ClientAuth(r.Context(), r, form)
	if err != nil {
		h.Log.Errorf("❌ [TOKEN] Client authentication failed: %v", err)
		status := http.StatusUnauthorized
		code := "invalid_client"
		desc := "Client authentication failed"
		if rfcErr := fosite.ErrorToRFC6749Error(err); rfcErr != nil {
			if rfcErr.CodeField > 0 {
				status = rfcErr.CodeField
			}
			if rfcErr.ErrorField != "" {
				code = rfcErr.ErrorField
			}
			if rfcErr.HintField != "" {
				desc = rfcErr.HintField
			} else if rfcErr.DescriptionField != "" {
				desc = rfcErr.DescriptionField
			}
		}
		writeTokenJSONError(w, status, code, desc)
		return false
	}
	if r.Form.Get("client_id") == "" {
		r.Form.Set("client_id", client.GetID())
	}
	return true
}

// clientIDFromAssertionJWT peeks sub/iss from an unverified client_assertion JWT for routing.
func clientIDFromAssertionJWT(clientAssertion string) string {
	parts := strings.Split(clientAssertion, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return ""
	}
	if sub, ok := claims["sub"].(string); ok && sub != "" {
		return sub
	}
	if iss, ok := claims["iss"].(string); ok && iss != "" {
		return iss
	}
	return ""
}

func (h *TokenHandler) dispatchProxyGrant(w http.ResponseWriter, r *http.Request, grantType string) bool {
	if !h.Configuration.IsProxyMode() {
		return false
	}
	switch grantType {
	case "authorization_code":
		h.Log.Infof("🔄 [TOKEN] Entering proxy mode for grant_type: %s", grantType)
		if !h.authenticateProxyTokenClient(w, r) {
			return true
		}
		h.handleProxyAuthorizationCode(w, r)
		return true
	case "urn:ietf:params:oauth:grant-type:device_code":
		h.Log.Infof("🔄 [TOKEN] Entering proxy mode for grant_type: %s", grantType)
		if !h.authenticateProxyTokenClient(w, r) {
			return true
		}
		h.handleProxyDeviceCode(w, r)
		return true
	case "refresh_token":
		h.Log.Infof("🔄 [TOKEN] Entering proxy mode for grant_type: %s", grantType)
		if !h.authenticateProxyTokenClient(w, r) {
			return true
		}
		h.handleProxyRefreshToken(w, r)
		return true
	case "urn:ietf:params:oauth:grant-type:token-exchange":
		h.Log.Infof("🔄 [TOKEN] Entering proxy mode for grant_type: %s", grantType)
		if !h.authenticateProxyTokenClient(w, r) {
			return true
		}
		h.handleProxyTokenExchange(w, r)
		return true
	default:
		return false
	}
}

func (h *TokenHandler) newAccessSessionForGrant(ctx context.Context, r *http.Request, grantType, clientID string) (fosite.Session, *openid.DefaultSession) {
	h.Log.Debugf("🔍 Token: Grant type check - grantType='%s', is_auth_code=%t, is_device_code=%t", grantType, grantType == "authorization_code", grantType == "urn:ietf:params:oauth:grant-type:device_code")
	if grantType == "urn:ietf:params:oauth:grant-type:token-exchange" {
		session := &rfc8693.TokenExchangeSession{
			ExpiresAt: make(map[fosite.TokenType]time.Time),
			Extra:     make(map[string]interface{}),
		}
		h.Log.Debugf("🔍 Token: Using TokenExchangeSession for token exchange grant")
		return session, nil
	}
	oidcSession := &openid.DefaultSession{}
	if grantType == "refresh_token" {
		oidcSession.Subject = clientID
		oidcSession.Username = clientID
		h.Log.Debugf("🔍 Token: Set session to client_id for grant type: %s", grantType)
	} else {
		h.Log.Debugf("🔍 Token: Left session empty for grant type: %s", grantType)
	}
	if oidcSession.Claims == nil {
		oidcSession.Claims = &jwt.IDTokenClaims{}
	}
	if oidcSession.Claims.Extra == nil {
		oidcSession.Claims.Extra = make(map[string]interface{})
	}
	h.Log.Debugf("🔍 Token: Created empty session at address: %p", oidcSession)
	h.Log.Debugf("🔍 Token: Session before NewAccessRequest - Subject: '%s'", oidcSession.GetSubject())
	h.storeAttestationInSession(ctx, oidcSession)
	h.storeIssuerStateInSession(r, oidcSession)
	return oidcSession, oidcSession
}

func (h *TokenHandler) writeNewAccessRequestError(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, grantType string, err error) {
	h.Log.Errorf("❌ NewAccessRequest failed: %v", err)
	h.Log.Errorf("❌ Error type: %T", err)
	h.Log.Errorf("❌ Error details: %+v", err)
	if fositeErr, ok := err.(*fosite.RFC6749Error); ok {
		h.Log.Errorf("❌ Fosite error name: %s", fositeErr.ErrorField)
		h.Log.Errorf("❌ Fosite error description: %s", fositeErr.DescriptionField)
		h.Log.Errorf("❌ Fosite error hint: %s", fositeErr.HintField)
	}
	if h.Metrics != nil {
		h.Metrics.RecordTokenRequest(grantType, "unknown", "error")
	}
	h.OAuth2Provider.WriteAccessError(ctx, w, accessRequest, err)
}

func (h *TokenHandler) grantAuthorizationCodeScopesFromRequestSession(grantType string, accessRequest fosite.AccessRequester, oidcSession *openid.DefaultSession) {
	if grantType != "authorization_code" {
		return
	}
	ds, ok := accessRequest.GetSession().(*openid.DefaultSession)
	if !ok {
		return
	}
	scopeStrings := handlers.SessionGrantedScopes(ds)
	if len(scopeStrings) == 0 {
		return
	}
	for _, scopeStr := range scopeStrings {
		accessRequest.GrantScope(scopeStr)
	}
	h.Log.Debugf("✅ Granted scopes for authorization_code from session: %v", scopeStrings)
	if oidcSession != nil {
		handlers.SetSessionGrantedScopes(oidcSession, scopeStrings)
		h.Log.Debugf("✅ Stored granted scopes in session: %v", scopeStrings)
	}
}

func (h *TokenHandler) grantAuthorizationCodeScopesFromStorage(ctx context.Context, r *http.Request, grantType string, session fosite.Session, accessRequest fosite.AccessRequester, oidcSession *openid.DefaultSession) {
	if grantType != "authorization_code" {
		return
	}
	authCode := r.FormValue("code")
	if authCode == "" {
		return
	}
	requester, err := h.Storage.GetAuthorizeCodeSession(ctx, authCode, session)
	if err != nil || requester == nil {
		h.Log.Errorf("❌ Failed to get auth code session: %v", err)
		return
	}
	defaultSession, ok := requester.GetSession().(*openid.DefaultSession)
	if !ok {
		return
	}
	grantedScopes := handlers.SessionGrantedScopes(defaultSession)
	if len(grantedScopes) == 0 {
		return
	}
	h.Log.Debugf("🔍 Retrieved granted scopes from auth code session: %v", grantedScopes)
	for _, scope := range grantedScopes {
		accessRequest.GrantScope(scope)
	}
	h.Log.Debugf("✅ Granted scopes for authorization_code: %v", grantedScopes)
	if oidcSession != nil {
		handlers.SetSessionGrantedScopes(oidcSession, grantedScopes)
		h.Log.Debugf("✅ Stored granted scopes in session: %v", grantedScopes)
	}
}

func intersectPreserveRequested(requested, allowed []string) []string {
	var granted []string
	for _, req := range requested {
		for _, item := range allowed {
			if req == item {
				granted = append(granted, req)
				break
			}
		}
	}
	return granted
}

func (h *TokenHandler) grantClientCredentialsScopesAndAudiences(grantType string, accessRequest fosite.AccessRequester, oidcSession *openid.DefaultSession) {
	if grantType != "client_credentials" {
		return
	}
	client := accessRequest.GetClient()
	requestedScopes := accessRequest.GetRequestedScopes()
	clientScopes := client.GetScopes()
	requestedAudiences := accessRequest.GetRequestedAudience()
	clientAudiences := client.GetAudience()

	h.Log.Debugf("🔍 Client credentials scope and audience handling - Client: %s, Requested Scopes: %v, Client scopes: %v, Requested Audiences: %v, Client audiences: %v",
		client.GetID(), requestedScopes, clientScopes, requestedAudiences, clientAudiences)

	grantedScopes := clientScopes
	if len(requestedScopes) == 0 {
		h.Log.Debugf("🔍 No scopes requested, granting all client scopes: %v", grantedScopes)
	} else {
		grantedScopes = intersectPreserveRequested(requestedScopes, clientScopes)
		h.Log.Debugf("🔍 Granted intersection of scopes: %v", grantedScopes)
	}

	grantedAudiences := clientAudiences
	if len(requestedAudiences) == 0 {
		h.Log.Debugf("🔍 No audiences requested, granting all client audiences: %v", grantedAudiences)
	} else {
		grantedAudiences = intersectPreserveRequested(requestedAudiences, clientAudiences)
		h.Log.Debugf("🔍 Granted intersection of audiences: %v", grantedAudiences)
	}

	for _, scope := range grantedScopes {
		accessRequest.GrantScope(scope)
	}
	for _, audience := range grantedAudiences {
		accessRequest.GrantAudience(audience)
	}

	h.Log.Debugf("✅ Set granted scopes for client_credentials: %v", grantedScopes)
	h.Log.Debugf("✅ Set granted audiences for client_credentials: %v", grantedAudiences)

	if oidcSession != nil {
		handlers.SetSessionGrantedScopes(oidcSession, grantedScopes)
		h.Log.Debugf("✅ Stored granted scopes in session for client_credentials: %v", grantedScopes)
	}
}

func (h *TokenHandler) writeTokenDPoPError(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, grantType, clientID string, dpopErr error) {
	if errors.Is(dpopErr, handlers.ErrUseDPoPNonce) {
		handlers.WriteUseDPoPNonce(w, h.getDPoPVerifier())
		return
	}
	h.Log.Errorf("❌ DPoP processing failed: %v", dpopErr)
	if h.Metrics != nil {
		h.Metrics.RecordTokenRequest(grantType, clientID, "error")
	}
	h.OAuth2Provider.WriteAccessError(ctx, w, accessRequest, dpopErr)
}

func (h *TokenHandler) writeNewAccessResponseError(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, grantType string, err error) {
	h.Log.Errorf("❌ NewAccessResponse failed: %v", err)
	h.Log.Debugf("🔍 Access request details - Client: %s, Grant: %s, Scopes: %v",
		accessRequest.GetClient().GetID(),
		accessRequest.GetGrantTypes(),
		accessRequest.GetGrantedScopes())
	if h.Metrics != nil {
		clientID := accessRequest.GetClient().GetID()
		h.Metrics.RecordTokenRequest(grantType, clientID, "error")
	}
	h.OAuth2Provider.WriteAccessError(ctx, w, accessRequest, err)
}

func (h *TokenHandler) recordSuccessfulTokenMetrics(accessRequest fosite.AccessRequester, accessResponse fosite.AccessResponder, grantType string) {
	if h.Metrics == nil {
		return
	}
	clientID := accessRequest.GetClient().GetID()
	grantType = grantType
	h.Metrics.RecordTokenRequest(grantType, clientID, "success")
	h.Metrics.RecordTokenIssued("access_token", grantType)
	if refreshToken := accessResponse.GetExtra("refresh_token"); refreshToken != nil {
		h.Metrics.RecordTokenIssued("refresh_token", grantType)
	}
	if authCode := accessResponse.GetExtra("code"); authCode != nil {
		h.Metrics.RecordTokenIssued("authorization_code", grantType)
	}
}

// storeAttestationInSession stores attestation information in session claims if attestation was performed
