package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"oauth2-server/internal/attestation"
	"oauth2-server/internal/auth"
	"oauth2-server/internal/dpop"
	"oauth2-server/internal/store"
	"oauth2-server/pkg/config"
	"strings"
	"time"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
	"github.com/sirupsen/logrus"
)

// IntrospectionHandler manages token introspection requests
type IntrospectionHandler struct {
	OAuth2Provider              fosite.OAuth2Provider
	Config                      *config.Config
	Log                         *logrus.Logger
	AttestationManager          *attestation.VerifierManager
	Storage                     store.Storage
	SecretManager               *store.SecretManager
	AssertionVerifier           *auth.AssertionVerifier
	PrivilegedClientSecrets     map[string]string
	AccessTokenToIssuerStateMap *map[string]string
}

// NewIntrospectionHandler creates a new introspection handler
func NewIntrospectionHandler(oauth2Provider fosite.OAuth2Provider, config *config.Config, log *logrus.Logger, attestationManager *attestation.VerifierManager, storage store.Storage, secretManager *store.SecretManager, assertionVerifier *auth.AssertionVerifier, privilegedClientSecrets map[string]string, accessTokenToIssuerStateMap *map[string]string) *IntrospectionHandler {
	return &IntrospectionHandler{
		OAuth2Provider:              oauth2Provider,
		Config:                      config,
		Log:                         log,
		AttestationManager:          attestationManager,
		Storage:                     storage,
		SecretManager:               secretManager,
		AssertionVerifier:           assertionVerifier,
		PrivilegedClientSecrets:     privilegedClientSecrets,
		AccessTokenToIssuerStateMap: accessTokenToIssuerStateMap,
	}
}

// responseCapture captures the response from Fosite to allow modification
type responseCapture struct {
	http.ResponseWriter
	statusCode int
	body       *bytes.Buffer
}

func newResponseCapture(w http.ResponseWriter) *responseCapture {
	return &responseCapture{
		ResponseWriter: w,
		statusCode:     200,
		body:           &bytes.Buffer{},
	}
}

func (rc *responseCapture) WriteHeader(code int) {
	rc.statusCode = code
}

func (rc *responseCapture) Write(data []byte) (int, error) {
	return rc.body.Write(data)
}

// introspectionClientAuth is the RFC 7662 client authentication present on a request:
// Basic authentication, body client credentials, or a JWT client assertion.
type introspectionClientAuth struct {
	hasBasic       bool
	hasClientCreds bool
	hasJWT         bool
}

func (a introspectionClientAuth) authenticated() bool {
	return a.hasBasic || a.hasClientCreds || a.hasJWT
}

// ServeHTTP handles token introspection requests (RFC 7662).
func (h *IntrospectionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// Log the incoming request for debugging
	h.Log.Debugf("🔍 Introspection request: Method=%s, Content-Type=%s", r.Method, r.Header.Get("Content-Type"))

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseForm(); err != nil {
		h.Log.Errorf("❌ Error parsing form: %v", err)
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	h.logIntrospectionForm(r)

	authHeader := r.Header.Get("Authorization")
	clientID := r.FormValue("client_id")
	clientSecret := r.FormValue("client_secret")

	h.Log.Debugf("🔍 Introspection auth check: auth_header_present=%t, client_id_present=%t, client_secret_present=%t",
		authHeader != "", clientID != "", clientSecret != "")

	auth := classifyIntrospectionAuth(r, authHeader, clientID, clientSecret)
	if !auth.authenticated() {
		h.Log.Errorf("❌ No client authentication provided for introspection")
		http.Error(w, "Client authentication required for introspection", http.StatusUnauthorized)
		return
	}

	h.Log.Debugf("🔍 Client authentication present for introspection (Basic: %t, Creds: %t, JWT: %t)", auth.hasBasic, auth.hasClientCreds, auth.hasJWT)

	clientID = clientIDFromBasicAuth(r, clientID)
	h.notePrivilegedClient(clientID)

	token := r.FormValue("token")
	tokenTypeHint := r.FormValue("token_type_hint")
	h.Log.Debugf("🔍 Introspection details: token_present=%t, token_type_hint=%s", token != "", tokenTypeHint)

	// Local proxy tokens issued by this AS (AARC-G052: iss MUST be this AS, not upstream IdP).
	// remote_issuers (G052 AS2) are handled later after local lookup fails — do not conflate with UpstreamProvider.
	if h.serveLocalProxyToken(w, r, token) {
		return
	}

	if auth.hasJWT {
		h.serveJWTAssertionIntrospection(w, r)
		return
	}

	clientID = clientIDFromBasicAuth(r, clientID)
	h.notePrivilegedClient(clientID)

	h.serveFositeIntrospection(w, r, ctx, token, tokenTypeHint)
}

func (h *IntrospectionHandler) logIntrospectionForm(r *http.Request) {
	h.Log.Debugf("🔍 Form values: %v", r.Form)
	for key, values := range r.Form {
		h.Log.Debugf("🔍 Form[%s] = %v", key, values)
	}
}

func classifyIntrospectionAuth(r *http.Request, authHeader, clientID, clientSecret string) introspectionClientAuth {
	return introspectionClientAuth{
		hasBasic:       authHeader != "" && strings.HasPrefix(authHeader, "Basic "),
		hasClientCreds: clientID != "" || clientSecret != "",
		hasJWT:         r.FormValue("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" && r.FormValue("client_assertion") != "",
	}
}

func clientIDFromBasicAuth(r *http.Request, clientID string) string {
	if clientID != "" {
		return clientID
	}
	if username, _, ok := r.BasicAuth(); ok {
		return username
	}
	return clientID
}

// notePrivilegedClient logs when the configured privileged client is calling.
// Fosite still performs the introspection; audience restrictions are bypassed for that client.
func (h *IntrospectionHandler) notePrivilegedClient(clientID string) {
	if clientID != "" && h.Config.Security.PrivilegedClientID != "" && clientID == h.Config.Security.PrivilegedClientID {
		h.Log.Debugf("🔍 Privileged client %s requesting introspection - allowing unrestricted access via Fosite", clientID)
	}
}

// serveLocalProxyToken writes the introspection response for a token minted by this AS in proxy mode.
// It returns true when that response was written. Persistent upstream mappings are logged and left
// for Fosite, which remains the authoritative local introspector (client_id/exp/scope).
func (h *IntrospectionHandler) serveLocalProxyToken(w http.ResponseWriter, r *http.Request, token string) bool {
	if token == "" {
		return false
	}
	h.Log.Debugf("🔍 Checking if token is a local proxy token")

	if h.AccessTokenToIssuerStateMap != nil {
		if mappingJSON, exists := (*h.AccessTokenToIssuerStateMap)[token]; exists {
			h.Log.Printf("✅ [INTROSPECT] Detected local proxy token in AccessTokenToIssuerStateMap")
			var mapping map[string]interface{}
			if err := json.Unmarshal([]byte(mappingJSON), &mapping); err != nil {
				h.Log.Errorf("❌ [INTROSPECT] Failed to parse proxy token mapping: %v", err)
				http.Error(w, "failed to parse proxy token mapping", http.StatusInternalServerError)
				return true
			}
			response := h.buildLocalProxyIntrospectionResponse(mapping, token)
			w.Header().Set("Content-Type", "application/json;charset=UTF-8")
			if err := json.NewEncoder(w).Encode(response); err != nil {
				h.Log.Errorf("❌ [INTROSPECT] Failed to encode response: %v", err)
			}
			return true
		}
	}

	// Do not short-circuit to upstream AS introspection here — that would leak upstream iss (G052 gap).
	if _, _, _, _, err := h.Storage.GetUpstreamTokenMapping(r.Context(), token); err == nil {
		h.Log.Debugf("🔍 Token has upstream mapping; continuing with local Fosite introspection")
	} else {
		h.Log.Debugf("🔍 Token is not a local proxy token")
	}
	return false
}

// serveJWTAssertionIntrospection authenticates the caller with an RFC 7523 client assertion,
// optionally verifying attestation before privileged introspection.
func (h *IntrospectionHandler) serveJWTAssertionIntrospection(w http.ResponseWriter, r *http.Request) {
	clientAssertionType := r.FormValue("client_assertion_type")
	clientAssertion := r.FormValue("client_assertion")
	if clientAssertion == "" {
		h.Log.Errorf("❌ JWT assertion type present but client_assertion is empty")
		http.Error(w, "invalid_client", http.StatusUnauthorized)
		return
	}

	assertionPreview := clientAssertion
	if len(assertionPreview) > 50 {
		assertionPreview = assertionPreview[:50]
	}
	h.Log.Debugf("🔍 Processing JWT client assertion: %s...", assertionPreview)

	extractedClientID := h.extractClientIDFromJWT(clientAssertion)
	if extractedClientID != "" && h.AttestationManager != nil && h.AttestationManager.IsAttestationEnabled(extractedClientID) {
		h.serveAttestedClientIntrospection(w, r, extractedClientID, clientAssertion)
		return
	}

	if h.AssertionVerifier == nil {
		h.Log.Errorf("❌ JWT client assertion verifier is not configured")
		http.Error(w, "invalid_client", http.StatusUnauthorized)
		return
	}
	client, err := h.AssertionVerifier.Authenticate(r.Context(), clientAssertionType, clientAssertion, r.FormValue("client_id"))
	if err != nil {
		h.Log.Errorf("❌ RFC 7523 client assertion verification failed: %v", err)
		http.Error(w, "invalid_client", http.StatusUnauthorized)
		return
	}
	h.Log.Debugf("✅ RFC 7523 client assertion verified for client: %s", client.GetID())
	h.handleLocalIntrospectionWithCredentials(w, r, client.GetID())
}

func (h *IntrospectionHandler) serveAttestedClientIntrospection(w http.ResponseWriter, r *http.Request, extractedClientID, clientAssertion string) {
	h.Log.Debugf("🔍 Client %s is configured for attestation - verifying attestation first", extractedClientID)
	verifier, err := h.AttestationManager.GetVerifier(extractedClientID, "attest_jwt_client_auth")
	if err != nil {
		h.Log.Errorf("❌ Failed to get verifier for client %s: %v", extractedClientID, err)
		http.Error(w, "invalid_client", http.StatusUnauthorized)
		return
	}
	jwtVerifier, ok := verifier.(attestation.AttestationVerifier)
	if !ok {
		h.Log.Errorf("❌ Invalid JWT verifier type for client: %s", extractedClientID)
		http.Error(w, "invalid_client", http.StatusUnauthorized)
		return
	}
	result, err := jwtVerifier.VerifyAttestation(clientAssertion)
	if err != nil || result == nil || !result.Valid {
		h.Log.Errorf("❌ Attestation verification failed: %v", err)
		http.Error(w, "invalid_client", http.StatusUnauthorized)
		return
	}
	if h.AssertionVerifier != nil && !attestationAudienceOK(result.Audiences, h.AssertionVerifier.AcceptedAudiences) {
		h.Log.Errorf("❌ Attestation audience does not match this authorization server")
		http.Error(w, "invalid_client", http.StatusUnauthorized)
		return
	}
	h.Log.Debugf("✅ Attestation verified for client: %s", extractedClientID)
	attestation.WithAttestationResult(r.Context(), result)
	h.handlePrivilegedIntrospectionWithAttestation(w, r, extractedClientID)
}

func (h *IntrospectionHandler) serveFositeIntrospection(w http.ResponseWriter, r *http.Request, ctx context.Context, token, tokenTypeHint string) {
	ir, err := h.OAuth2Provider.NewIntrospectionRequest(ctx, r, newSession())
	if err != nil {
		h.writeIntrospectionRequestError(ctx, w, r, err, token, tokenTypeHint)
		return
	}

	capture := newResponseCapture(w)
	h.OAuth2Provider.WriteIntrospectionResponse(ctx, capture, ir)

	var response map[string]interface{}
	if err := json.Unmarshal(capture.body.Bytes(), &response); err != nil {
		h.Log.Errorf("❌ Error parsing introspection response: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Local miss (active=false) → G052 remote / inactive
	active, activeOK := response["active"].(bool)
	if !activeOK || !active {
		if h.tryG052ProxiedIntrospection(w, r, token, tokenTypeHint) {
			return
		}
	}

	h.Log.Debugf("🔍 Main Introspection Response Keys: %v", getMapKeysInterface(response))
	for key, value := range response {
		h.Log.Debugf("🔍 Main Response [%s]: %v", key, value)
	}

	if activeOK && active {
		// issuer_state and attestation info are included by Fosite from claims stored at token creation.
		h.Log.Debugf("🔍 Token is active, checking for stored claims")
		h.addDPoPConfirmation(response, ir)
		h.addAudienceFromClient(response, ir)
		h.addScopeIfMissing(response, ir)
	}

	h.addIssuerStateFromMap(response, token)

	// This AS is the issuer for locally minted / proxy tokens.
	h.forceLocalIssuer(response)

	// Attach configured user entitlements (AARC-G069) when present.
	if activeOK && active {
		h.attachUserEntitlements(response, ir)
	}

	h.Log.Debugf("Response response: %v", response)

	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(capture.statusCode)
	json.NewEncoder(w).Encode(response)
}

func (h *IntrospectionHandler) writeIntrospectionRequestError(ctx context.Context, w http.ResponseWriter, r *http.Request, err error, token, tokenTypeHint string) {
	h.Log.Errorf("❌ Error creating introspection request: %v", err)

	errName := err.Error()
	if rfcErr, ok := err.(*fosite.RFC6749Error); ok {
		errName = rfcErr.ErrorField
	}
	switch errName {
	case "request_unauthorized", fosite.ErrRequestUnauthorized.ErrorField:
		h.Log.Errorf("❌ Client authentication failed for introspection")
		h.OAuth2Provider.WriteIntrospectionError(ctx, w, err)
	case "invalid_request":
		h.Log.Errorf("❌ Invalid introspection request format")
		h.OAuth2Provider.WriteIntrospectionError(ctx, w, err)
	default:
		h.Log.Errorf("❌ Introspection error details: %v", err)
		// Token unknown locally — try AARC-G052 remote issuer routing.
		if h.tryG052ProxiedIntrospection(w, r, token, tokenTypeHint) {
			return
		}
		h.OAuth2Provider.WriteIntrospectionError(ctx, w, err)
	}
}

// addDPoPConfirmation adds RFC 9449 cnf.jkt for DPoP-bound tokens.
func (h *IntrospectionHandler) addDPoPConfirmation(response map[string]interface{}, ir fosite.IntrospectionResponder) {
	resp, ok := ir.(*fosite.IntrospectionResponse)
	if !ok || resp.AccessRequester == nil {
		return
	}
	jkt := GetDPoPJKTFromSession(resp.AccessRequester.GetSession())
	if jkt == "" {
		return
	}
	response["cnf"] = dpop.ConfirmationClaim(jkt)
	response["token_type"] = dpop.TokenType
	h.Log.Debugf("🔍 Added DPoP cnf.jkt to introspection response")
}

func (h *IntrospectionHandler) addAudienceFromClient(response map[string]interface{}, ir fosite.IntrospectionResponder) {
	if _, hasAud := response["aud"]; hasAud {
		return
	}
	resp, ok := ir.(*fosite.IntrospectionResponse)
	if !ok || resp.AccessRequester == nil {
		return
	}
	client := resp.AccessRequester.GetClient()
	if client == nil {
		return
	}
	defaultClient, ok := client.(*fosite.DefaultClient)
	if !ok || len(defaultClient.Audience) == 0 {
		return
	}
	response["aud"] = defaultClient.Audience
	h.Log.Debugf("🔍 Added audience from client to introspection response: %v", defaultClient.Audience)
}

func (h *IntrospectionHandler) addScopeIfMissing(response map[string]interface{}, ir fosite.IntrospectionResponder) {
	if _, hasScope := response["scope"]; hasScope {
		return
	}
	resp, ok := ir.(*fosite.IntrospectionResponse)
	if !ok {
		h.Log.Debugf("🔍 IntrospectionResponse type assertion failed")
		return
	}
	h.Log.Debugf("🔍 IntrospectionResponse type assertion successful")
	if resp.AccessRequester == nil {
		h.Log.Debugf("🔍 AccessRequester is nil")
		return
	}
	h.Log.Debugf("🔍 AccessRequester is not nil")
	scopes := resp.AccessRequester.GetGrantedScopes()
	h.Log.Debugf("🔍 GetGrantedScopes returned: %v", scopes)
	if len(scopes) > 0 {
		response["scope"] = strings.Join(scopes, " ")
		h.Log.Debugf("🔍 Added scope to introspection response: %v", scopes)
		return
	}
	h.Log.Debugf("🔍 No scopes returned from GetGrantedScopes, checking session Extra")
	h.applyScopesFromSessionExtra(response, resp.AccessRequester.GetSession())
}

func (h *IntrospectionHandler) applyScopesFromSessionExtra(response map[string]interface{}, session fosite.Session) {
	if session == nil {
		return
	}
	ds, ok := session.(*openid.DefaultSession)
	if !ok || ds.Claims == nil || ds.Claims.Extra == nil {
		return
	}
	if grantedScopes, ok := ds.Claims.Extra["granted_scopes"].([]interface{}); ok {
		h.applyInterfaceScopes(response, grantedScopes)
		return
	}
	if grantedScopes, ok := ds.Claims.Extra["granted_scopes"].([]string); ok && len(grantedScopes) > 0 {
		response["scope"] = strings.Join(grantedScopes, " ")
		h.Log.Debugf("🔍 Added scope from session Extra to introspection response: %v", grantedScopes)
	}
}

func (h *IntrospectionHandler) applyInterfaceScopes(response map[string]interface{}, grantedScopes []interface{}) {
	var scopeStrings []string
	for _, scope := range grantedScopes {
		scopeStr, ok := scope.(string)
		if !ok {
			continue
		}
		scopeStrings = append(scopeStrings, scopeStr)
	}
	if len(scopeStrings) == 0 {
		return
	}
	response["scope"] = strings.Join(scopeStrings, " ")
	h.Log.Debugf("🔍 Added scope from session Extra to introspection response: %v", scopeStrings)
}

func (h *IntrospectionHandler) addIssuerStateFromMap(response map[string]interface{}, token string) {
	if _, hasIssuerState := response["issuer_state"]; hasIssuerState {
		return
	}
	if h.AccessTokenToIssuerStateMap == nil {
		return
	}
	issuerState, exists := (*h.AccessTokenToIssuerStateMap)[token]
	if !exists {
		h.Log.Debugf("🔍 No issuer_state found in map for token")
		return
	}
	response["issuer_state"] = issuerState
	h.Log.Debugf("🔍 Added issuer_state from map to introspection response: %s", issuerState)
}

// attachUserEntitlements copies UserConfig.Entitlements onto an active introspection response.
func (h *IntrospectionHandler) attachUserEntitlements(response map[string]interface{}, ir fosite.IntrospectionResponder) {
	if h.Config == nil || len(h.Config.Users) == 0 {
		return
	}
	if _, has := response["entitlements"]; has {
		return
	}
	for _, key := range entitlementLookupCandidates(response, ir) {
		if ents := h.entitlementsForUserKey(key); len(ents) > 0 {
			response["entitlements"] = ents
			return
		}
	}
}

func entitlementLookupCandidates(response map[string]interface{}, ir fosite.IntrospectionResponder) []string {
	candidates := make([]string, 0, 3)
	if sub, ok := response["sub"].(string); ok && sub != "" {
		candidates = append(candidates, sub)
	}
	if username, ok := response["username"].(string); ok && username != "" {
		candidates = append(candidates, username)
	}
	resp, ok := ir.(*fosite.IntrospectionResponse)
	if !ok || resp.AccessRequester == nil {
		return candidates
	}
	session := resp.AccessRequester.GetSession()
	if session == nil {
		return candidates
	}
	if sub := session.GetSubject(); sub != "" {
		candidates = append(candidates, sub)
	}
	return candidates
}

func (h *IntrospectionHandler) entitlementsForUserKey(key string) []string {
	if user, found := h.Config.GetUserByID(key); found && len(user.Entitlements) > 0 {
		return append([]string(nil), user.Entitlements...)
	}
	if user, found := h.Config.GetUserByUsername(key); found && len(user.Entitlements) > 0 {
		return append([]string(nil), user.Entitlements...)
	}
	return nil
}

// performUpstreamIntrospection performs introspection against the upstream provider
func (h *IntrospectionHandler) performUpstreamIntrospection(w http.ResponseWriter, r *http.Request, token, tokenTypeHint string) {
	// Get upstream provider configuration
	if h.Config.UpstreamProvider.Metadata == nil {
		h.Log.Errorf("❌ [PROXY-INTROSPECT] Upstream provider metadata not configured")
		http.Error(w, "upstream provider not configured", http.StatusBadGateway)
		return
	}

	introspectEndpoint, _ := h.Config.UpstreamProvider.Metadata["introspection_endpoint"].(string)
	if introspectEndpoint == "" {
		h.Log.Errorf("❌ [PROXY-INTROSPECT] Upstream introspection_endpoint not available in metadata")
		http.Error(w, "upstream introspection_endpoint not available", http.StatusBadGateway)
		return
	}

	h.Log.Debugf("🔗 [PROXY-INTROSPECT] Upstream introspection endpoint: %s", introspectEndpoint)

	// Create upstream introspection request
	upstreamForm := make(url.Values)
	upstreamForm.Set("token", token)
	if tokenTypeHint != "" {
		upstreamForm.Set("token_type_hint", tokenTypeHint)
	}

	upstreamReq, err := http.NewRequest("POST", introspectEndpoint, strings.NewReader(upstreamForm.Encode()))
	if err != nil {
		h.Log.Errorf("❌ [PROXY-INTROSPECT] Failed to create upstream introspection request: %v", err)
		http.Error(w, "failed to create upstream introspection request", http.StatusInternalServerError)
		return
	}

	upstreamReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if h.Config.UpstreamProvider.ClientID != "" && h.Config.UpstreamProvider.ClientSecret != "" {
		upstreamReq.SetBasicAuth(h.Config.UpstreamProvider.ClientID, h.Config.UpstreamProvider.ClientSecret)
		h.Log.Debugf("🔐 [PROXY-INTROSPECT] Added basic auth for upstream client: %s", h.Config.UpstreamProvider.ClientID)
	}

	h.Log.Infof("🚀 [PROXY-INTROSPECT] Sending introspection request to upstream endpoint")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(upstreamReq)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-INTROSPECT] Upstream introspection request failed: %v", err)
		http.Error(w, "upstream introspection request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	h.Log.Infof("📥 [PROXY-INTROSPECT] Upstream introspection response status: %d", resp.StatusCode)

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-INTROSPECT] Failed to read upstream introspection response: %v", err)
		http.Error(w, "failed to read upstream response", http.StatusInternalServerError)
		return
	}

	h.Log.Debugf("📄 [PROXY-INTROSPECT] Upstream introspection response body: %s", string(respBody))

	// Parse upstream response
	var upstreamResponse map[string]interface{}
	if err := json.Unmarshal(respBody, &upstreamResponse); err != nil {
		h.Log.Errorf("❌ [PROXY-INTROSPECT] Failed to parse upstream introspection response as JSON: %v", err)
		http.Error(w, "failed to parse upstream response", http.StatusInternalServerError)
		return
	}

	// Check if upstream token is active
	if active, ok := upstreamResponse["active"].(bool); ok && active {
		h.Log.Debugf("✅ [PROXY-INTROSPECT] Upstream token is active")

		// For public client tokens that weren't proxied, we don't add proxy metadata
		// since this is the direct upstream token
		h.Log.Debugf("✅ [PROXY-INTROSPECT] Returning upstream response for public client token")
	} else {
		h.Log.Debugf("⚠️ [PROXY-INTROSPECT] Upstream token is not active")
	}

	// Return upstream introspection response directly
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(resp.StatusCode)
	json.NewEncoder(w).Encode(upstreamResponse)

	h.Log.Infof("✅ [PROXY-INTROSPECT] Public client introspection response completed successfully")
}

func attestationAudienceOK(got, accepted []string) bool {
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

// extractClientIDFromJWT extracts the client_id from a JWT client assertion (unverified peek for routing only).
func (h *IntrospectionHandler) extractClientIDFromJWT(clientAssertion string) string {
	if clientAssertion == "" {
		return ""
	}

	// JWT format: header.payload.signature
	parts := strings.Split(clientAssertion, ".")
	if len(parts) != 3 {
		h.Log.Errorf("❌ Invalid JWT format in client assertion")
		return ""
	}

	// Decode the payload (second part)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		h.Log.Errorf("❌ Error decoding JWT payload: %v", err)
		return ""
	}

	// Parse the JSON payload
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		h.Log.Errorf("❌ Error parsing JWT claims: %v", err)
		return ""
	}

	// Extract client_id from claims
	if clientID, ok := claims["sub"].(string); ok && clientID != "" {
		return clientID
	}

	// Also check 'iss' claim as fallback
	if clientID, ok := claims["iss"].(string); ok && clientID != "" {
		return clientID
	}

	h.Log.Errorf("❌ No client_id found in JWT claims")
	return ""
}
func (h *IntrospectionHandler) logTokenClaims(tokenValue string) {
	parts := strings.Split(tokenValue, ".")
	if len(parts) != 3 {
		h.Log.Debugf("🔍 Token is not a valid JWT (not 3 parts)")
		return
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		h.Log.Debugf("🔍 Error decoding token payload: %v", err)
		return
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		h.Log.Debugf("🔍 Error parsing token claims: %v", err)
		return
	}

	h.Log.Debugf("🔍 Token Claims: %+v", claims)
	for key, value := range claims {
		h.Log.Debugf("🔍 Token Claim [%s]: %v", key, value)
	}
}

// parseJWTClaims parses a JWT token and returns its claims without verification
// This is used for extracting claims from already-verified upstream tokens
func (h *IntrospectionHandler) parseJWTClaims(tokenValue string) map[string]interface{} {
	parts := strings.Split(tokenValue, ".")
	if len(parts) != 3 {
		h.Log.Debugf("🔍 Token is not a valid JWT (not 3 parts)")
		return nil
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		h.Log.Debugf("🔍 Error decoding token payload: %v", err)
		return nil
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		h.Log.Debugf("🔍 Error parsing token claims: %v", err)
		return nil
	}

	return claims
}

// getMapKeysInterface returns a slice of keys from a map[string]interface{}
func getMapKeysInterface(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}
