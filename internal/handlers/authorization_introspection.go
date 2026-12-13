package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"oauth2-server/internal/store"
	"oauth2-server/internal/utils"
	"oauth2-server/pkg/config"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
	"github.com/sirupsen/logrus"
)

// AuthorizationIntrospectionHandler manages authorization introspection requests
type AuthorizationIntrospectionHandler struct {
	OAuth2Provider              fosite.OAuth2Provider
	Config                      *config.Config
	Log                         *logrus.Logger
	Storage                     store.Storage
	SecretManager               *store.SecretManager
	PrivilegedClientSecrets     map[string]string
	AccessTokenToIssuerStateMap *map[string]string
}

// NewAuthorizationIntrospectionHandler creates a new authorization introspection handler
func NewAuthorizationIntrospectionHandler(oauth2Provider fosite.OAuth2Provider, config *config.Config, log *logrus.Logger, storage store.Storage, secretManager *store.SecretManager, privilegedClientSecrets map[string]string, accessTokenToIssuerStateMap *map[string]string) *AuthorizationIntrospectionHandler {
	return &AuthorizationIntrospectionHandler{
		OAuth2Provider:              oauth2Provider,
		Config:                      config,
		Log:                         log,
		Storage:                     storage,
		SecretManager:               secretManager,
		PrivilegedClientSecrets:     privilegedClientSecrets,
		AccessTokenToIssuerStateMap: accessTokenToIssuerStateMap,
	}
}

// ServeHTTP handles authorization introspection requests
func (h *AuthorizationIntrospectionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.Log.Printf("🔍 AuthorizationIntrospectionHandler.ServeHTTP called")
	accessToken, clientID, ok := h.parseAuthorizationIntrospectionRequest(w, r)
	if !ok {
		return
	}
	tokenDetails, err := h.introspectTokenWithPrivilegedAccess(accessToken)
	if err != nil {
		h.Log.Errorf("❌ Failed to introspect token: %v", err)
		http.Error(w, "Invalid token", http.StatusBadRequest)
		return
	}
	h.Log.Printf("✅ Token introspected successfully: %+v", tokenDetails)
	if h.writeInactiveOrProxyAuthzUserinfo(w, r, accessToken, tokenDetails) {
		return
	}
	if !h.authorizeAuthzIntrospectionAudience(w, r, clientID, tokenDetails) {
		return
	}
	h.writeLocalAuthzUserinfoPair(w, accessToken, tokenDetails)
}

func (h *AuthorizationIntrospectionHandler) parseAuthorizationIntrospectionRequest(w http.ResponseWriter, r *http.Request) (accessToken, clientID string, ok bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return "", "", false
	}
	if err := r.ParseForm(); err != nil {
		h.Log.Errorf("❌ Failed to parse form: %v", err)
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return "", "", false
	}
	accessToken = r.FormValue("access-token")
	if accessToken == "" {
		h.Log.Errorf("❌ Missing access-token parameter")
		http.Error(w, "Missing access-token parameter", http.StatusBadRequest)
		return "", "", false
	}
	var clientSecret string
	clientID, clientSecret, ok = r.BasicAuth()
	if !ok {
		h.Log.Errorf("❌ Missing Basic Auth credentials")
		http.Error(w, "Client authentication required", http.StatusUnauthorized)
		return "", "", false
	}
	client, err := h.Storage.GetClient(r.Context(), clientID)
	if err != nil {
		h.Log.Errorf("❌ Unknown client: %s", clientID)
		http.Error(w, "Invalid client", http.StatusUnauthorized)
		return "", "", false
	}
	if !utils.ValidateSecret(clientSecret, client.GetHashedSecret()) {
		h.Log.Errorf("❌ Invalid client secret for client: %s", clientID)
		http.Error(w, "Invalid client credentials", http.StatusUnauthorized)
		return "", "", false
	}
	return accessToken, clientID, true
}

func writeAuthzIntrospectionPair(w http.ResponseWriter, tokenDetails map[string]interface{}, userInfo interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"token_details": tokenDetails,
		"user_info":     userInfo,
	})
}

func (h *AuthorizationIntrospectionHandler) writeInactiveOrProxyAuthzUserinfo(w http.ResponseWriter, r *http.Request, accessToken string, tokenDetails map[string]interface{}) bool {
	active, _ := tokenDetails["active"].(bool)
	if !active {
		h.Log.Errorf("❌ Token is not active")
		writeAuthzIntrospectionPair(w, tokenDetails, nil)
		return true
	}
	proxyToken, ok := tokenDetails["proxy_token"].(bool)
	if !ok || !proxyToken {
		return false
	}
	h.Log.Printf("ℹ️ Proxy token detected, translating to upstream token for userinfo call")
	upstreamToken, err := h.getUpstreamTokenFromProxyToken(r.Context(), accessToken)
	if err != nil {
		h.Log.Errorf("❌ Failed to translate proxy token to upstream token: %v", err)
		writeAuthzIntrospectionPair(w, tokenDetails, nil)
		return true
	}
	userInfo, err := h.callUpstreamUserinfo(upstreamToken)
	if err != nil {
		h.Log.Errorf("❌ Failed to call upstream userinfo: %v", err)
		writeAuthzIntrospectionPair(w, tokenDetails, nil)
		return true
	}
	writeAuthzIntrospectionPair(w, tokenDetails, userInfo)
	return true
}

func (h *AuthorizationIntrospectionHandler) authorizeAuthzIntrospectionAudience(w http.ResponseWriter, r *http.Request, clientID string, tokenDetails map[string]interface{}) bool {
	tokenClientID, ok := tokenDetails["client_id"].(string)
	if !ok {
		h.Log.Errorf("❌ Token missing client_id")
		http.Error(w, "Invalid token", http.StatusBadRequest)
		return false
	}
	tokenClient, err := h.Storage.GetClient(r.Context(), tokenClientID)
	if err != nil {
		h.Log.Errorf("❌ Failed to get token client: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return false
	}
	isSameClient := clientID == tokenClientID
	isAudience := contains(tokenClient.GetAudience(), clientID)
	isPrivileged := clientID == h.Config.Security.PrivilegedClientID
	if isSameClient || isAudience || isPrivileged {
		return true
	}
	h.Log.Errorf("❌ Client %s is not an audience for token client %s and is not privileged", clientID, tokenClientID)
	http.Error(w, "Unauthorized", http.StatusForbidden)
	return false
}

func (h *AuthorizationIntrospectionHandler) writeLocalAuthzUserinfoPair(w http.ResponseWriter, accessToken string, tokenDetails map[string]interface{}) {
	userinfoReq, err := http.NewRequest("GET", h.Config.PublicBaseURL+"/userinfo", nil)
	if err != nil {
		h.Log.Errorf("❌ Failed to create userinfo request: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	userinfoReq.Header.Set("Authorization", "Bearer "+accessToken)
	userinfoResp, err := http.DefaultClient.Do(userinfoReq)
	if err != nil {
		h.Log.Errorf("❌ Failed to call userinfo: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	defer userinfoResp.Body.Close()
	var userInfo interface{}
	if err := json.NewDecoder(userinfoResp.Body).Decode(&userInfo); err != nil {
		h.Log.Errorf("❌ Failed to parse userinfo response: %v", err)
		userInfo = nil
	}
	writeAuthzIntrospectionPair(w, tokenDetails, userInfo)
}

// introspectTokenWithPrivilegedAccess performs token introspection using Fosite with privileged access
func (h *AuthorizationIntrospectionHandler) introspectTokenWithPrivilegedAccess(tokenValue string) (map[string]interface{}, error) {
	previewLen := 20
	if len(tokenValue) < previewLen {
		previewLen = len(tokenValue)
	}
	h.Log.Printf("🔍 Starting privileged introspection for token: %s", tokenValue[:previewLen]+"...")

	// Check if this is a proxy token by looking it up in AccessTokenToIssuerStateMap
	// For authorization_code proxy tokens, they may not be in the map, so also check for upstream token patterns
	if h.AccessTokenToIssuerStateMap != nil {
		if mappingJSON, exists := (*h.AccessTokenToIssuerStateMap)[tokenValue]; exists {
			var mapping map[string]interface{}
			if err := json.Unmarshal([]byte(mappingJSON), &mapping); err != nil {
				h.Log.Errorf("❌ Failed to parse proxy token mapping: %v", err)
				return nil, fmt.Errorf("failed to parse proxy token mapping: %w", err)
			}
			// For proxy tokens, return a synthetic active response
			return map[string]interface{}{
				"active":          true,
				"client_id":       mapping["client_id"],
				"issuer_state":    mapping["issuer_state"],
				"token_type":      "bearer",
				"proxy_token":     true,
				"issued_by_proxy": true,
				"proxy_server":    "oauth2-server",
			}, nil
		}
	}

	// Create a local introspection request that Fosite can handle
	form := make(url.Values)
	form.Set("token", tokenValue)

	req, err := http.NewRequest("POST", h.Config.PublicBaseURL+"/introspect", strings.NewReader(form.Encode()))
	if err != nil {
		h.Log.Errorf("❌ Failed to create HTTP request: %v", err)
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.PostForm = form

	// Use privileged client credentials to bypass audience restrictions
	privilegedClientID := h.Config.Security.PrivilegedClientID
	if privilegedClientID == "" {
		h.Log.Errorf("❌ No privileged client configured")
		return nil, fmt.Errorf("no privileged client configured")
	}

	h.Log.Printf("🔍 Privileged client ID: %s", privilegedClientID)

	// Get the privileged client's plain text secret from the handler's map
	privilegedClientSecret, exists := h.PrivilegedClientSecrets[privilegedClientID]
	if !exists {
		h.Log.Errorf("❌ Privileged client secret not found for client: %s", privilegedClientID)
		h.Log.Printf("🔍 Available secrets: %v", h.PrivilegedClientSecrets)
		return nil, fmt.Errorf("privileged client secret not found for client: %s", privilegedClientID)
	}

	h.Log.Printf("✅ Found privileged client secret, length: %d", len(privilegedClientSecret))

	// Set basic auth with privileged client credentials
	req.SetBasicAuth(privilegedClientID, privilegedClientSecret)
	h.Log.Printf("🔍 Set basic auth for privileged client")

	// Create the introspection request using Fosite
	ctx := req.Context()
	h.Log.Printf("🔍 Calling NewIntrospectionRequest...")
	ir, err := h.OAuth2Provider.NewIntrospectionRequest(ctx, req, &openid.DefaultSession{})
	if err != nil {
		h.Log.Errorf("❌ Error creating privileged introspection request: %v", err)
		return map[string]interface{}{
			"active": false,
			"error":  "invalid_token",
		}, nil
	}

	h.Log.Printf("✅ Privileged introspection request created successfully")

	// Capture the response
	responseCapture := &authResponseCapture{
		statusCode: 200,
		header:     make(http.Header),
		body:       bytes.Buffer{},
	}
	h.Log.Printf("🔍 Writing introspection response...")
	h.OAuth2Provider.WriteIntrospectionResponse(ctx, responseCapture, ir)

	h.Log.Printf("✅ Introspection response written, status: %d, body length: %d", responseCapture.statusCode, responseCapture.body.Len())

	// Parse the response
	var response map[string]interface{}
	if err := json.Unmarshal(responseCapture.body.Bytes(), &response); err != nil {
		h.Log.Errorf("❌ Failed to parse introspection response: %v", err)
		return nil, fmt.Errorf("failed to parse introspection response: %w", err)
	}

	// Add issuer_state from map if not present in response
	if _, hasIssuerState := response["issuer_state"]; !hasIssuerState {
		h.Log.Printf("🔍 Looking up issuer_state for token: %s", tokenValue[:20])
		if h.AccessTokenToIssuerStateMap != nil {
			h.Log.Printf("🔍 Map has %d entries", len(*h.AccessTokenToIssuerStateMap))
			if mappingValue, exists := (*h.AccessTokenToIssuerStateMap)[tokenValue]; exists {
				// Try to parse as JSON first (for proxy tokens), then as string (for legacy)
				var issuerState string
				var mapping map[string]string
				if err := json.Unmarshal([]byte(mappingValue), &mapping); err == nil {
					issuerState = mapping["issuer_state"]
				} else {
					issuerState = mappingValue
				}
				response["issuer_state"] = issuerState
				h.Log.Printf("✅ Added issuer_state from map to introspection response: %v", issuerState)
			} else {
				h.Log.Printf("⚠️ issuer_state not found in map for token")
			}
		} else {
			h.Log.Printf("⚠️ AccessTokenToIssuerStateMap is nil")
		}
	} else {
		h.Log.Printf("ℹ️ issuer_state already present in response")
	}

	h.Log.Printf("✅ Privileged introspection completed successfully, active: %v", response["active"])
	return response, nil
}

// authResponseCapture implements http.ResponseWriter to capture Fosite responses
type authResponseCapture struct {
	statusCode int
	header     http.Header
	body       bytes.Buffer
}

func (rc *authResponseCapture) Header() http.Header {
	return rc.header
}

func (rc *authResponseCapture) Write(data []byte) (int, error) {
	return rc.body.Write(data)
}

func (rc *authResponseCapture) WriteHeader(statusCode int) {
	rc.statusCode = statusCode
}

// getUpstreamTokenFromProxyToken translates a proxy access token to its upstream equivalent
func (h *AuthorizationIntrospectionHandler) getUpstreamTokenFromProxyToken(ctx context.Context, proxyToken string) (string, error) {
	h.Log.Printf("🔄 [PROXY-TRANSLATE] Translating proxy token to upstream token")
	if token, ok := h.upstreamAccessTokenFromIssuerStateMap(proxyToken); ok {
		return token, nil
	}
	upstreamTokenFromStorage, _, _, _, storageErr := h.Storage.GetUpstreamTokenMapping(ctx, proxyToken)
	if storageErr == nil && upstreamTokenFromStorage != "" {
		h.Log.Printf("✅ [PROXY-TRANSLATE] Found upstream token in persistent storage: %s...", upstreamTokenFromStorage[:20])
		return upstreamTokenFromStorage, nil
	}
	h.Log.Printf("⚠️ [PROXY-TRANSLATE] No upstream token mapping found in storage (%v), trying session claims", storageErr)
	return h.upstreamAccessTokenFromIntrospection(ctx, proxyToken)
}

func (h *AuthorizationIntrospectionHandler) upstreamAccessTokenFromIssuerStateMap(proxyToken string) (string, bool) {
	if h.AccessTokenToIssuerStateMap == nil {
		return "", false
	}
	mappingJSON, exists := (*h.AccessTokenToIssuerStateMap)[proxyToken]
	if !exists {
		return "", false
	}
	h.Log.Printf("✅ [PROXY-TRANSLATE] Found mapping in AccessTokenToIssuerStateMap")
	var mapping map[string]interface{}
	if err := json.Unmarshal([]byte(mappingJSON), &mapping); err != nil {
		h.Log.Printf("⚠️ [PROXY-TRANSLATE] Failed to unmarshal mapping JSON: %v", err)
		return "", false
	}
	upstreamTokens, ok := mapping["upstream_tokens"].(map[string]interface{})
	if !ok {
		return "", false
	}
	accessToken, ok := upstreamTokens["access_token"].(string)
	if !ok || accessToken == "" {
		return "", false
	}
	previewLen := len(accessToken)
	if previewLen > 20 {
		previewLen = 20
	}
	h.Log.Printf("✅ [PROXY-TRANSLATE] Found upstream token in AccessTokenToIssuerStateMap: %s...", accessToken[:previewLen])
	return accessToken, true
}

func (h *AuthorizationIntrospectionHandler) upstreamAccessTokenFromIntrospection(ctx context.Context, proxyToken string) (string, error) {
	_, requester, err := h.OAuth2Provider.IntrospectToken(ctx, proxyToken, fosite.AccessToken, &openid.DefaultSession{})
	if err != nil {
		h.Log.Printf("⚠️ [PROXY-TRANSLATE] Token introspection failed (%v), assuming direct upstream token (device flow)", err)
		return proxyToken, nil
	}
	h.Log.Printf("✅ [PROXY-TRANSLATE] Token introspection successful")
	session := requester.GetSession()
	if session == nil {
		return "", fmt.Errorf("no session found in proxy token")
	}
	if token := upstreamTokenFromDefaultSessionExtra(session); token != "" {
		h.Log.Printf("✅ [PROXY-TRANSLATE] Found upstream token in session claims: %s...", token[:20])
		return token, nil
	}
	h.Log.Printf("ℹ️ [PROXY-TRANSLATE] No upstream token in session claims, using proxy token directly (likely device flow)")
	return proxyToken, nil
}

func upstreamTokenFromDefaultSessionExtra(session fosite.Session) string {
	defaultSession, ok := session.(*openid.DefaultSession)
	if !ok || defaultSession.Claims == nil || defaultSession.Claims.Extra == nil {
		return ""
	}
	token, _ := defaultSession.Claims.Extra["upstream_token"].(string)
	return token
}

// callUpstreamUserinfo calls the upstream userinfo endpoint with the upstream access token
func (h *AuthorizationIntrospectionHandler) callUpstreamUserinfo(upstreamToken string) (interface{}, error) {
	h.Log.Printf("🔄 [UPSTREAM-USERINFO] Calling upstream userinfo endpoint")

	if h.Config.UpstreamProvider.Metadata == nil {
		return nil, fmt.Errorf("upstream provider metadata not configured")
	}

	userinfoEndpoint, _ := h.Config.UpstreamProvider.Metadata["userinfo_endpoint"].(string)
	if userinfoEndpoint == "" {
		return nil, fmt.Errorf("upstream userinfo_endpoint not available in metadata")
	}

	h.Log.Printf("🔗 [UPSTREAM-USERINFO] Upstream userinfo endpoint: %s", userinfoEndpoint)

	// Create request to upstream userinfo endpoint
	req, err := http.NewRequest("GET", userinfoEndpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create upstream userinfo request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+upstreamToken)
	req.Header.Set("User-Agent", "oauth2-server/1.0")

	// Make the request
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upstream userinfo request failed: %w", err)
	}
	defer resp.Body.Close()

	h.Log.Printf("📥 [UPSTREAM-USERINFO] Upstream userinfo response status: %d", resp.StatusCode)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream userinfo returned status %d", resp.StatusCode)
	}

	// Parse the response
	var userInfo interface{}
	if err := json.NewDecoder(resp.Body).Decode(&userInfo); err != nil {
		return nil, fmt.Errorf("failed to parse upstream userinfo response: %w", err)
	}

	h.Log.Printf("✅ [UPSTREAM-USERINFO] Successfully retrieved upstream userinfo")
	return userInfo, nil
}
