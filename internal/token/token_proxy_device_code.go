package token

import (
	"context"
	"encoding/json"
	"net/http"
	"oauth2-server/internal/handlers"
	"strings"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/oauth2"
)

// handleProxyDeviceCode handles device_code grant type in proxy mode
// This exchanges a downstream device code for tokens from an upstream provider
func (h *TokenHandler) handleProxyDeviceCode(w http.ResponseWriter, r *http.Request) {
	upstreamURL, upstreamClientID, upstreamClientSecret := h.upstreamProviderCredentials()
	if !h.rejectIncompleteUpstream("PROXY-DEVICE", w, upstreamURL, upstreamClientID, upstreamClientSecret) {
		return
	}

	tokenEndpoint := h.resolveUpstreamTokenURL(upstreamURL, "PROXY-DEVICE", true)
	deviceCodeMapping, ok := h.mapProxyDeviceCode(w, r)
	if !ok {
		return
	}

	originalClientID := r.Form.Get("client_id")
	r.Form.Set("client_id", h.Configuration.UpstreamProvider.ClientID)
	h.Log.Debugf("🔄 [PROXY-DEVICE] Replaced client_id from '%s' to '%s'", originalClientID, h.Configuration.UpstreamProvider.ClientID)

	formData := r.Form.Encode()
	h.Log.Debugf("📤 [PROXY-DEVICE] Form data to upstream: %s", formData)
	resp, respBody, ok := h.doUpstreamFormPOST(w, tokenEndpoint, r.Form, upstreamClientID, upstreamClientSecret, "PROXY-DEVICE",
		"Failed to create upstream token request", "failed to create upstream token request",
		"Upstream device code token request failed", "upstream token request failed",
		"Failed to read upstream device code response", "failed to read upstream response")
	if !ok {
		return
	}
	defer resp.Body.Close()

	h.Log.Infof("📥 [PROXY-DEVICE] Upstream device code response status: %d", resp.StatusCode)
	h.Log.Debugf("📄 [PROXY-DEVICE] Upstream device code response body: %s", string(respBody))
	if h.tryCreateProxyTokensForDeviceCode(w, r, resp.StatusCode, respBody, deviceCodeMapping, originalClientID) {
		return
	}
	h.writeUpstreamErrorResponse("PROXY-DEVICE", w, resp, respBody)
}

func (h *TokenHandler) mapProxyDeviceCode(w http.ResponseWriter, r *http.Request) (handlers.DeviceCodeMapping, bool) {
	proxyDeviceCode := r.Form.Get("device_code")
	h.Log.Debugf("🔍 [PROXY-DEVICE] Received proxy device code: %s", proxyDeviceCode)
	var deviceCodeMapping handlers.DeviceCodeMapping
	if proxyDeviceCode == "" || h.DeviceCodeToUpstreamMap == nil {
		return deviceCodeMapping, true
	}
	mapping, exists := (*h.DeviceCodeToUpstreamMap)[proxyDeviceCode]
	if !exists {
		h.Log.Errorf("❌ [PROXY-DEVICE] No upstream mapping found for proxy device code: %s", proxyDeviceCode)
		h.Log.Debugf("🔍 [PROXY-DEVICE] Available mappings: %+v", *h.DeviceCodeToUpstreamMap)
		http.Error(w, "invalid device code", http.StatusBadRequest)
		return deviceCodeMapping, false
	}
	r.Form.Set("device_code", mapping.UpstreamDeviceCode)
	h.Log.Infof("🔄 [PROXY-DEVICE] Successfully mapped proxy device code '%s' to upstream device code '%s'", proxyDeviceCode, mapping.UpstreamDeviceCode)
	return mapping, true
}

func (h *TokenHandler) tryCreateProxyTokensForDeviceCode(w http.ResponseWriter, r *http.Request, statusCode int, respBody []byte, deviceCodeMapping handlers.DeviceCodeMapping, originalClientID string) bool {
	if statusCode != http.StatusOK {
		return false
	}
	var upstreamTokenResp map[string]interface{}
	if err := json.Unmarshal(respBody, &upstreamTokenResp); err != nil {
		return false
	}
	scope := deviceCodeMapping.Scope
	if scope == "" {
		scope = r.Form.Get("scope")
	}
	h.Log.Infof("🔍 [PROXY-DEVICE] Retrieved scope from mapping: '%s', fallback scope: '%s'", deviceCodeMapping.Scope, r.Form.Get("scope"))
	h.createProxyTokensForDeviceCode(w, r, upstreamTokenResp, originalClientID, scope)
	return true
}

// createProxyTokensForDeviceCode creates proxy tokens for device code flow
func (h *TokenHandler) createProxyTokensForDeviceCode(w http.ResponseWriter, r *http.Request, upstreamTokenResp map[string]interface{}, clientID string, scope string) {
	upstreamAccessToken, _ := upstreamTokenResp["access_token"].(string)
	if upstreamAccessToken == "" {
		h.Log.Errorf("❌ [PROXY-DEVICE] No access token in upstream response")
		http.Error(w, "no access token in upstream response", http.StatusBadGateway)
		return
	}
	h.Log.Infof("✅ [PROXY-DEVICE] Successfully received upstream access token (length: %d)", len(upstreamAccessToken))

	upstreamRefreshToken, _ := upstreamTokenResp["refresh_token"].(string)
	upstreamIDToken, _ := upstreamTokenResp["id_token"].(string)
	issueRefreshToken := strings.Contains(scope, "offline_access") || upstreamRefreshToken != ""
	h.Log.Infof("🔍 [PROXY-DEVICE] Scope: %s, issueRefreshToken: %t", scope, issueRefreshToken)

	ctx := r.Context()
	client, err := h.Storage.GetClient(ctx, clientID)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-DEVICE] Failed to get client %s: %v", clientID, err)
		http.Error(w, "client not found", http.StatusBadRequest)
		return
	}

	upstreamTokens := map[string]interface{}{
		"access_token":  upstreamAccessToken,
		"refresh_token": upstreamRefreshToken,
		"id_token":      upstreamIDToken,
		"expires_in":    upstreamTokenResp["expires_in"],
		"scope":         scope,
		"token_type":    upstreamTokenResp["token_type"],
	}
	proxySession := newProxyOIDCSession(clientID, upstreamTokens)
	accessRequest := fosite.NewAccessRequest(proxySession)
	scopeArgs := fosite.Arguments{"openid", "profile", "email"}
	if scope != "" {
		scopeArgs = fosite.Arguments(strings.Split(scope, " "))
	}
	accessRequest.RequestedScope = scopeArgs
	accessRequest.GrantedScope = scopeArgs
	accessRequest.RequestedAudience = fosite.Arguments{}
	accessRequest.GrantedAudience = fosite.Arguments{}
	accessRequest.Client = client
	accessRequest.GrantTypes = fosite.Arguments{"client_credentials"}

	dpopJKT, ok := h.applyProxyDPoP(w, r, proxySession)
	if !ok {
		return
	}

	accessResponse, err := h.OAuth2Provider.NewAccessResponse(ctx, accessRequest)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-DEVICE] Failed to create proxy access response: %v", err)
		http.Error(w, "failed to create proxy access response", http.StatusInternalServerError)
		return
	}
	accessToken := accessResponse.GetAccessToken()
	if accessToken == "" {
		h.Log.Errorf("❌ [PROXY-DEVICE] Failed to extract proxy access token from response")
		http.Error(w, "failed to extract access token", http.StatusInternalServerError)
		return
	}
	h.Log.Printf("✅ [PROXY-DEVICE] Generated proxy access token: %s", accessToken[:20])

	refreshToken, ok := h.ensureProxyDeviceRefreshToken(ctx, w, accessRequest, accessResponse, accessToken, issueRefreshToken)
	if !ok {
		return
	}
	idToken, ok := h.issueProxyDeviceIDToken(ctx, w, accessRequest, accessResponse, accessToken, upstreamIDToken, upstreamAccessToken)
	if !ok {
		return
	}
	h.persistInMemoryProxyTokenMapping("PROXY-DEVICE", clientID, upstreamTokens, accessToken, refreshToken)
	h.writeProxyDeviceResponse(w, accessToken, refreshToken, idToken, scope, dpopJKT)
	h.Log.Infof("✅ [PROXY-DEVICE] Successfully created proxy tokens for client %s", clientID)
}

func (h *TokenHandler) ensureProxyDeviceRefreshToken(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, accessResponse fosite.AccessResponder, accessToken string, issueRefreshToken bool) (string, bool) {
	refreshToken := ""
	if rtStr, ok := accessResponseExtraString(accessResponse, "refresh_token"); ok {
		refreshToken = rtStr
		h.Log.Printf("✅ [PROXY-DEVICE] Fosite generated proxy refresh token: %s", refreshToken[:20])
	}
	if refreshToken != "" {
		h.Log.Infof("✅ [PROXY-DEVICE] Using Fosite-generated refresh token")
		return refreshToken, true
	}
	if !issueRefreshToken {
		h.Log.Infof("ℹ️ [PROXY-DEVICE] Not issuing refresh token")
		return "", true
	}
	strategy := h.RefreshTokenStrategy.(oauth2.RefreshTokenStrategy)
	rt, _, err := strategy.GenerateRefreshToken(ctx, accessRequest)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-DEVICE] Failed to generate refresh token: %v", err)
		http.Error(w, "failed to generate refresh token", http.StatusInternalServerError)
		return "", false
	}
	refreshToken = rt
	h.Log.Printf("✅ [PROXY-DEVICE] Manually generated Fosite refresh token: %s", refreshToken[:20])
	h.storeProxyRefreshSessionIfPossible(ctx, accessRequest, accessToken, refreshToken, "PROXY-DEVICE")
	return refreshToken, true
}

func (h *TokenHandler) issueProxyDeviceIDToken(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, accessResponse fosite.AccessResponder, accessToken, upstreamIDToken, upstreamAccessToken string) (string, bool) {
	idToken := ""
	if upstreamIDToken != "" {
		rewritten, err := h.rewriteUpstreamIDToken(ctx, upstreamIDToken, accessRequest, accessToken, "", "")
		if err != nil {
			h.Log.Errorf("❌ [PROXY-DEVICE] Failed to rewrite upstream id_token: %v", err)
			http.Error(w, "failed to rewrite upstream id_token", http.StatusBadGateway)
			return "", false
		}
		idToken = rewritten
		h.Log.Printf("✅ [PROXY-DEVICE] Reissued upstream ID token with local signer")
	} else if itStr, ok := accessResponseExtraString(accessResponse, "id_token"); ok {
		idToken = itStr
		h.Log.Printf("✅ [PROXY-DEVICE] Generated proxy ID token")
	}
	return h.ensureOpenIDToken(ctx, w, "PROXY-DEVICE", accessRequest, idToken, upstreamAccessToken)
}

func (h *TokenHandler) persistInMemoryProxyTokenMapping(tag, clientID string, upstreamTokens map[string]interface{}, accessToken, refreshToken string) {
	if h.AccessTokenToIssuerStateMap == nil {
		h.AccessTokenToIssuerStateMap = &map[string]string{}
	}
	mapping := map[string]interface{}{
		"client_id":       clientID,
		"upstream_tokens": upstreamTokens,
	}
	mappingJSON, err := json.Marshal(mapping)
	if err != nil {
		h.Log.Errorf("❌ [%s] Failed to marshal token mapping: %v", tag, err)
		return
	}
	(*h.AccessTokenToIssuerStateMap)[accessToken] = string(mappingJSON)
	h.Log.Printf("✅ [%s] Stored proxy access token mapping: %s -> upstream tokens", tag, accessToken[:20])
	if refreshToken != "" {
		(*h.AccessTokenToIssuerStateMap)[refreshToken] = string(mappingJSON)
		h.Log.Printf("✅ [%s] Stored proxy refresh token mapping: %s -> upstream tokens", tag, refreshToken[:20])
	}
}

func (h *TokenHandler) writeProxyDeviceResponse(w http.ResponseWriter, accessToken, refreshToken, idToken, scope, dpopJKT string) {
	proxyResponse := map[string]interface{}{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   3600,
		"scope":        scope,
	}
	if refreshToken != "" {
		proxyResponse["refresh_token"] = refreshToken
	}
	if idToken != "" {
		proxyResponse["id_token"] = idToken
	}
	handlers.ApplyDPoPToProxyJSON(proxyResponse, dpopJKT)
	h.setDPoPNonceResponseHeader(w, dpopJKT)
	h.writeProxyTokenJSON("PROXY-DEVICE", w, proxyResponse)
}
