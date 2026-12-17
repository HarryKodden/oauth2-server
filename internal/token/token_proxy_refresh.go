package token

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"oauth2-server/internal/handlers"
	"strings"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/oauth2"
	"github.com/ory/fosite/handler/openid"
)

// handleProxyRefreshToken handles refresh_token grant type in proxy mode
// This exchanges a downstream refresh token for new tokens from an upstream provider
func (h *TokenHandler) handleProxyRefreshToken(w http.ResponseWriter, r *http.Request) {
	h.Log.Infof("🔍 [PROXY-REFRESH] handleProxyRefreshToken called - REQUEST STARTED")
	h.Log.Infof("🔍 [PROXY-REFRESH] handleProxyRefreshToken called, RefreshTokenStrategy type: %T", h.RefreshTokenStrategy)

	proxyRefreshToken := r.Form.Get("refresh_token")
	if proxyRefreshToken == "" {
		h.Log.Errorf("❌ [PROXY-REFRESH] No refresh token provided")
		writeTokenJSONError(w, http.StatusBadRequest, "invalid_request", "refresh_token required")
		return
	}
	h.Log.Debugf("🔍 [PROXY-REFRESH] Received proxy refresh token: %s", proxyRefreshToken[:20])

	upstreamURL, upstreamClientID, upstreamClientSecret := h.upstreamProviderCredentials()
	if !h.rejectIncompleteUpstream("PROXY-REFRESH", w, upstreamURL, upstreamClientID, upstreamClientSecret) {
		return
	}

	ctx := r.Context()
	refreshSession, refreshSignature, proxyRefreshTokenSigPart, ok := h.loadProxyRefreshSession(ctx, w, proxyRefreshToken)
	if !ok {
		return
	}
	h.logRefreshSessionExtras(refreshSession)

	upstreamTokens := h.resolveRefreshUpstreamTokens(ctx, refreshSession, proxyRefreshToken, refreshSignature, proxyRefreshTokenSigPart)
	if upstreamTokens == nil {
		h.Log.Errorf("❌ [PROXY-REFRESH] No upstream tokens in session; token=%s signature=%s map_size=%d", proxyRefreshToken, refreshSignature, lenValue(h.AccessTokenToIssuerStateMap))
		writeTokenJSONError(w, http.StatusBadRequest, "invalid_grant", "invalid refresh token")
		return
	}

	clientID := r.Form.Get("client_id")
	fositeClient, err := h.Storage.GetClient(ctx, clientID)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-REFRESH] Failed to get client %s: %v", clientID, err)
		writeTokenJSONError(w, http.StatusBadRequest, "invalid_client", "client not found")
		return
	}
	// Refresh tokens are bound to the issuing client (RFC 6749 §6 / FAPI2).
	if issuedTo := refreshSessionClientID(refreshSession); issuedTo != "" && clientID != "" && issuedTo != clientID {
		h.Log.Errorf("❌ [PROXY-REFRESH] Refresh token issued to %s, presented by %s", issuedTo, clientID)
		writeTokenJSONError(w, http.StatusBadRequest, "invalid_grant", "refresh token was not issued to this client")
		return
	}

	upstreamRefreshToken, _ := upstreamTokens["refresh_token"].(string)
	if upstreamRefreshToken == "" {
		h.Log.Infof("ℹ️ [PROXY-REFRESH] No upstream refresh token; performing local proxy refresh without upstream call")
		h.createProxyTokensForRefresh(w, r, upstreamTokens, clientID, fositeClient, refreshSession.GetSession(), proxyRefreshToken)
		return
	}
	h.Log.Debugf("✅ [PROXY-REFRESH] Found upstream refresh token: %s", upstreamRefreshToken[:20])

	upstreamTokenResp, ok := h.callUpstreamRefresh(w, upstreamURL, upstreamClientID, upstreamClientSecret, upstreamRefreshToken)
	if !ok {
		return
	}
	h.createProxyTokensForRefresh(w, r, upstreamTokenResp, clientID, fositeClient, refreshSession.GetSession(), proxyRefreshToken)
}

func refreshSessionClientID(refreshSession fosite.Requester) string {
	if refreshSession == nil || refreshSession.GetClient() == nil {
		return ""
	}
	return refreshSession.GetClient().GetID()
}

func (h *TokenHandler) loadProxyRefreshSession(ctx context.Context, w http.ResponseWriter, proxyRefreshToken string) (fosite.Requester, string, string, bool) {
	refreshStrategy, ok := h.RefreshTokenStrategy.(interface {
		RefreshTokenSignature(context.Context, string) string
	})
	if !ok {
		h.Log.Errorf("❌ [PROXY-REFRESH] RefreshTokenStrategy does NOT implement RefreshTokenSignature interface, type: %T", h.RefreshTokenStrategy)
		writeTokenJSONError(w, http.StatusInternalServerError, "server_error", "server error")
		return nil, "", "", false
	}
	refreshSignature := refreshStrategy.RefreshTokenSignature(ctx, proxyRefreshToken)
	h.Log.Debugf("🔍 [PROXY-REFRESH] Computed refresh signature: %s", refreshSignature)
	h.Log.Debugf("🔍 [PROXY-REFRESH] Full refresh token: %s", proxyRefreshToken)
	proxyRefreshTokenSigPart := tokenSignaturePart(proxyRefreshToken)

	h.Log.Debugf("🔍 [PROXY-REFRESH] Attempting to get refresh token session for signature: %s", refreshSignature)
	refreshSession, err := h.Storage.GetRefreshTokenSession(ctx, refreshSignature, nil)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-REFRESH] Failed to get refresh token session: %v", err)
		h.Log.Errorf("❌ [PROXY-REFRESH] This means the refresh token was never stored or the signature is wrong")
		h.Log.Errorf("❌ [PROXY-REFRESH] Refresh token: %s", proxyRefreshToken)
		h.Log.Errorf("❌ [PROXY-REFRESH] Computed signature: %s", refreshSignature)
		h.Log.Errorf("❌ [PROXY-REFRESH] Checking if storage has any refresh tokens...")
		writeTokenJSONError(w, http.StatusBadRequest, "invalid_grant", "invalid refresh token")
		return nil, "", "", false
	}
	h.Log.Debugf("✅ [PROXY-REFRESH] Found refresh token session")
	return refreshSession, refreshSignature, proxyRefreshTokenSigPart, true
}

func (h *TokenHandler) logRefreshSessionExtras(refreshSession fosite.Requester) {
	sess := refreshSession.GetSession()
	if sess == nil {
		return
	}
	h.Log.Debugf("ℹ️ [PROXY-REFRESH] Refresh session type: %T", sess)
	ds, ok := sess.(*openid.DefaultSession)
	if !ok || ds == nil || ds.Claims == nil || ds.Claims.Extra == nil {
		return
	}
	keys := make([]string, 0, len(ds.Claims.Extra))
	for k := range ds.Claims.Extra {
		keys = append(keys, k)
	}
	h.Log.Debugf("ℹ️ [PROXY-REFRESH] Refresh session Claims.Extra keys: %v", keys)
}

func (h *TokenHandler) resolveRefreshUpstreamTokens(ctx context.Context, refreshSession fosite.Requester, proxyRefreshToken, refreshSignature, proxyRefreshTokenSigPart string) map[string]interface{} {
	if ut := upstreamTokensFromSession(refreshSession); ut != nil {
		return ut
	}
	if ut := h.memoryMappedRefreshUpstreamTokens(proxyRefreshToken, refreshSignature, proxyRefreshTokenSigPart); ut != nil {
		return ut
	}
	if ut := h.persistentRefreshUpstreamTokens(ctx, proxyRefreshToken, "full token", "full token key", "with full token"); ut != nil {
		return ut
	}
	if ut := h.persistentRefreshUpstreamTokens(ctx, refreshSignature, "signature", "signature key", "with signature"); ut != nil {
		return ut
	}
	return h.persistentRefreshUpstreamTokens(ctx, proxyRefreshTokenSigPart, "sig part", "token signature part key", "with token signature part")
}

func upstreamTokensFromSession(refreshSession fosite.Requester) map[string]interface{} {
	session := refreshSession.GetSession()
	if session == nil {
		return nil
	}
	ds, ok := session.(*openid.DefaultSession)
	if !ok || ds.Claims == nil || ds.Claims.Extra == nil {
		return nil
	}
	ut, ok := ds.Claims.Extra["upstream_tokens"].(map[string]interface{})
	if !ok {
		return nil
	}
	return ut
}

func (h *TokenHandler) memoryMappedRefreshUpstreamTokens(proxyRefreshToken, refreshSignature, proxyRefreshTokenSigPart string) map[string]interface{} {
	if h.AccessTokenToIssuerStateMap == nil {
		return nil
	}
	if ut := h.memoryMappedUpstreamTokens(proxyRefreshToken, "🔍 [PROXY-REFRESH] Recovered upstream tokens from proxy mapping"); ut != nil {
		return ut
	}
	if ut := h.memoryMappedUpstreamTokens(refreshSignature, "🔍 [PROXY-REFRESH] Recovered upstream tokens from proxy mapping using signature"); ut != nil {
		return ut
	}
	if ut := h.memoryMappedUpstreamTokens(proxyRefreshTokenSigPart, "🔍 [PROXY-REFRESH] Recovered upstream tokens from proxy mapping using token signature part"); ut != nil {
		return ut
	}
	h.logProxyRefreshMappingMiss()
	return nil
}

func (h *TokenHandler) memoryMappedUpstreamTokens(key, recoveredLog string) map[string]interface{} {
	if h.AccessTokenToIssuerStateMap == nil || key == "" {
		return nil
	}
	mappingJSON, ok := (*h.AccessTokenToIssuerStateMap)[key]
	if !ok {
		return nil
	}
	var mapping map[string]interface{}
	if err := json.Unmarshal([]byte(mappingJSON), &mapping); err != nil {
		return nil
	}
	ut, ok := mapping["upstream_tokens"].(map[string]interface{})
	if !ok {
		return nil
	}
	h.Log.Debugf("%s", recoveredLog)
	return ut
}

func (h *TokenHandler) logProxyRefreshMappingMiss() {
	mapSize := 0
	if h.AccessTokenToIssuerStateMap != nil {
		mapSize = len(*h.AccessTokenToIssuerStateMap)
	}
	if mapSize > 0 && h.AccessTokenToIssuerStateMap != nil {
		keys := make([]string, 0, mapSize)
		for k := range *h.AccessTokenToIssuerStateMap {
			keys = append(keys, k)
		}
		h.Log.Debugf("ℹ️ [PROXY-REFRESH] Proxy mapping keys: %v", keys)
	}
	h.Log.Debugf("ℹ️ [PROXY-REFRESH] Proxy mapping present (size %d) but no entry for refresh token", mapSize)
}

func (h *TokenHandler) persistentRefreshUpstreamTokens(ctx context.Context, key, lookupKind, emptyKind, failKind string) map[string]interface{} {
	if key == "" {
		return nil
	}
	upstreamAccess, upstreamRefresh, upstreamType, upstreamExpiresIn, storageErr := h.Storage.GetUpstreamTokenMapping(ctx, key)
	if storageErr != nil {
		h.Log.Debugf("ℹ️ [PROXY-REFRESH] Persistent mapping lookup %s failed: %v", failKind, storageErr)
		return nil
	}
	h.Log.Debugf("ℹ️ [PROXY-REFRESH] Persistent lookup (%s) returned access=%q refresh=%q type=%q exp=%d", lookupKind, upstreamAccess, upstreamRefresh, upstreamType, upstreamExpiresIn)
	if upstreamAccess == "" && upstreamRefresh == "" {
		h.Log.Debugf("ℹ️ [PROXY-REFRESH] Persistent mapping returned empty values for %s", emptyKind)
		return nil
	}
	h.Log.Debugf("🔍 [PROXY-REFRESH] Recovered upstream tokens from persistent mapping using %s", lookupKind)
	return map[string]interface{}{
		"access_token":  upstreamAccess,
		"refresh_token": upstreamRefresh,
		"token_type":    upstreamType,
		"expires_in":    upstreamExpiresIn,
	}
}

func (h *TokenHandler) callUpstreamRefresh(w http.ResponseWriter, upstreamURL, upstreamClientID, upstreamClientSecret, upstreamRefreshToken string) (map[string]interface{}, bool) {
	tokenEndpoint := h.resolveUpstreamTokenURL(upstreamURL, "PROXY-REFRESH", false)
	upstreamForm := url.Values{}
	upstreamForm.Set("grant_type", "refresh_token")
	upstreamForm.Set("refresh_token", upstreamRefreshToken)
	upstreamForm.Set("client_id", upstreamClientID)
	upstreamForm.Set("client_secret", upstreamClientSecret)
	resp, respBody, ok := h.doUpstreamFormPOST(w, tokenEndpoint, upstreamForm, "", "", "PROXY-REFRESH",
		"Failed to create upstream request", "failed to create upstream request",
		"Upstream refresh request failed", "upstream refresh request failed",
		"Failed to read upstream response", "failed to read upstream response")
	if !ok {
		return nil, false
	}
	defer resp.Body.Close()
	h.Log.Infof("📥 [PROXY-REFRESH] Upstream refresh response status: %d", resp.StatusCode)
	if resp.StatusCode != http.StatusOK {
		h.Log.Errorf("❌ [PROXY-REFRESH] Upstream refresh failed with status %d: %s", resp.StatusCode, string(respBody))
		h.writeUpstreamRefreshJSONError(w, resp.StatusCode, respBody)
		return nil, false
	}
	var upstreamTokenResp map[string]interface{}
	if err := json.Unmarshal(respBody, &upstreamTokenResp); err != nil {
		h.Log.Errorf("❌ [PROXY-REFRESH] Failed to parse upstream response: %v", err)
		writeTokenJSONError(w, http.StatusBadGateway, "server_error", "failed to parse upstream response")
		return nil, false
	}
	if rt, _ := upstreamTokenResp["refresh_token"].(string); rt == "" {
		upstreamTokenResp["refresh_token"] = upstreamRefreshToken
		if upstreamRefreshToken != "" {
			h.Log.Debugf("ℹ️ [PROXY-REFRESH] Upstream response missing refresh_token; reusing existing upstream refresh token")
		}
	}
	h.Log.Debugf("📄 [PROXY-REFRESH] Upstream refresh response: %s", string(respBody))
	return upstreamTokenResp, true
}

// lenValue safely returns the length of a pointer-to-map, treating nil as zero.
func lenValue(m *map[string]string) int {
	if m == nil {
		return 0
	}
	return len(*m)
}

// createProxyTokensForRefresh creates proxy tokens for refresh token flow.
// presentedRefreshToken is reused as the response refresh_token (FAPI2-SP-FINAL §5.3.2.1-9: no rotation).
func (h *TokenHandler) createProxyTokensForRefresh(w http.ResponseWriter, r *http.Request, upstreamTokenResp map[string]interface{}, clientID string, client fosite.Client, priorSession fosite.Session, presentedRefreshToken string) {
	ctx := r.Context()
	upstreamAccessToken, _ := upstreamTokenResp["access_token"].(string)
	if upstreamAccessToken == "" {
		h.Log.Errorf("❌ [PROXY-REFRESH] No access token in upstream response")
		writeTokenJSONError(w, http.StatusBadGateway, "server_error", "no access token in upstream response")
		return
	}
	h.Log.Infof("✅ [PROXY-REFRESH] Successfully received upstream access token (length: %d)", len(upstreamAccessToken))

	issueRefreshToken := true
	proxySession, upstreamTokens := h.newProxyRefreshSession(clientID, priorSession, upstreamTokenResp, upstreamAccessToken)
	client = h.wrapClientForProxyMint(client, "PROXY-REFRESH")
	ctx = context.WithValue(ctx, proxyTokenContextKey, true)

	accessRequest := fosite.NewAccessRequest(proxySession)
	h.applyProxyRefreshScopes(accessRequest, upstreamTokenResp, issueRefreshToken)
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
		h.Log.Errorf("❌ [PROXY-REFRESH] Failed to create proxy access response: %v", err)
		writeTokenJSONError(w, http.StatusInternalServerError, "server_error", "failed to create proxy access response")
		return
	}
	accessToken := accessResponse.GetAccessToken()
	if accessToken == "" {
		h.Log.Errorf("❌ [PROXY-REFRESH] Failed to extract proxy access token from response")
		writeTokenJSONError(w, http.StatusInternalServerError, "server_error", "failed to extract access token")
		return
	}
	h.Log.Printf("✅ [PROXY-REFRESH] Generated proxy access token: %s", accessToken[:20])

	// FAPI2-SP-FINAL §5.3.2.1-9: do not rotate refresh tokens — reuse the presented one so
	// a subsequent "previous token" refresh still succeeds.
	refreshToken := presentedRefreshToken
	if refreshToken == "" {
		var ok bool
		refreshToken, ok = h.ensureProxyRefreshToken(ctx, w, accessRequest, accessResponse, accessToken, issueRefreshToken)
		if !ok {
			return
		}
	} else {
		h.Log.Infof("✅ [PROXY-REFRESH] Reusing presented refresh token (no rotation)")
		h.storeProxyRefreshSessionIfPossible(ctx, accessRequest, accessToken, refreshToken, "PROXY-REFRESH")
	}

	mappingJSON := h.persistInMemoryRefreshTokenMapping(clientID, upstreamTokens, accessToken, refreshToken)
	h.writeProxyRefreshJSON(w, upstreamTokenResp, accessToken, refreshToken, dpopJKT)
	h.persistRefreshUpstreamMappings(ctx, upstreamTokens, accessToken, refreshToken, mappingJSON)
	h.Log.Infof("✅ [PROXY-REFRESH] Successfully created proxy tokens for client %s", clientID)
}

func (h *TokenHandler) writeUpstreamRefreshJSONError(w http.ResponseWriter, status int, respBody []byte) {
	var errBody map[string]interface{}
	if err := json.Unmarshal(respBody, &errBody); err == nil {
		code, _ := errBody["error"].(string)
		if code == "" {
			code = "invalid_grant"
		}
		desc, _ := errBody["error_description"].(string)
		if desc == "" {
			desc = "upstream refresh failed"
		}
		writeTokenJSONError(w, status, code, desc)
		return
	}
	writeTokenJSONError(w, http.StatusBadGateway, "server_error", "upstream refresh failed")
}

func (h *TokenHandler) newProxyRefreshSession(clientID string, _ fosite.Session, upstreamTokenResp map[string]interface{}, upstreamAccessToken string) (*openid.DefaultSession, map[string]interface{}) {
	proxySession := newProxyOIDCSession(clientID, nil)
	// Do not copy prior DPoP jkt — refresh may present a new proof key and rebind.
	upstreamTokens := map[string]interface{}{
		"access_token":  upstreamAccessToken,
		"refresh_token": "",
		"id_token":      "",
		"expires_in":    3600,
		"scope":         upstreamTokenResp["scope"],
		"token_type":    "Bearer",
	}
	if rt, ok := upstreamTokenResp["refresh_token"].(string); ok && rt != "" {
		upstreamTokens["refresh_token"] = rt
	}
	proxySession.Claims.Extra["upstream_tokens"] = upstreamTokens
	return proxySession, upstreamTokens
}

func (h *TokenHandler) applyProxyRefreshScopes(accessRequest *fosite.AccessRequest, upstreamTokenResp map[string]interface{}, issueRefreshToken bool) {
	scopeArgs := fosite.Arguments{"openid", "profile", "email"}
	if scope, ok := upstreamTokenResp["scope"].(string); ok && scope != "" {
		scopeArgs = fosite.Arguments(strings.Split(scope, " "))
	}
	accessRequest.RequestedScope = scopeArgs
	accessRequest.GrantedScope = scopeArgs
	if !issueRefreshToken {
		return
	}
	for _, s := range accessRequest.GrantedScope {
		if s == "offline_access" {
			return
		}
	}
	accessRequest.GrantedScope = append(accessRequest.GrantedScope, "offline_access")
}

func (h *TokenHandler) ensureProxyRefreshToken(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, accessResponse fosite.AccessResponder, accessToken string, issueRefreshToken bool) (string, bool) {
	refreshToken := ""
	if rtStr, ok := accessResponseExtraString(accessResponse, "refresh_token"); ok {
		refreshToken = rtStr
		h.Log.Printf("✅ [PROXY-REFRESH] Fosite generated proxy refresh token: %s", refreshToken[:20])
	}
	if refreshToken != "" {
		h.Log.Infof("✅ [PROXY-REFRESH] Using Fosite-generated refresh token")
		return refreshToken, true
	}
	if !issueRefreshToken {
		h.Log.Infof("ℹ️ [PROXY-REFRESH] Not issuing refresh token")
		return "", true
	}
	rts, ok := h.RefreshTokenStrategy.(oauth2.RefreshTokenStrategy)
	if !ok {
		h.Log.Errorf("❌ [PROXY-REFRESH] RefreshTokenStrategy does not implement oauth2.RefreshTokenStrategy")
		writeTokenJSONError(w, http.StatusInternalServerError, "server_error", "invalid refresh token strategy")
		return "", false
	}
	rt, _, err := rts.GenerateRefreshToken(ctx, accessRequest)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-REFRESH] Failed to generate refresh token: %v", err)
		writeTokenJSONError(w, http.StatusInternalServerError, "server_error", "failed to generate refresh token")
		return "", false
	}
	refreshToken = rt
	h.Log.Printf("✅ [PROXY-REFRESH] Manually generated Fosite refresh token: %s", refreshToken[:20])
	h.storeProxyRefreshSessionIfPossible(ctx, accessRequest, accessToken, refreshToken, "PROXY-REFRESH")
	return refreshToken, true
}

func (h *TokenHandler) persistInMemoryRefreshTokenMapping(clientID string, upstreamTokens map[string]interface{}, accessToken, refreshToken string) string {
	if h.AccessTokenToIssuerStateMap == nil {
		h.AccessTokenToIssuerStateMap = &map[string]string{}
	}
	mapping := map[string]interface{}{
		"client_id":       clientID,
		"upstream_tokens": upstreamTokens,
	}
	mappingJSON, err := json.Marshal(mapping)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-REFRESH] Failed to marshal token mapping: %v", err)
		return string(mappingJSON)
	}
	(*h.AccessTokenToIssuerStateMap)[accessToken] = string(mappingJSON)
	h.Log.Printf("✅ [PROXY-REFRESH] Stored proxy access token mapping: %s -> upstream tokens", accessToken[:20])
	if refreshToken != "" {
		(*h.AccessTokenToIssuerStateMap)[refreshToken] = string(mappingJSON)
		h.Log.Printf("✅ [PROXY-REFRESH] Stored proxy refresh token mapping: %s -> upstream tokens", refreshToken[:20])
	}
	return string(mappingJSON)
}

func (h *TokenHandler) writeProxyRefreshJSON(w http.ResponseWriter, upstreamTokenResp map[string]interface{}, accessToken, refreshToken, dpopJKT string) {
	proxyResponse := map[string]interface{}{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   3600,
		"scope":        upstreamTokenResp["scope"],
	}
	if refreshToken != "" {
		proxyResponse["refresh_token"] = refreshToken
	}
	handlers.ApplyDPoPToProxyJSON(proxyResponse, dpopJKT)
	h.setDPoPNonceResponseHeader(w, dpopJKT)
	h.writeProxyTokenJSON("PROXY-REFRESH", w, proxyResponse)
}

func (h *TokenHandler) persistRefreshUpstreamMappings(ctx context.Context, upstreamTokens map[string]interface{}, accessToken, refreshToken, mappingJSON string) {
	upstreamAccessToken, _ := upstreamTokens["access_token"].(string)
	upstreamRefreshToken, _ := upstreamTokens["refresh_token"].(string)
	upstreamTokenType, _ := upstreamTokens["token_type"].(string)
	upstreamExpiresIn := int64FromAny(upstreamTokens["expires_in"])

	storeMapping := func(key string, label string) {
		if key == "" {
			return
		}
		if err := h.Storage.StoreUpstreamTokenMapping(ctx, key, upstreamAccessToken, upstreamRefreshToken, upstreamTokenType, upstreamExpiresIn); err != nil {
			h.Log.Warnf("⚠️ [PROXY-REFRESH] Failed to store upstream token mapping for %s: %v", label, err)
			return
		}
		h.Log.Debugf("✅ [PROXY-REFRESH] Stored upstream token mapping for %s", label)
	}

	storeMapping(accessToken, "proxy access token")
	h.persistRefreshTokenKeyMappings(ctx, refreshToken, mappingJSON, storeMapping)
	if accessStrategy, ok := h.AccessTokenStrategy.(interface {
		AccessTokenSignature(context.Context, string) string
	}); ok {
		accessSignature := accessStrategy.AccessTokenSignature(ctx, accessToken)
		storeMapping(accessSignature, "proxy access token signature")
	}
}

func (h *TokenHandler) persistRefreshTokenKeyMappings(ctx context.Context, refreshToken, mappingJSON string, storeMapping func(string, string)) {
	if refreshToken == "" {
		return
	}
	storeMapping(refreshToken, "proxy refresh token")
	if refreshStrategy, ok := h.RefreshTokenStrategy.(interface {
		RefreshTokenSignature(context.Context, string) string
	}); ok {
		refreshSignature := refreshStrategy.RefreshTokenSignature(ctx, refreshToken)
		storeMapping(refreshSignature, "proxy refresh token signature")
	}
	refreshSigPart := tokenSignaturePart(refreshToken)
	if refreshSigPart == "" {
		return
	}
	storeMapping(refreshSigPart, "proxy refresh token signature part")
	if h.AccessTokenToIssuerStateMap != nil {
		(*h.AccessTokenToIssuerStateMap)[refreshSigPart] = mappingJSON
		h.Log.Debugf("✅ [PROXY-REFRESH] Stored proxy refresh token mapping under signature part: %s", refreshSigPart[:20])
	}
}
