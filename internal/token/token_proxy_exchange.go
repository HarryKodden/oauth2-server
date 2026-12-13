package token

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"oauth2-server/internal/handlers"
	"oauth2-server/internal/utils"
	"strings"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
)

// handleProxyTokenExchange handles token_exchange grant type in proxy mode (RFC 8693)
// This exchanges tokens with an upstream provider and creates proxy tokens
func (h *TokenHandler) handleProxyTokenExchange(w http.ResponseWriter, r *http.Request) {
	upstreamURL, upstreamClientID, upstreamClientSecret := h.upstreamProviderCredentials()
	if !h.rejectIncompleteUpstream("PROXY-TOKEN-EXCHANGE", w, upstreamURL, upstreamClientID, upstreamClientSecret) {
		return
	}

	upstreamTokenURL := h.resolveUpstreamTokenURL(upstreamURL, "PROXY-TOKEN-EXCHANGE", true)
	upstreamForm := cloneURLValues(r.Form)
	subjectToken := r.Form.Get("subject_token")
	subjectTokenType := r.Form.Get("subject_token_type")
	if !h.translateProxySubjectToken(w, r, upstreamForm, subjectToken, subjectTokenType) {
		return
	}
	upstreamForm.Set("client_id", upstreamClientID)
	upstreamForm.Set("client_secret", upstreamClientSecret)

	h.Log.Debugf("🔄 [PROXY-TOKEN-EXCHANGE] Making upstream token exchange request to: %s", upstreamTokenURL)
	resp, respBody, ok := h.doUpstreamFormPOST(w, upstreamTokenURL, upstreamForm, upstreamClientID, upstreamClientSecret, "PROXY-TOKEN-EXCHANGE",
		"Failed to create upstream token exchange request", "failed to create upstream token exchange request",
		"Upstream token exchange request failed", "upstream token exchange request failed",
		"Failed to read upstream response", "failed to read upstream response")
	if !ok {
		return
	}
	defer resp.Body.Close()

	h.Log.Debugf("🔄 [PROXY-TOKEN-EXCHANGE] Upstream response status: %d", resp.StatusCode)
	if h.tryCreateProxyTokensForTokenExchange(w, r, resp.StatusCode, respBody) {
		return
	}
	clientID := r.Form.Get("client_id")
	if fallbackTokens := h.recoverUpstreamTokensForProxySubject(r.Context(), subjectToken, subjectTokenType); fallbackTokens != nil {
		h.Log.Infof("ℹ️ [PROXY-TOKEN-EXCHANGE] Upstream exchange failed (status %d); issuing proxy tokens locally using mapped upstream tokens", resp.StatusCode)
		h.createProxyTokensForTokenExchange(w, r, fallbackTokens, clientID)
		return
	}
	h.writeUpstreamErrorResponse("PROXY-TOKEN-EXCHANGE", w, resp, respBody)
}

func (h *TokenHandler) translateProxySubjectToken(w http.ResponseWriter, r *http.Request, upstreamForm url.Values, subjectToken, subjectTokenType string) bool {
	if subjectToken == "" {
		return true
	}
	upstreamSubjectToken, err := h.getUpstreamTokenFromProxyToken(r.Context(), subjectToken, subjectTokenType)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-TOKEN-EXCHANGE] Failed to translate proxy subject token: %v", err)
		http.Error(w, "failed to translate proxy subject token", http.StatusInternalServerError)
		return false
	}
	if upstreamSubjectToken != subjectToken {
		h.Log.Debugf("🔄 [PROXY-TOKEN-EXCHANGE] Translated proxy subject token to upstream token")
		upstreamForm.Set("subject_token", upstreamSubjectToken)
		return true
	}
	h.Log.Debugf("🔍 [PROXY-TOKEN-EXCHANGE] Subject token is already an upstream token")
	return true
}

func (h *TokenHandler) tryCreateProxyTokensForTokenExchange(w http.ResponseWriter, r *http.Request, statusCode int, respBody []byte) bool {
	if statusCode != http.StatusOK {
		return false
	}
	var upstreamTokenResp map[string]interface{}
	if err := json.Unmarshal(respBody, &upstreamTokenResp); err != nil {
		return false
	}
	h.createProxyTokensForTokenExchange(w, r, upstreamTokenResp, r.Form.Get("client_id"))
	return true
}

// recoverUpstreamTokensForProxySubject attempts to reconstruct upstream tokens for a proxy-issued subject token
// so that we can issue new proxy tokens locally when the upstream provider does not support token exchange.
func (h *TokenHandler) recoverUpstreamTokensForProxySubject(ctx context.Context, proxyToken string, subjectTokenType string) map[string]interface{} {
	if proxyToken == "" {
		return nil
	}

	// Derive signature and signature-part keys for lookups
	sigPart := ""
	if lastDot := strings.LastIndex(proxyToken, "."); lastDot != -1 && lastDot+1 < len(proxyToken) {
		sigPart = proxyToken[lastDot+1:]
	}

	computeSig := func(token string) string {
		switch subjectTokenType {
		case "urn:ietf:params:oauth:token-type:refresh_token":
			if strat, ok := h.RefreshTokenStrategy.(interface {
				RefreshTokenSignature(context.Context, string) string
			}); ok {
				return strat.RefreshTokenSignature(ctx, token)
			}
		case "urn:ietf:params:oauth:token-type:access_token", "":
			if strat, ok := h.AccessTokenStrategy.(interface {
				AccessTokenSignature(context.Context, string) string
			}); ok {
				return strat.AccessTokenSignature(ctx, token)
			}
		}
		return ""
	}

	sig := computeSig(proxyToken)

	extractFromJSON := func(raw string) map[string]interface{} {
		var mapping map[string]interface{}
		if err := json.Unmarshal([]byte(raw), &mapping); err == nil {
			if ut, ok := mapping["upstream_tokens"].(map[string]interface{}); ok {
				return ut
			}
		}
		return nil
	}

	// In-memory map lookups
	if h.AccessTokenToIssuerStateMap != nil {
		if ut := extractFromJSON((*h.AccessTokenToIssuerStateMap)[proxyToken]); ut != nil {
			h.Log.Debugf("🔍 [PROXY-TOKEN-EXCHANGE] Recovered upstream tokens from in-memory map using full token")
			return ut
		}
		if sig != "" {
			if ut := extractFromJSON((*h.AccessTokenToIssuerStateMap)[sig]); ut != nil {
				h.Log.Debugf("🔍 [PROXY-TOKEN-EXCHANGE] Recovered upstream tokens from in-memory map using signature")
				return ut
			}
		}
		if sigPart != "" {
			if ut := extractFromJSON((*h.AccessTokenToIssuerStateMap)[sigPart]); ut != nil {
				h.Log.Debugf("🔍 [PROXY-TOKEN-EXCHANGE] Recovered upstream tokens from in-memory map using signature part")
				return ut
			}
		}
	}

	// Persistent storage lookups
	lookupStorage := func(key string, label string) map[string]interface{} {
		if key == "" {
			return nil
		}
		upAccess, upRefresh, upType, upExp, err := h.Storage.GetUpstreamTokenMapping(ctx, key)
		if err != nil {
			h.Log.Debugf("ℹ️ [PROXY-TOKEN-EXCHANGE] Persistent mapping lookup failed for %s: %v", label, err)
			return nil
		}
		h.Log.Debugf("ℹ️ [PROXY-TOKEN-EXCHANGE] Persistent mapping (%s) returned access=%q refresh=%q type=%q exp=%d", label, upAccess, upRefresh, upType, upExp)
		if upAccess == "" && upRefresh == "" {
			return nil
		}
		if upType == "" {
			upType = "Bearer"
		}
		if upExp == 0 {
			upExp = 3600
		}
		return map[string]interface{}{
			"access_token":  upAccess,
			"refresh_token": upRefresh,
			"token_type":    upType,
			"expires_in":    upExp,
		}
	}

	if ut := lookupStorage(proxyToken, "full token"); ut != nil {
		return ut
	}
	if ut := lookupStorage(sig, "signature"); ut != nil {
		return ut
	}
	if ut := lookupStorage(sigPart, "signature part"); ut != nil {
		return ut
	}

	return nil
}

// createProxyTokensForTokenExchange creates proxy tokens for token exchange flow
func (h *TokenHandler) createProxyTokensForTokenExchange(w http.ResponseWriter, r *http.Request, upstreamTokenResp map[string]interface{}, clientID string) {
	upstreamAccessToken, _ := upstreamTokenResp["access_token"].(string)
	upstreamRefreshToken, _ := upstreamTokenResp["refresh_token"].(string)
	upstreamIDToken, _ := upstreamTokenResp["id_token"].(string)
	upstreamExpiresIn, _ := upstreamTokenResp["expires_in"].(float64)
	upstreamScope, _ := upstreamTokenResp["scope"].(string)
	upstreamTokenType, _ := upstreamTokenResp["token_type"].(string)
	upstreamIssuedTokenType, _ := upstreamTokenResp["issued_token_type"].(string)

	requestedTokenType := r.Form.Get("requested_token_type")
	issueRefreshToken := requestedTokenType == "urn:ietf:params:oauth:token-type:refresh_token"
	upstreamRefreshTokenForMapping := upstreamRefreshToken
	if upstreamRefreshTokenForMapping == "" && issueRefreshToken {
		upstreamRefreshTokenForMapping = upstreamAccessToken
	}

	upstreamTokens := map[string]interface{}{
		"access_token":      upstreamAccessToken,
		"refresh_token":     upstreamRefreshToken,
		"id_token":          upstreamIDToken,
		"expires_in":        upstreamExpiresIn,
		"scope":             upstreamScope,
		"token_type":        upstreamTokenType,
		"issued_token_type": upstreamIssuedTokenType,
	}

	ctx := r.Context()
	accessRequest, proxySession, upstreamRefreshTokenStr, ok := h.prepareProxyExchangeMint(ctx, w, clientID, upstreamTokens, upstreamTokenResp, issueRefreshToken)
	if !ok {
		return
	}
	ctx = context.WithValue(ctx, proxyTokenContextKey, true)

	dpopJKT, ok := h.applyProxyDPoP(w, r, proxySession)
	if !ok {
		return
	}

	accessResponse, err := h.mintProxyExchangeAccessResponse(ctx, accessRequest, issueRefreshToken)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-TOKEN-EXCHANGE] Failed to create proxy access response: %v", err)
		http.Error(w, "failed to create proxy access response", http.StatusInternalServerError)
		return
	}
	accessToken := accessResponse.GetAccessToken()
	if accessToken == "" {
		h.Log.Errorf("❌ [PROXY-TOKEN-EXCHANGE] Failed to extract proxy access token from response")
		http.Error(w, "failed to extract access token", http.StatusInternalServerError)
		return
	}
	h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Generated proxy access token: %s", accessToken[:20])

	refreshToken := ""
	if rtStr, ok := accessResponseExtraString(accessResponse, "refresh_token"); ok {
		refreshToken = rtStr
		h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Generated proxy refresh token: %s", refreshToken[:20])
	}

	requestedTokenType = r.Form.Get("requested_token_type")
	issueRefreshToken = requestedTokenType == "urn:ietf:params:oauth:token-type:refresh_token" || upstreamRefreshTokenStr != ""
	refreshToken, ok = h.ensureProxyExchangeRefreshToken(ctx, w, accessRequest, accessToken, refreshToken, issueRefreshToken)
	if !ok {
		return
	}

	idToken, ok := h.issueProxyExchangeIDToken(ctx, w, accessRequest, accessResponse, accessToken, upstreamIDToken)
	if !ok {
		return
	}

	h.persistProxyExchangeMappings(ctx, clientID, upstreamTokens, accessToken, refreshToken, upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType, int64(upstreamExpiresIn))
	if !h.writeProxyExchangeResponse(w, accessResponse, requestedTokenType, accessToken, refreshToken, idToken, dpopJKT) {
		return
	}
	h.Log.Infof("✅ [PROXY-TOKEN-EXCHANGE] Successfully created proxy tokens for client %s", clientID)
}

func (h *TokenHandler) prepareProxyExchangeMint(ctx context.Context, w http.ResponseWriter, clientID string, upstreamTokens, upstreamTokenResp map[string]interface{}, issueRefreshToken bool) (*fosite.AccessRequest, *openid.DefaultSession, string, bool) {
	client, err := h.Storage.GetClient(ctx, clientID)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-TOKEN-EXCHANGE] Failed to get client %s: %v", clientID, err)
		http.Error(w, "client not found", http.StatusBadRequest)
		return nil, nil, "", false
	}
	client = h.wrapClientForProxyMint(client, "PROXY-TOKEN-EXCHANGE")
	upstreamRefreshTokenStr := ""
	if rt, ok := upstreamTokenResp["refresh_token"].(string); ok && rt != "" {
		upstreamRefreshTokenStr = rt
	}
	proxySession := newProxyOIDCSession(clientID, upstreamTokens)
	accessRequest := fosite.NewAccessRequest(proxySession)
	accessRequest.RequestedScope = fosite.Arguments{"openid", "profile", "email"}
	accessRequest.GrantedScope = fosite.Arguments{"openid", "profile", "email"}
	if upstreamRefreshTokenStr != "" {
		accessRequest.GrantedScope = append(accessRequest.GrantedScope, "offline_access")
	}
	accessRequest.RequestedAudience = fosite.Arguments{}
	accessRequest.GrantedAudience = fosite.Arguments{}
	accessRequest.Client = client
	fositeGrantTypes := fosite.Arguments{"client_credentials"}
	if issueRefreshToken {
		fositeGrantTypes = append(fositeGrantTypes, "refresh_token")
	}
	accessRequest.GrantTypes = fositeGrantTypes
	return accessRequest, proxySession, upstreamRefreshTokenStr, true
}

func (h *TokenHandler) mintProxyExchangeAccessResponse(ctx context.Context, accessRequest *fosite.AccessRequest, issueRefreshToken bool) (fosite.AccessResponder, error) {
	accessResponse, err := h.OAuth2Provider.NewAccessResponse(ctx, accessRequest)
	if err != nil && issueRefreshToken {
		h.Log.Debugf("⚠️ [PROXY-TOKEN-EXCHANGE] Failed to create access response with refresh_token grant type, trying without: %v", err)
		accessRequest.GrantTypes = fosite.Arguments{"client_credentials"}
		accessResponse, err = h.OAuth2Provider.NewAccessResponse(ctx, accessRequest)
	}
	return accessResponse, err
}

func (h *TokenHandler) ensureProxyExchangeRefreshToken(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, accessToken, refreshToken string, issueRefreshToken bool) (string, bool) {
	if !issueRefreshToken || refreshToken != "" {
		return refreshToken, true
	}
	if genStrategy, ok := h.RefreshTokenStrategy.(interface {
		Generate(context.Context) (string, string, error)
	}); ok {
		return h.generateFositeExchangeRefreshToken(ctx, w, accessRequest, accessToken, genStrategy)
	}
	return h.generateHMACExchangeRefreshToken(ctx, w, accessRequest, accessToken)
}

func (h *TokenHandler) generateFositeExchangeRefreshToken(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, accessToken string, genStrategy interface {
	Generate(context.Context) (string, string, error)
}) (string, bool) {
	refreshToken, refreshSignature, err := genStrategy.Generate(ctx)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-TOKEN-EXCHANGE] Failed to generate refresh token: %v", err)
		http.Error(w, "failed to generate refresh token", http.StatusInternalServerError)
		return "", false
	}
	h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Generated proxy refresh token: %s", refreshToken[:20])
	h.storeExchangeRefreshSession(ctx, accessRequest, accessToken, refreshSignature)
	return refreshToken, true
}

func (h *TokenHandler) generateHMACExchangeRefreshToken(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, accessToken string) (string, bool) {
	refreshToken, err := utils.GenerateRandomString(32)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-TOKEN-EXCHANGE] Failed to generate refresh token: %v", err)
		http.Error(w, "failed to generate refresh token", http.StatusInternalServerError)
		return "", false
	}
	mac := hmac.New(sha256.New, []byte(h.Configuration.Security.JWTSecret))
	mac.Write([]byte(refreshToken))
	refreshSignature := base64.URLEncoding.EncodeToString(mac.Sum(nil))
	refreshToken = refreshToken + "." + refreshSignature
	h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Manually generated proxy refresh token: %s", refreshToken[:20])
	h.storeExchangeRefreshSession(ctx, accessRequest, accessToken, refreshSignature)
	return refreshToken, true
}

func (h *TokenHandler) storeExchangeRefreshSession(ctx context.Context, accessRequest fosite.AccessRequester, accessToken, refreshSignature string) {
	accessSignature := h.AccessTokenStrategy.(interface {
		AccessTokenSignature(context.Context, string) string
	}).AccessTokenSignature(ctx, accessToken)
	err := h.Storage.CreateRefreshTokenSession(ctx, refreshSignature, accessSignature, accessRequest)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-TOKEN-EXCHANGE] Failed to store refresh token session: %v", err)
		return
	}
	h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Stored refresh token session for signature: %s", refreshSignature[:20])
}

func (h *TokenHandler) issueProxyExchangeIDToken(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, accessResponse fosite.AccessResponder, accessToken, upstreamIDToken string) (string, bool) {
	if upstreamIDToken != "" {
		rewritten, err := h.rewriteUpstreamIDToken(ctx, upstreamIDToken, accessRequest, accessToken, "", "")
		if err != nil {
			h.Log.Errorf("❌ [PROXY-TOKEN-EXCHANGE] Failed to rewrite upstream id_token: %v", err)
			http.Error(w, "failed to rewrite upstream id_token", http.StatusBadGateway)
			return "", false
		}
		h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Reissued upstream ID token with local signer")
		return rewritten, true
	}
	if itStr, ok := accessResponseExtraString(accessResponse, "id_token"); ok {
		h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Generated proxy ID token")
		return itStr, true
	}
	return "", true
}

func (h *TokenHandler) persistProxyExchangeMappings(ctx context.Context, clientID string, upstreamTokens map[string]interface{}, accessToken, refreshToken, upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType string, upstreamExpiresIn int64) {
	if h.AccessTokenToIssuerStateMap == nil {
		h.AccessTokenToIssuerStateMap = &map[string]string{}
	}
	mapping := map[string]interface{}{
		"client_id":       clientID,
		"upstream_tokens": upstreamTokens,
	}
	mappingJSON, err := json.Marshal(mapping)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-TOKEN-EXCHANGE] Failed to marshal token mapping: %v", err)
		return
	}
	h.persistProxyExchangeAccessMapping(ctx, accessToken, string(mappingJSON), upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType, upstreamExpiresIn)
	h.persistProxyExchangeRefreshMapping(ctx, refreshToken, string(mappingJSON), upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType, upstreamExpiresIn)
}

func (h *TokenHandler) persistProxyExchangeAccessMapping(ctx context.Context, accessToken, mappingJSON, upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType string, upstreamExpiresIn int64) {
	if accessToken == "" {
		return
	}
	(*h.AccessTokenToIssuerStateMap)[accessToken] = mappingJSON
	h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Stored proxy access token mapping: %s -> upstream tokens", accessToken[:20])
	err := h.Storage.StoreUpstreamTokenMapping(ctx, accessToken, upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType, upstreamExpiresIn)
	if err != nil {
		h.Log.Warnf("⚠️ [PROXY-TOKEN-EXCHANGE] Failed to store upstream access token mapping in persistent storage: %v", err)
		return
	}
	h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Stored upstream access token mapping in persistent storage for proxy token %s", accessToken[:20])
}

func (h *TokenHandler) persistProxyExchangeRefreshMapping(ctx context.Context, refreshToken, mappingJSON, upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType string, upstreamExpiresIn int64) {
	if refreshToken == "" {
		return
	}
	refreshTokenKey := refreshToken
	(*h.AccessTokenToIssuerStateMap)[refreshTokenKey] = mappingJSON
	h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Stored proxy refresh token mapping: %s -> upstream tokens", refreshTokenKey[:20])
	h.storeExchangePersistentMapping(ctx, refreshTokenKey, upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType, upstreamExpiresIn,
		"⚠️ [PROXY-TOKEN-EXCHANGE] Failed to store upstream refresh token mapping in persistent storage: %v",
		"✅ [PROXY-TOKEN-EXCHANGE] Stored upstream refresh token mapping in persistent storage for proxy token %s")
	h.persistProxyExchangeRefreshSignatureMappings(ctx, refreshTokenKey, mappingJSON, upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType, upstreamExpiresIn)
}

func (h *TokenHandler) persistProxyExchangeRefreshSignatureMappings(ctx context.Context, refreshTokenKey, mappingJSON, upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType string, upstreamExpiresIn int64) {
	if refreshStrategy, ok := h.RefreshTokenStrategy.(interface {
		RefreshTokenSignature(context.Context, string) string
	}); ok {
		refreshSignature := refreshStrategy.RefreshTokenSignature(ctx, refreshTokenKey)
		h.storeExchangePersistentMapping(ctx, refreshSignature, upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType, upstreamExpiresIn,
			"⚠️ [PROXY-TOKEN-EXCHANGE] Failed to store upstream refresh token mapping (signature) in persistent storage: %v",
			"✅ [PROXY-TOKEN-EXCHANGE] Stored upstream refresh token mapping in persistent storage for signature %s")
	}
	sigPart := tokenSignaturePart(refreshTokenKey)
	if sigPart == "" {
		return
	}
	h.storeExchangePersistentMapping(ctx, sigPart, upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType, upstreamExpiresIn,
		"⚠️ [PROXY-TOKEN-EXCHANGE] Failed to store upstream refresh token mapping (sig part) in persistent storage: %v",
		"✅ [PROXY-TOKEN-EXCHANGE] Stored upstream refresh token mapping in persistent storage for sig part %s")
	(*h.AccessTokenToIssuerStateMap)[sigPart] = mappingJSON
	h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Stored proxy refresh token mapping under sig part: %s -> upstream tokens", sigPart[:20])
}

func (h *TokenHandler) storeExchangePersistentMapping(ctx context.Context, key, upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType string, upstreamExpiresIn int64, failFmt, okFmt string) {
	if err := h.Storage.StoreUpstreamTokenMapping(ctx, key, upstreamAccessToken, upstreamRefreshTokenForMapping, upstreamTokenType, upstreamExpiresIn); err != nil {
		h.Log.Warnf(failFmt, err)
		return
	}
	preview := key
	if len(preview) > 20 {
		preview = preview[:20]
	}
	h.Log.Printf(okFmt, preview)
}

func (h *TokenHandler) writeProxyExchangeResponse(w http.ResponseWriter, accessResponse fosite.AccessResponder, requestedTokenType, accessToken, refreshToken, idToken, dpopJKT string) bool {
	proxyResponse := map[string]interface{}{
		"token_type":      "Bearer",
		"expires_in":      3600,
		"scope":           accessResponse.GetExtra("scope"),
		"proxy_processed": true,
		"proxy_server":    "oauth2-server",
	}
	if requestedTokenType == "urn:ietf:params:oauth:token-type:refresh_token" {
		if refreshToken == "" {
			h.Log.Errorf("❌ [PROXY-TOKEN-EXCHANGE] Requested refresh token but none available")
			http.Error(w, "refresh token not available", http.StatusBadRequest)
			return false
		}
		proxyResponse["refresh_token"] = refreshToken
		proxyResponse["issued_token_type"] = "urn:ietf:params:oauth:token-type:refresh_token"
	} else {
		if accessToken != "" {
			proxyResponse["access_token"] = accessToken
			proxyResponse["issued_token_type"] = "urn:ietf:params:oauth:token-type:access_token"
		}
		if refreshToken != "" {
			proxyResponse["refresh_token"] = refreshToken
		}
		if idToken != "" {
			proxyResponse["id_token"] = idToken
		}
	}
	handlers.ApplyDPoPToProxyJSON(proxyResponse, dpopJKT)
	h.setDPoPNonceResponseHeader(w, dpopJKT)
	h.writeProxyTokenJSON("PROXY-TOKEN-EXCHANGE", w, proxyResponse)
	return true
}

// getUpstreamTokenFromProxyToken translates a proxy token to its upstream equivalent
func (h *TokenHandler) getUpstreamTokenFromProxyToken(ctx context.Context, proxyToken string, subjectTokenType string) (string, error) {
	h.Log.Printf("🔄 [PROXY-TOKEN-EXCHANGE] Translating proxy token to upstream token (type: %s)", subjectTokenType)
	if token := h.upstreamTokenFromIssuerStateMap(proxyToken, subjectTokenType); token != "" {
		return token, nil
	}
	token, storageErr := h.upstreamTokenFromPersistentMapping(ctx, proxyToken, subjectTokenType)
	if token != "" {
		return token, nil
	}
	h.Log.Printf("⚠️ [PROXY-TOKEN-EXCHANGE] No upstream token mapping found in storage (%v), trying session claims", storageErr)
	h.Log.Printf("🔍 [PROXY-TOKEN-EXCHANGE] About to call IntrospectToken, provider: %v, proxyToken: %s", h.OAuth2Provider, proxyToken)
	if h.OAuth2Provider == nil {
		h.Log.Errorf("❌ [PROXY-TOKEN-EXCHANGE] OAuth2Provider is nil")
		return proxyToken, fmt.Errorf("OAuth2Provider is nil")
	}
	if proxyToken == "" {
		h.Log.Errorf("❌ [PROXY-TOKEN-EXCHANGE] proxyToken is empty")
		return proxyToken, fmt.Errorf("proxyToken is empty")
	}
	h.Log.Printf("ℹ️ [PROXY-TOKEN-EXCHANGE] No upstream token mapping found, using proxy token as upstream token")
	return proxyToken, nil
}

func (h *TokenHandler) upstreamTokenFromIssuerStateMap(proxyToken, subjectTokenType string) string {
	if h.AccessTokenToIssuerStateMap == nil {
		return ""
	}
	mappingJSON, exists := (*h.AccessTokenToIssuerStateMap)[proxyToken]
	if !exists {
		return ""
	}
	h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Found mapping in AccessTokenToIssuerStateMap")
	var mapping map[string]interface{}
	if err := json.Unmarshal([]byte(mappingJSON), &mapping); err != nil {
		h.Log.Printf("⚠️ [PROXY-TOKEN-EXCHANGE] Failed to unmarshal mapping JSON: %v", err)
		return ""
	}
	upstreamTokens, ok := mapping["upstream_tokens"].(map[string]interface{})
	if !ok {
		return ""
	}
	token, tokenType := selectUpstreamToken(upstreamTokens, subjectTokenType)
	if token == "" {
		return ""
	}
	previewLen := len(token)
	if previewLen > 20 {
		previewLen = 20
	}
	h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Found upstream %s in AccessTokenToIssuerStateMap: %s...", tokenType, token[:previewLen])
	return token
}

func selectUpstreamToken(upstreamTokens map[string]interface{}, subjectTokenType string) (string, string) {
	if subjectTokenType == "urn:ietf:params:oauth:token-type:refresh_token" {
		if refreshToken, ok := upstreamTokens["refresh_token"].(string); ok && refreshToken != "" {
			return refreshToken, "refresh_token"
		}
		return "", ""
	}
	if accessToken, ok := upstreamTokens["access_token"].(string); ok && accessToken != "" {
		return accessToken, "access_token"
	}
	return "", ""
}

func (h *TokenHandler) upstreamTokenFromPersistentMapping(ctx context.Context, proxyToken, subjectTokenType string) (string, error) {
	upstreamAccessFromStorage, upstreamRefreshFromStorage, _, _, storageErr := h.Storage.GetUpstreamTokenMapping(ctx, proxyToken)
	if storageErr != nil {
		return "", storageErr
	}
	if subjectTokenType == "urn:ietf:params:oauth:token-type:refresh_token" && upstreamRefreshFromStorage != "" {
		h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Found upstream refresh token in persistent storage: %s...", upstreamRefreshFromStorage[:20])
		return upstreamRefreshFromStorage, nil
	}
	if upstreamAccessFromStorage != "" {
		h.Log.Printf("✅ [PROXY-TOKEN-EXCHANGE] Found upstream access token in persistent storage: %s...", upstreamAccessFromStorage[:20])
		return upstreamAccessFromStorage, nil
	}
	return "", storageErr
}
