package token

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"oauth2-server/internal/handlers"
	"oauth2-server/internal/utils"
	"strings"
	"time"

	gjwt "github.com/golang-jwt/jwt/v5"
	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/oauth2"
	"github.com/ory/fosite/handler/openid"
)

// validateProxyAuthCodeBinding enforces client binding and short-lived proxy auth codes.
func (h *TokenHandler) validateProxyAuthCodeBinding(w http.ResponseWriter, r *http.Request) bool {
	code := r.FormValue("code")
	clientID := r.FormValue("client_id")
	if code == "" {
		return true
	}
	if h.AuthCodeToClientIDMap != nil {
		if issuedTo, ok := (*h.AuthCodeToClientIDMap)[code]; ok && issuedTo != "" && clientID != "" && issuedTo != clientID {
			h.Log.Errorf("❌ [PROXY-AUTH-CODE] Auth code issued to %s, presented by %s", issuedTo, clientID)
			writeTokenJSONError(w, http.StatusBadRequest, "invalid_grant", "authorization code was not issued to this client")
			return false
		}
	}
	if h.AuthCodeIssuedAtMap != nil {
		if issuedAt, ok := (*h.AuthCodeIssuedAtMap)[code]; ok {
			// Proxy codes must expire before the FAPI2 expired-code sleep (~62s) but
			// survive slow WebRunner (~50s). Fosite's AuthorizeCodeLifespan defaults to
			// 600s — do not use that as the proxy map TTL or the suite will pass a
			// still-valid code after the pause.
			ttl := 55 * time.Second
			if h.Configuration != nil && h.Configuration.Security.AuthorizationCodeExpirySeconds > 0 {
				cfg := time.Duration(h.Configuration.Security.AuthorizationCodeExpirySeconds) * time.Second
				if cfg < ttl {
					ttl = cfg
				}
			}
			if time.Since(issuedAt) > ttl {
				h.Log.Errorf("❌ [PROXY-AUTH-CODE] Auth code expired (age=%s ttl=%s)", time.Since(issuedAt), ttl)
				writeTokenJSONError(w, http.StatusBadRequest, "invalid_grant", "authorization code expired")
				return false
			}
		}
	}
	return true
}

// handleProxyAuthorizationCode handles authorization_code grant type in proxy mode
// This exchanges a downstream authorization code for tokens from an upstream provider
func (h *TokenHandler) handleProxyAuthorizationCode(w http.ResponseWriter, r *http.Request) {
	h.Log.Infof("🚀 [PROXY-AUTH-CODE] Starting proxy authorization code token exchange")

	if !h.validateProxyAuthCodeBinding(w, r) {
		return
	}

	upstreamURL, upstreamClientID, upstreamClientSecret := h.upstreamProviderCredentials()
	h.Log.Infof("🔍 [PROXY-AUTH-CODE] Upstream config - URL: '%s', ClientID: '%s', ClientSecret length: %d", upstreamURL, upstreamClientID, len(upstreamClientSecret))
	if !h.rejectIncompleteUpstream("PROXY-AUTH-CODE", w, upstreamURL, upstreamClientID, upstreamClientSecret) {
		return
	}

	upstreamTokenURL := h.resolveUpstreamTokenURL(upstreamURL, "PROXY-AUTH-CODE", true)
	upstreamForm := h.buildProxyAuthCodeUpstreamForm(r, upstreamClientID, upstreamClientSecret)
	h.Log.Debugf("🔄 [PROXY-AUTH-CODE] Making upstream token request to: %s", upstreamTokenURL)
	resp, respBody, ok := h.doUpstreamFormPOST(w, upstreamTokenURL, upstreamForm, upstreamClientID, upstreamClientSecret, "PROXY-AUTH-CODE",
		"Failed to create upstream token request", "failed to create upstream token request",
		"Upstream token request failed", "upstream token request failed",
		"Failed to read upstream response", "failed to read upstream response")
	if !ok {
		return
	}
	defer resp.Body.Close()

	h.Log.Debugf("🔄 [PROXY-AUTH-CODE] Upstream response status: %d", resp.StatusCode)
	if resp.StatusCode != http.StatusOK {
		h.Log.Errorf("❌ [PROXY-AUTH-CODE] Upstream token request failed with status: %d", resp.StatusCode)
		ct := resp.Header.Get("Content-Type")
		if ct == "" {
			ct = "application/json;charset=UTF-8"
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(resp.StatusCode)
		w.Write(respBody)
		return
	}

	upstreamTokens, upstreamAccessToken, upstreamRefreshToken, upstreamIDToken, ok := h.parseProxyAuthCodeUpstreamTokens(w, respBody)
	if !ok {
		return
	}
	issueRefreshToken := upstreamRefreshToken != ""
	h.Log.Infof("🔍 [PROXY-AUTH-CODE] Upstream refresh token present: %t, issueRefreshToken: %t", upstreamRefreshToken != "", issueRefreshToken)

	clientID := r.Form.Get("client_id")
	h.Log.Debugf("🔍 [PROXY-AUTH-CODE] Using client_id: %s", clientID)
	ctx := r.Context()
	_, proxySession, origNonceForRewrite, accessRequest, ok := h.prepareProxyAuthCodeMint(ctx, r, w, clientID, upstreamTokens, upstreamRefreshToken)
	if !ok {
		return
	}
	ctx = context.WithValue(ctx, proxyTokenContextKey, true)

	dpopJKT, ok := h.applyProxyDPoP(w, r, proxySession)
	if !ok {
		return
	}

	accessResponse, ok := h.mintProxyAuthCodeAccessResponse(ctx, w, accessRequest, upstreamRefreshToken, dpopJKT)
	if !ok {
		return
	}
	accessToken := accessResponse.GetAccessToken()
	if accessToken == "" {
		h.Log.Errorf("❌ [PROXY-AUTH-CODE] Failed to extract proxy access token from response")
		http.Error(w, "failed to extract access token", http.StatusInternalServerError)
		return
	}
	h.Log.Printf("✅ [PROXY-AUTH-CODE] Generated proxy access token: %s", accessToken)

	refreshToken := ""
	if rtStr, ok := accessResponseExtraString(accessResponse, "refresh_token"); ok {
		refreshToken = rtStr
		h.Log.Printf("✅ [PROXY-AUTH-CODE] Generated proxy refresh token: %s", refreshToken)
	}

	idToken, ok := h.issueProxyAuthCodeIDToken(ctx, w, r, accessRequest, accessResponse, accessToken, upstreamIDToken, origNonceForRewrite, upstreamAccessToken)
	if !ok {
		return
	}
	refreshToken, ok = h.ensureProxyAuthCodeRefreshToken(ctx, w, accessRequest, accessResponse, accessToken, refreshToken, issueRefreshToken)
	if !ok {
		return
	}
	h.persistProxyAuthCodeMappings(clientID, proxySession, upstreamTokens, accessToken, refreshToken)
	h.writeProxyAuthCodeResponse(w, accessResponse, accessToken, refreshToken, idToken, dpopJKT)
	h.cleanupAuthCodeNonceMapping(r)
	h.Log.Infof("✅ [PROXY-AUTH-CODE] Successfully created proxy tokens for client %s", clientID)
}

func (h *TokenHandler) buildProxyAuthCodeUpstreamForm(r *http.Request, upstreamClientID, upstreamClientSecret string) url.Values {
	upstreamForm := cloneURLValues(r.Form)
	upstreamForm.Set("client_id", upstreamClientID)
	upstreamForm.Set("client_secret", upstreamClientSecret)
	if grantType := r.Form.Get("grant_type"); grantType == "authorization_code" {
		proxyCallbackURL := h.Configuration.PublicBaseURL + "/callback"
		upstreamForm.Set("redirect_uri", proxyCallbackURL)
		h.Log.Debugf("🔄 [PROXY-AUTH-CODE] Replaced redirect_uri with proxy callback: %s", proxyCallbackURL)
	}
	return upstreamForm
}

func (h *TokenHandler) parseProxyAuthCodeUpstreamTokens(w http.ResponseWriter, respBody []byte) (map[string]interface{}, string, string, string, bool) {
	var upstreamTokenResp map[string]interface{}
	if err := json.Unmarshal(respBody, &upstreamTokenResp); err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH-CODE] Failed to parse upstream token response: %v", err)
		http.Error(w, "failed to parse upstream response", http.StatusInternalServerError)
		return nil, "", "", "", false
	}
	upstreamAccessToken, ok := upstreamTokenResp["access_token"].(string)
	if !ok || upstreamAccessToken == "" {
		h.Log.Errorf("❌ [PROXY-AUTH-CODE] No access token in upstream response")
		http.Error(w, "no access token in upstream response", http.StatusBadGateway)
		return nil, "", "", "", false
	}
	h.Log.Infof("✅ [PROXY-AUTH-CODE] Successfully received upstream access token (length: %d)", len(upstreamAccessToken))
	h.Log.Debugf("🔍 [PROXY-AUTH-CODE] Upstream token response: %+v", upstreamTokenResp)
	upstreamRefreshToken := ""
	if rt, ok := upstreamTokenResp["refresh_token"].(string); ok && rt != "" {
		upstreamRefreshToken = rt
	}
	upstreamIDToken, _ := upstreamTokenResp["id_token"].(string)
	upstreamTokens := map[string]interface{}{
		"access_token":  upstreamAccessToken,
		"refresh_token": upstreamRefreshToken,
		"id_token":      upstreamIDToken,
		"token_type":    upstreamTokenResp["token_type"],
		"expires_in":    upstreamTokenResp["expires_in"],
		"scope":         upstreamTokenResp["scope"],
	}
	return upstreamTokens, upstreamAccessToken, upstreamRefreshToken, upstreamIDToken, true
}

func (h *TokenHandler) prepareProxyAuthCodeMint(ctx context.Context, r *http.Request, w http.ResponseWriter, clientID string, upstreamTokens map[string]interface{}, upstreamRefreshToken string) (fosite.Client, *openid.DefaultSession, string, fosite.AccessRequester, bool) {
	client, err := h.Storage.GetClient(ctx, clientID)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH-CODE] Failed to get client %s: %v", clientID, err)
		writeTokenJSONError(w, http.StatusBadRequest, "invalid_client", "client not found")
		return nil, nil, "", nil, false
	}
	h.Log.Debugf("✅ [PROXY-AUTH-CODE] Found client: %s (public: %t)", client.GetID(), client.IsPublic())
	client = h.wrapClientForProxyMint(client, "PROXY-AUTH-CODE")
	proxySession := newProxyOIDCSession(clientID, nil)
	origNonceForRewrite := h.propagateAuthCodeNonce(r, proxySession)
	proxySession.Claims.Extra["upstream_tokens"] = upstreamTokens
	h.storeIssuerStateInSession(r, proxySession)

	accessRequest := fosite.NewAccessRequest(proxySession)
	accessRequest.RequestedScope = fosite.Arguments{"openid", "profile", "email"}
	accessRequest.GrantedScope = fosite.Arguments{"openid", "profile", "email"}
	if upstreamRefreshToken != "" {
		accessRequest.GrantedScope = append(accessRequest.GrantedScope, "offline_access")
	}
	accessRequest.RequestedAudience = fosite.Arguments{}
	accessRequest.GrantedAudience = fosite.Arguments{}
	accessRequest.Client = client
	accessRequest.GrantTypes = fosite.Arguments{"client_credentials"}
	h.Log.Debugf("🔍 [PROXY-AUTH-CODE] Manually created access request - Client: %s, GrantTypes: %v, GrantedScopes: %v",
		accessRequest.GetClient().GetID(), accessRequest.GetGrantTypes(), accessRequest.GetGrantedScopes())
	return client, proxySession, origNonceForRewrite, accessRequest, true
}

func (h *TokenHandler) propagateAuthCodeNonce(r *http.Request, proxySession *openid.DefaultSession) string {
	if h.AuthCodeToNonceMap == nil {
		return ""
	}
	code := r.FormValue("code")
	if code == "" {
		return ""
	}
	origNonce, ok := (*h.AuthCodeToNonceMap)[code]
	if !ok || origNonce == "" {
		return ""
	}
	proxySession.Claims.Extra["nonce"] = origNonce
	h.Log.Printf("🔄 [PROXY-AUTH-CODE] Propagating original nonce for code %s", code[:10]+"...")
	return origNonce
}

func (h *TokenHandler) mintProxyAuthCodeAccessResponse(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, upstreamRefreshToken, dpopJKT string) (fosite.AccessResponder, bool) {
	h.Log.Debugf("🔍 [PROXY-AUTH-CODE] About to call NewAccessResponse")
	accessResponse, err := h.OAuth2Provider.NewAccessResponse(ctx, accessRequest)
	h.Log.Debugf("🔍 [PROXY-AUTH-CODE] NewAccessResponse returned, err=%v", err)
	if err == nil {
		return accessResponse, true
	}
	h.Log.Errorf("❌ [PROXY-AUTH-CODE] Failed to create proxy access response: %v", err)
	return h.manualProxyAuthCodeAccessResponse(ctx, w, accessRequest, upstreamRefreshToken, dpopJKT)
}

func (h *TokenHandler) manualProxyAuthCodeAccessResponse(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, upstreamRefreshToken, dpopJKT string) (fosite.AccessResponder, bool) {
	h.Log.Infof("🔄 [PROXY-AUTH-CODE] Manually generating proxy tokens due to Fosite error")
	accessToken, err := utils.GenerateRandomString(32)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH-CODE] Failed to generate access token: %v", err)
		http.Error(w, "failed to generate access token", http.StatusInternalServerError)
		return nil, false
	}
	h.Log.Printf("✅ [PROXY-AUTH-CODE] Manually generated proxy access token: %s", accessToken)
	refreshToken, ok := h.manualProxyAuthCodeRefreshToken(ctx, w, accessRequest, accessToken, upstreamRefreshToken)
	if !ok {
		return nil, false
	}
	accessResponse := &fosite.AccessResponse{}
	accessResponse.SetAccessToken(accessToken)
	accessResponse.SetTokenType("Bearer")
	if dpopJKT != "" {
		handlers.ApplyDPoPToAccessResponse(accessResponse, dpopJKT)
	}
	if refreshToken != "" {
		accessResponse.SetExtra("refresh_token", refreshToken)
	}
	accessResponse.SetExtra("scope", strings.Join(accessRequest.GetGrantedScopes(), " "))
	accessResponse.SetExtra("expires_in", 3600)
	return accessResponse, true
}

func (h *TokenHandler) manualProxyAuthCodeRefreshToken(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, accessToken, upstreamRefreshToken string) (string, bool) {
	if upstreamRefreshToken == "" {
		return "", true
	}
	refreshToken, err := utils.GenerateRandomString(32)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH-CODE] Failed to generate refresh token: %v", err)
		http.Error(w, "failed to generate refresh token", http.StatusInternalServerError)
		return "", false
	}
	h.Log.Printf("✅ [PROXY-AUTH-CODE] Manually generated proxy refresh token: %s", refreshToken)
	refreshSignature := h.RefreshTokenStrategy.(interface {
		RefreshTokenSignature(context.Context, string) string
	}).RefreshTokenSignature(ctx, refreshToken)
	accessSignature := h.AccessTokenStrategy.(interface {
		AccessTokenSignature(context.Context, string) string
	}).AccessTokenSignature(ctx, accessToken)
	err = h.Storage.CreateRefreshTokenSession(ctx, refreshSignature, accessSignature, accessRequest)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH-CODE] Failed to store refresh token session: %v", err)
	} else {
		h.Log.Printf("✅ [PROXY-AUTH-CODE] Stored refresh token session")
	}
	return refreshToken, true
}

func (h *TokenHandler) issueProxyAuthCodeIDToken(ctx context.Context, w http.ResponseWriter, r *http.Request, accessRequest fosite.AccessRequester, accessResponse fosite.AccessResponder, accessToken, upstreamIDToken, origNonceForRewrite, upstreamAccessToken string) (string, bool) {
	idToken := ""
	if upstreamIDToken != "" {
		rewritten, err := h.rewriteUpstreamIDToken(ctx, upstreamIDToken, accessRequest, accessToken, r.FormValue("code"), origNonceForRewrite)
		if err != nil {
			h.Log.Errorf("❌ [PROXY-AUTH-CODE] Failed to rewrite upstream id_token: %v", err)
			http.Error(w, "failed to rewrite upstream id_token", http.StatusBadGateway)
			return "", false
		}
		idToken = rewritten
		h.Log.Printf("✅ [PROXY-AUTH-CODE] Reissued upstream ID token with local signer")
	} else if itStr, ok := accessResponseExtraString(accessResponse, "id_token"); ok {
		idToken = itStr
		h.Log.Printf("✅ [PROXY-AUTH-CODE] Generated proxy ID token")
	}
	return h.ensureOpenIDToken(ctx, w, "PROXY-AUTH-CODE", accessRequest, idToken, upstreamAccessToken)
}

func (h *TokenHandler) ensureOpenIDToken(ctx context.Context, w http.ResponseWriter, tag string, accessRequest fosite.AccessRequester, idToken, upstreamAccessToken string) (string, bool) {
	if !accessRequest.GetGrantedScopes().Has("openid") || idToken != "" {
		return idToken, true
	}
	if h.Configuration.Security.AllowSyntheticIDToken {
		synth, err := h.buildSyntheticIDToken(ctx, accessRequest, upstreamAccessToken)
		if err != nil {
			h.Log.Errorf("❌ [%s] Failed to build synthetic id_token: %v", tag, err)
			http.Error(w, "failed to build id_token", http.StatusBadGateway)
			return "", false
		}
		h.Log.Printf("ℹ️ [%s] Issued synthetic id_token because upstream omitted it", tag)
		return synth, true
	}
	h.Log.Errorf("❌ [%s] Upstream did not return id_token while openid was requested", tag)
	http.Error(w, "upstream did not return id_token", http.StatusBadGateway)
	return "", false
}

func (h *TokenHandler) ensureProxyAuthCodeRefreshToken(ctx context.Context, w http.ResponseWriter, accessRequest fosite.AccessRequester, accessResponse fosite.AccessResponder, accessToken, refreshToken string, issueRefreshToken bool) (string, bool) {
	if refreshToken != "" || !issueRefreshToken {
		return refreshToken, true
	}
	strategy := h.RefreshTokenStrategy.(oauth2.RefreshTokenStrategy)
	rt, _, err := strategy.GenerateRefreshToken(ctx, accessRequest)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH-CODE] Failed to generate refresh token: %v", err)
		http.Error(w, "failed to generate refresh token", http.StatusInternalServerError)
		return "", false
	}
	refreshToken = rt
	h.Log.Printf("✅ [PROXY-AUTH-CODE] Manually generated Fosite refresh token")
	h.storeProxyRefreshSessionIfPossible(ctx, accessRequest, accessToken, refreshToken, "PROXY-AUTH-CODE")
	accessResponse.SetExtra("refresh_token", refreshToken)
	return refreshToken, true
}

func (h *TokenHandler) storeProxyRefreshSessionIfPossible(ctx context.Context, accessRequest fosite.AccessRequester, accessToken, refreshToken, tag string) {
	refreshStrategy, ok := h.RefreshTokenStrategy.(interface {
		RefreshTokenSignature(context.Context, string) string
	})
	if !ok {
		if tag == "PROXY-DEVICE" || tag == "PROXY-REFRESH" {
			h.Log.Errorf("❌ [%s] RefreshTokenStrategy does not have Signature method", tag)
		}
		return
	}
	refreshSignature := refreshStrategy.RefreshTokenSignature(ctx, refreshToken)
	h.logRefreshSignatureDebug(tag, refreshSignature, refreshToken)
	accessStrategy, ok := h.AccessTokenStrategy.(interface {
		AccessTokenSignature(context.Context, string) string
	})
	if !ok {
		if tag == "PROXY-DEVICE" || tag == "PROXY-REFRESH" {
			h.Log.Errorf("❌ [%s] AccessTokenStrategy does not have Signature method", tag)
		}
		return
	}
	accessSignature := accessStrategy.AccessTokenSignature(ctx, accessToken)
	if tag == "PROXY-DEVICE" {
		h.Log.Debugf("🔍 [PROXY-DEVICE] Access token signature: %s", accessSignature)
	}
	err := h.Storage.CreateRefreshTokenSession(ctx, refreshSignature, accessSignature, accessRequest)
	if err != nil {
		h.Log.Errorf("❌ [%s] Failed to store refresh token session: %v", tag, err)
		return
	}
	h.logStoredRefreshSession(tag, refreshSignature)
}

func (h *TokenHandler) logRefreshSignatureDebug(tag, refreshSignature, refreshToken string) {
	if tag != "PROXY-DEVICE" {
		return
	}
	h.Log.Debugf("🔍 [PROXY-DEVICE] Storing refresh token with signature: %s", refreshSignature)
	h.Log.Debugf("🔍 [PROXY-DEVICE] Full refresh token being stored: %s", refreshToken)
}

func (h *TokenHandler) logStoredRefreshSession(tag, refreshSignature string) {
	switch tag {
	case "PROXY-DEVICE":
		h.Log.Printf("✅ [PROXY-DEVICE] Stored refresh token session for signature: %s", refreshSignature)
	case "PROXY-REFRESH":
		h.Log.Printf("✅ [PROXY-REFRESH] Stored refresh token session for signature: %s", refreshSignature[:20])
	default:
		h.Log.Printf("✅ [%s] Stored refresh token session", tag)
	}
}

func (h *TokenHandler) persistProxyAuthCodeMappings(clientID string, proxySession *openid.DefaultSession, upstreamTokens map[string]interface{}, accessToken, refreshToken string) {
	if h.AccessTokenToIssuerStateMap == nil {
		h.AccessTokenToIssuerStateMap = &map[string]string{}
	}
	mapping := map[string]interface{}{
		"client_id":       clientID,
		"upstream_tokens": upstreamTokens,
	}
	if proxySession.Claims != nil && proxySession.Claims.Extra != nil {
		if issuerState, ok := proxySession.Claims.Extra["issuer_state"].(string); ok {
			mapping["issuer_state"] = issuerState
			h.Log.Printf("✅ [PROXY-AUTH-CODE] Included issuer_state in mapping")
		}
	}
	mappingJSON, err := json.Marshal(mapping)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH-CODE] Failed to marshal token mapping: %v", err)
		return
	}
	(*h.AccessTokenToIssuerStateMap)[accessToken] = string(mappingJSON)
	h.Log.Printf("✅ [PROXY-AUTH-CODE] Stored proxy access token mapping: %s -> upstream tokens", accessToken[:20])
	if refreshToken != "" {
		(*h.AccessTokenToIssuerStateMap)[refreshToken] = string(mappingJSON)
		h.Log.Printf("✅ [PROXY-AUTH-CODE] Stored proxy refresh token mapping: %s -> upstream tokens", refreshToken[:20])
	}
}

func (h *TokenHandler) writeProxyAuthCodeResponse(w http.ResponseWriter, accessResponse fosite.AccessResponder, accessToken, refreshToken, idToken, dpopJKT string) {
	proxyResponse := map[string]interface{}{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   3600,
		"scope":        accessResponse.GetExtra("scope"),
	}
	if refreshToken != "" {
		proxyResponse["refresh_token"] = refreshToken
	}
	if idToken != "" {
		proxyResponse["id_token"] = idToken
	}
	handlers.ApplyDPoPToProxyJSON(proxyResponse, dpopJKT)
	h.setDPoPNonceResponseHeader(w, dpopJKT)
	h.writeProxyTokenJSON("PROXY-AUTH-CODE", w, proxyResponse)
}

func (h *TokenHandler) cleanupAuthCodeNonceMapping(r *http.Request) {
	if h.AuthCodeToNonceMap == nil {
		return
	}
	if code := r.FormValue("code"); code != "" {
		delete(*h.AuthCodeToNonceMap, code)
	}
}

func (h *TokenHandler) rewriteUpstreamIDToken(ctx context.Context, upstreamIDToken string, accessRequest fosite.AccessRequester, proxyAccessToken string, authCode string, origNonce string) (string, error) {
	if upstreamIDToken == "" {
		return "", nil
	}
	if h.Signer == nil || h.Signer.GetPrivateKey == nil {
		return "", fmt.Errorf("no signer configured to reissue id_token")
	}
	claims := gjwt.MapClaims{}
	parser := gjwt.NewParser()
	if _, _, err := parser.ParseUnverified(upstreamIDToken, claims); err != nil {
		return "", fmt.Errorf("failed to parse upstream id_token: %w", err)
	}
	applyRewrittenIDTokenCoreClaims(claims, accessRequest.GetClient().GetID(), h.Configuration.PublicBaseURL, h.Configuration.Security.TokenExpirySeconds)
	h.applyRewrittenIDTokenNonce(claims, accessRequest, origNonce)
	applyRewrittenIDTokenHashes(claims, proxyAccessToken, authCode)

	priv, err := h.Signer.GetPrivateKey(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to get private key for id_token: %w", err)
	}
	h.Log.Debugf("🔍 [REWRITE-ID-TOKEN] final nonce claim before signing: '%v'", claims["nonce"])
	// FAPI2-SP-FINAL §5.4: id_tokens must use PS256 / ES256 / EdDSA (not RS256).
	token := gjwt.NewWithClaims(gjwt.SigningMethodPS256, claims)
	signed, err := attachKIDAndSign(token, priv)
	if err != nil {
		return "", fmt.Errorf("failed to sign rewritten id_token: %w", err)
	}
	h.debugLogSignedIDTokenNonce(signed)
	return signed, nil
}

func applyRewrittenIDTokenCoreClaims(claims gjwt.MapClaims, clientID, issuer string, expirySeconds int) {
	claims["iss"] = issuer
	claims["azp"] = clientID
	rewriteIDTokenAudience(claims, clientID)
	now := time.Now().UTC()
	claims["iat"] = float64(now.Unix())
	rewriteIDTokenExpiry(claims, now, expirySeconds)
	rewriteIDTokenAuthTime(claims, now)
}

func rewriteIDTokenAudience(claims gjwt.MapClaims, clientID string) {
	switch claims["aud"].(type) {
	case string:
		claims["aud"] = clientID
	case []interface{}:
		claims["aud"] = []string{clientID}
	case []string:
		claims["aud"] = []string{clientID}
	default:
		claims["aud"] = clientID
	}
}

func rewriteIDTokenExpiry(claims gjwt.MapClaims, now time.Time, expirySeconds int) {
	if expirySeconds <= 0 {
		expirySeconds = 3600
	}
	desiredExpiry := now.Add(time.Duration(expirySeconds) * time.Second).Unix()
	upstreamExp := unixClaimValue(claims["exp"])
	if upstreamExp > 0 && upstreamExp < desiredExpiry {
		claims["exp"] = float64(upstreamExp)
		return
	}
	claims["exp"] = float64(desiredExpiry)
}

func unixClaimValue(val interface{}) int64 {
	switch v := val.(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case json.Number:
		if parsed, err := v.Int64(); err == nil {
			return parsed
		}
	}
	return 0
}

func rewriteIDTokenAuthTime(claims gjwt.MapClaims, now time.Time) {
	if _, ok := claims["auth_time"]; !ok {
		claims["auth_time"] = float64(now.Unix())
		return
	}
	switch claims["auth_time"].(type) {
	case float64, int64, json.Number:
	default:
		claims["auth_time"] = float64(now.Unix())
	}
}

func (h *TokenHandler) applyRewrittenIDTokenNonce(claims gjwt.MapClaims, accessRequest fosite.AccessRequester, origNonce string) {
	h.Log.Debugf("🔍 [REWRITE-ID-TOKEN] origNonce param: '%s'", origNonce)
	sessionNonce := sessionNonceFromRequester(accessRequest)
	h.Log.Debugf("🔍 [REWRITE-ID-TOKEN] session nonce: '%s'", sessionNonce)
	if origNonce != "" {
		claims["nonce"] = origNonce
		return
	}
	if sessionNonce != "" {
		claims["nonce"] = sessionNonce
		return
	}
	// No nonce was requested — do not leak the upstream/proxy nonce into the id_token.
	delete(claims, "nonce")
}

func applyRewrittenIDTokenHashes(claims gjwt.MapClaims, proxyAccessToken, authCode string) {
	if proxyAccessToken != "" {
		claims["at_hash"] = computeOIDCHash(proxyAccessToken)
	} else {
		delete(claims, "at_hash")
	}
	if authCode != "" {
		claims["c_hash"] = computeOIDCHash(authCode)
	} else {
		delete(claims, "c_hash")
	}
}

func attachKIDAndSign(token *gjwt.Token, priv interface{}) (string, error) {
	if kid, err := utils.ComputeKIDFromKey(priv); err == nil && kid != "" {
		token.Header["kid"] = kid
	}
	return token.SignedString(priv)
}

func (h *TokenHandler) debugLogSignedIDTokenNonce(signed string) {
	parsedClaims := gjwt.MapClaims{}
	p := gjwt.NewParser()
	if _, _, err := p.ParseUnverified(signed, parsedClaims); err == nil {
		h.Log.Debugf("🔍 [REWRITE-ID-TOKEN] nonce in signed token: '%v'", parsedClaims["nonce"])
		return
	} else {
		h.Log.Debugf("🔍 [REWRITE-ID-TOKEN] failed to parse signed token for debug: %v", err)
	}
}

func computeOIDCHash(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	half := sum[:len(sum)/2]
	return base64.RawURLEncoding.EncodeToString(half)
}

// buildSyntheticIDToken constructs and signs an ID token when upstream omitted it.
// It fetches user info from the upstream userinfo endpoint to anchor the subject.
func (h *TokenHandler) buildSyntheticIDToken(ctx context.Context, accessRequest fosite.AccessRequester, upstreamAccessToken string) (string, error) {
	ui, err := h.fetchUpstreamUserinfo(ctx, upstreamAccessToken)
	if err != nil {
		return "", err
	}
	sub, _ := ui["sub"].(string)
	if sub == "" {
		return "", fmt.Errorf("userinfo missing sub")
	}
	claims := syntheticIDTokenClaims(h.Configuration.PublicBaseURL, h.Configuration.Security.TokenExpirySeconds, accessRequest, ui, sub)
	if h.Signer == nil || h.Signer.GetPrivateKey == nil {
		return "", fmt.Errorf("no signer available to sign id_token with PS256")
	}
	priv, err := h.Signer.GetPrivateKey(context.Background())
	if err != nil {
		return "", fmt.Errorf("failed to get private key for signing id_token: %w", err)
	}
	token := gjwt.NewWithClaims(gjwt.SigningMethodPS256, claims)
	signed, err := attachKIDAndSign(token, priv)
	if err != nil {
		return "", fmt.Errorf("failed to sign synthetic id_token: %w", err)
	}
	return signed, nil
}

func (h *TokenHandler) fetchUpstreamUserinfo(ctx context.Context, upstreamAccessToken string) (map[string]interface{}, error) {
	if h.Configuration.UpstreamProvider.Metadata == nil {
		return nil, fmt.Errorf("no upstream metadata available for synthetic id_token")
	}
	userinfoEndpoint, _ := h.Configuration.UpstreamProvider.Metadata["userinfo_endpoint"].(string)
	if userinfoEndpoint == "" {
		return nil, fmt.Errorf("no upstream userinfo_endpoint available for synthetic id_token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userinfoEndpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create userinfo request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+upstreamAccessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("userinfo request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("userinfo request returned %d: %s", resp.StatusCode, string(body))
	}
	var ui map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&ui); err != nil {
		return nil, fmt.Errorf("failed to decode userinfo: %w", err)
	}
	return ui, nil
}

func syntheticIDTokenClaims(issuer string, expSeconds int, accessRequest fosite.AccessRequester, ui map[string]interface{}, sub string) gjwt.MapClaims {
	now := time.Now().UTC()
	if expSeconds <= 0 {
		expSeconds = 3600
	}
	claims := gjwt.MapClaims{
		"iss":       issuer,
		"sub":       sub,
		"aud":       accessRequest.GetClient().GetID(),
		"iat":       now.Unix(),
		"exp":       now.Add(time.Duration(expSeconds) * time.Second).Unix(),
		"auth_time": now.Unix(),
	}
	if nonce := sessionNonceFromRequester(accessRequest); nonce != "" {
		claims["nonce"] = nonce
	}
	if email, ok := ui["email"].(string); ok && email != "" {
		claims["email"] = email
	}
	if name, ok := ui["name"].(string); ok && name != "" {
		claims["name"] = name
	}
	return claims
}
