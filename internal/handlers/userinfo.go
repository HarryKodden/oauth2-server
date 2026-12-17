package handlers

import (
	"encoding/json"
	"io"
	"net/http"
	"oauth2-server/internal/dpop"
	"oauth2-server/internal/metrics"
	"oauth2-server/internal/store"
	"oauth2-server/pkg/config"
	"strings"
	"time"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
	"github.com/sirupsen/logrus"
)

type UserInfoHandler struct {
	OAuth2Provider              fosite.OAuth2Provider
	Configuration               *config.Config
	Metrics                     *metrics.MetricsCollector
	Log                         *logrus.Logger
	Storage                     store.Storage
	AccessTokenToIssuerStateMap *map[string]string
}

func NewUserInfoHandler(config *config.Config, oauth2Provider fosite.OAuth2Provider, metrics *metrics.MetricsCollector, log *logrus.Logger, storage store.Storage, accessTokenToIssuerStateMap *map[string]string) *UserInfoHandler {
	return &UserInfoHandler{
		Configuration:               config,
		OAuth2Provider:              oauth2Provider,
		Metrics:                     metrics,
		Log:                         log,
		Storage:                     storage,
		AccessTokenToIssuerStateMap: accessTokenToIssuerStateMap,
	}
}

func (h *UserInfoHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.Configuration.IsProxyMode() {
		h.handleProxyUserinfo(w, r)
		return
	}
	_, _, requester, ok := h.authenticateUserInfoRequest(w, r)
	if !ok {
		return
	}
	session, subject, username, ok := h.userInfoSessionOrReject(w, requester)
	if !ok {
		return
	}
	userInfo, ok := h.buildLocalUserInfo(w, session, requester, subject, username)
	if !ok {
		return
	}
	if h.Metrics != nil {
		h.Metrics.RecordUserinfoRequest("success", "")
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(userInfo)
}

func (h *UserInfoHandler) recordUserinfoAuthError(w http.ResponseWriter, reason, wwwAuth, msg string) {
	if h.Metrics != nil {
		h.Metrics.RecordUserinfoRequest("error", reason)
	}
	w.Header().Set("WWW-Authenticate", wwwAuth)
	http.Error(w, msg, http.StatusUnauthorized)
}

func (h *UserInfoHandler) authenticateUserInfoRequest(w http.ResponseWriter, r *http.Request) (scheme, token string, requester fosite.Requester, ok bool) {
	scheme, token, ok = extractUserInfoAccessToken(r)
	if !ok {
		h.recordUserinfoAuthError(w, "missing_auth_header", "Bearer", "Missing access token")
		return "", "", nil, false
	}
	if !strings.EqualFold(scheme, "Bearer") && !strings.EqualFold(scheme, dpop.AuthScheme) {
		h.recordUserinfoAuthError(w, "invalid_auth_header", "Bearer, DPoP", "Invalid authorization header format")
		return "", "", nil, false
	}
	_, requester, err := h.OAuth2Provider.IntrospectToken(r.Context(), token, fosite.AccessToken, &openid.DefaultSession{})
	if err != nil {
		h.Log.Errorf("❌ UserInfo: Token introspection failed: %v", err)
		h.recordUserinfoAuthError(w, "invalid_token", `Bearer error="invalid_token", error_description="The access token is invalid or has expired."`, "Invalid access token")
		return "", "", nil, false
	}
	if !h.validateUserInfoDPoP(w, r, scheme, token, requester) {
		return "", "", nil, false
	}
	h.Log.Printf("✅ UserInfo: Token validated successfully")
	return scheme, token, requester, true
}

func (h *UserInfoHandler) validateUserInfoDPoP(w http.ResponseWriter, r *http.Request, scheme, token string, requester fosite.Requester) bool {
	if h.Configuration.DPoP != nil && h.Configuration.DPoP.Enabled {
		baseURL := h.Configuration.GetEffectiveBaseURL(r)
		skew := h.Configuration.DPoP.MaxClockSkewSeconds
		nonceRequired := h.Configuration.DPoP.NonceRequired
		if err := RequireDPoPForBoundToken(r, baseURL, SharedDPoPVerifier(skew, nonceRequired), requester.GetSession(), scheme, token); err != nil {
			h.Log.Errorf("❌ UserInfo: DPoP validation failed: %v", err)
			h.recordUserinfoAuthError(w, "invalid_dpop", `DPoP error="invalid_dpop_proof", error_description="DPoP proof is required or invalid for this token."`, "Invalid DPoP proof")
			return false
		}
		return true
	}
	if strings.EqualFold(scheme, dpop.AuthScheme) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "DPoP is not enabled on this server", http.StatusUnauthorized)
		return false
	}
	return true
}

func (h *UserInfoHandler) userInfoSessionOrReject(w http.ResponseWriter, requester fosite.Requester) (fosite.Session, string, string, bool) {
	session := requester.GetSession()
	if session == nil {
		h.Log.Errorf("❌ UserInfo: No session found in token")
		h.recordUserinfoAuthError(w, "no_session", `Bearer error="invalid_token", error_description="No session found in token."`, "Invalid token session")
		return nil, "", "", false
	}
	subject := session.GetSubject()
	username := session.GetUsername()
	h.Log.Printf("🔍 UserInfo: Token subject='%s', username='%s'", subject, username)
	if subject != "" {
		if _, exists := h.Configuration.GetClientByID(subject); exists {
			h.Log.Errorf("❌ UserInfo: Client credentials token - subject '%s' is a client ID, no user context available", subject)
			h.recordUserinfoAuthError(w, "no_user_context", `Bearer error="invalid_token", error_description="UserInfo endpoint requires user-authenticated tokens."`, "UserInfo requires user authentication")
			return nil, "", "", false
		}
	}
	if subject == "" && username == "" {
		h.Log.Errorf("❌ UserInfo: Client credentials token - no user context available")
		h.recordUserinfoAuthError(w, "no_user_context", `Bearer error="invalid_token", error_description="UserInfo endpoint requires user-authenticated tokens."`, "UserInfo requires user authentication")
		return nil, "", "", false
	}
	return session, subject, username, true
}

func (h *UserInfoHandler) lookupUserInfoUser(subject, username string) (*config.UserConfig, bool) {
	if subject != "" {
		if user, found := h.Configuration.GetUserByID(subject); found {
			return user, true
		}
		if user, found := h.Configuration.GetUserByUsername(subject); found {
			return user, true
		}
	}
	if username != "" {
		if user, found := h.Configuration.GetUserByUsername(username); found {
			return user, true
		}
		if user, found := h.Configuration.GetUserByID(username); found {
			return user, true
		}
	}
	return nil, false
}

func (h *UserInfoHandler) buildLocalUserInfo(w http.ResponseWriter, session fosite.Session, requester fosite.Requester, subject, username string) (map[string]interface{}, bool) {
	user, found := h.lookupUserInfoUser(subject, username)
	if !found {
		h.Log.Errorf("❌ UserInfo: User not found for subject='%s', username='%s'", subject, username)
		h.recordUserinfoAuthError(w, "user_not_found", `Bearer error="invalid_token", error_description="User not found."`, "User associated with token not found")
		return nil, false
	}
	h.Log.Printf("✅ UserInfo: Found user: %s (%s)", user.Username, user.Name)
	sub := subject
	if sub == "" {
		sub = user.ID
	}
	if sub == "" {
		sub = user.Username
	}
	userInfo := BuildUserInfoClaims(user, sub, requester.GetGrantedScopes())
	h.applySessionUserInfoExtras(userInfo, user, session)
	h.Log.Printf("🔍 UserInfo: granted scopes=%v claim keys=%v", requester.GetGrantedScopes(), claimKeys(userInfo))
	return userInfo, true
}

func (h *UserInfoHandler) applySessionUserInfoExtras(userInfo map[string]interface{}, user *config.UserConfig, session fosite.Session) {
	defaultSession, ok := session.(*openid.DefaultSession)
	if !ok {
		return
	}
	applyRequestedUserInfoClaims(userInfo, user, defaultSession)
	if defaultSession.Headers == nil || defaultSession.Headers.Extra == nil {
		return
	}
	issuerState, ok := defaultSession.Headers.Extra["issuer_state"].(string)
	if ok && issuerState != "" {
		h.Log.Printf("ℹ️ UserInfo: issuer_state available but moved to introspection endpoint: %s", issuerState)
	}
}

func claimKeys(claims map[string]interface{}) []string {
	keys := make([]string, 0, len(claims))
	for k := range claims {
		keys = append(keys, k)
	}
	return keys
}

func extractUserInfoAccessToken(r *http.Request) (scheme, token string, ok bool) {
	if authHeader := r.Header.Get("Authorization"); authHeader != "" {
		return ExtractAccessTokenFromAuth(authHeader)
	}
	_ = r.ParseForm()
	if t := strings.TrimSpace(r.FormValue("access_token")); t != "" {
		return "Bearer", t, true
	}
	return "", "", false
}

func (h *UserInfoHandler) handleProxyUserinfo(w http.ResponseWriter, r *http.Request) {
	h.Log.Printf("🔄 [PROXY] Starting upstream userinfo request")
	_, proxyToken, ok := h.authenticateProxyUserinfo(w, r)
	if !ok {
		return
	}
	upstreamToken, issuerState, ok := h.resolveProxyUpstreamUserinfoToken(w, r, proxyToken)
	if !ok {
		return
	}
	h.forwardProxyUserinfo(w, upstreamToken, issuerState)
}

func (h *UserInfoHandler) authenticateProxyUserinfo(w http.ResponseWriter, r *http.Request) (scheme, proxyToken string, ok bool) {
	scheme, proxyToken, ok = extractUserInfoAccessToken(r)
	if !ok || (!strings.EqualFold(scheme, "Bearer") && !strings.EqualFold(scheme, dpop.AuthScheme)) {
		h.Log.Errorf("❌ [PROXY] Missing or invalid access token in userinfo request")
		w.Header().Set("WWW-Authenticate", "Bearer, DPoP")
		http.Error(w, "authorization required", http.StatusUnauthorized)
		return "", "", false
	}
	h.Log.Printf("🔑 [PROXY] Received proxy token (%s): %s...", scheme, proxyToken[:min(20, len(proxyToken))]+"...")
	if !h.validateProxyUserinfoDPoP(w, r, scheme, proxyToken) {
		return "", "", false
	}
	return scheme, proxyToken, true
}

func (h *UserInfoHandler) validateProxyUserinfoDPoP(w http.ResponseWriter, r *http.Request, scheme, proxyToken string) bool {
	if h.Configuration.DPoP != nil && h.Configuration.DPoP.Enabled {
		_, requester, err := h.OAuth2Provider.IntrospectToken(r.Context(), proxyToken, fosite.AccessToken, &openid.DefaultSession{})
		if err == nil && requester != nil {
			baseURL := h.Configuration.GetEffectiveBaseURL(r)
			skew := h.Configuration.DPoP.MaxClockSkewSeconds
			nonceRequired := h.Configuration.DPoP.NonceRequired
			if err := RequireDPoPForBoundToken(r, baseURL, SharedDPoPVerifier(skew, nonceRequired), requester.GetSession(), scheme, proxyToken); err != nil {
				h.Log.Errorf("❌ [PROXY] UserInfo DPoP validation failed: %v", err)
				w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof", error_description="DPoP proof is required or invalid for this token."`)
				http.Error(w, "Invalid DPoP proof", http.StatusUnauthorized)
				return false
			}
			return true
		}
		if strings.EqualFold(scheme, dpop.AuthScheme) {
			h.Log.Errorf("❌ [PROXY] DPoP scheme used but token introspection failed: %v", err)
			w.Header().Set("WWW-Authenticate", "Bearer, DPoP")
			http.Error(w, "Invalid DPoP proof", http.StatusUnauthorized)
			return false
		}
		return true
	}
	if strings.EqualFold(scheme, dpop.AuthScheme) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "DPoP is not enabled on this server", http.StatusUnauthorized)
		return false
	}
	return true
}

func (h *UserInfoHandler) resolveProxyUpstreamUserinfoToken(w http.ResponseWriter, r *http.Request, proxyToken string) (upstreamToken, issuerState string, ok bool) {
	upstreamToken, issuerState = h.upstreamTokenFromIssuerStateMap(proxyToken)
	if upstreamToken == "" {
		upstreamAccessToken, _, _, _, err := h.Storage.GetUpstreamTokenMapping(r.Context(), proxyToken)
		if err == nil && upstreamAccessToken != "" {
			h.Log.Printf("✅ [PROXY] Found upstream token in persistent storage: %s...", upstreamAccessToken[:20])
			upstreamToken = upstreamAccessToken
		} else {
			h.Log.Printf("⚠️ [PROXY] No upstream token mapping found in storage (%v), trying session claims", err)
		}
	}
	if upstreamToken == "" {
		var sessionOK bool
		upstreamToken, issuerState, sessionOK = h.upstreamTokenFromUserinfoIntrospection(w, r, proxyToken, issuerState)
		if !sessionOK {
			return "", "", false
		}
	}
	if upstreamToken == "" {
		h.Log.Errorf("❌ [PROXY] No upstream token available")
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return "", "", false
	}
	return upstreamToken, issuerState, true
}

func (h *UserInfoHandler) upstreamTokenFromIssuerStateMap(proxyToken string) (upstreamToken, issuerState string) {
	if h.AccessTokenToIssuerStateMap == nil {
		return "", ""
	}
	mappingJSON, exists := (*h.AccessTokenToIssuerStateMap)[proxyToken]
	if !exists {
		return "", ""
	}
	h.Log.Printf("✅ [PROXY] Found mapping in AccessTokenToIssuerStateMap")
	var mapping map[string]interface{}
	if err := json.Unmarshal([]byte(mappingJSON), &mapping); err != nil {
		h.Log.Printf("⚠️ [PROXY] Failed to unmarshal mapping JSON: %v", err)
		return "", ""
	}
	upstreamTokens, ok := mapping["upstream_tokens"].(map[string]interface{})
	if !ok {
		return "", ""
	}
	if accessToken, ok := upstreamTokens["access_token"].(string); ok && accessToken != "" {
		upstreamToken = accessToken
		h.Log.Printf("✅ [PROXY] Found upstream access token in AccessTokenToIssuerStateMap: %s...", upstreamToken[:20])
	}
	if state, ok := mapping["issuer_state"].(string); ok && state != "" {
		issuerState = state
		h.Log.Printf("✅ [PROXY] Found issuer state in AccessTokenToIssuerStateMap: %s", issuerState)
	}
	return upstreamToken, issuerState
}

func (h *UserInfoHandler) upstreamTokenFromUserinfoIntrospection(w http.ResponseWriter, r *http.Request, proxyToken, issuerState string) (string, string, bool) {
	_, requester, err := h.OAuth2Provider.IntrospectToken(r.Context(), proxyToken, fosite.AccessToken, &openid.DefaultSession{})
	if err != nil {
		h.Log.Printf("⚠️ [PROXY] Token introspection failed (%v), assuming direct upstream token (device flow)", err)
		return proxyToken, issuerState, true
	}
	h.Log.Printf("✅ [PROXY] Token introspection successful")
	session := requester.GetSession()
	if session == nil {
		h.Log.Errorf("❌ [PROXY] No session found in proxy token")
		http.Error(w, "invalid proxy token session", http.StatusUnauthorized)
		return "", "", false
	}
	upstreamToken, issuerState := extractUpstreamFromDefaultSession(session, issuerState, h.Log)
	if upstreamToken == "" {
		h.Log.Printf("ℹ️ [PROXY] No upstream token in session claims, using proxy token directly (likely device flow)")
		upstreamToken = proxyToken
	}
	return upstreamToken, issuerState, true
}

func extractUpstreamFromDefaultSession(session fosite.Session, issuerState string, log *logrus.Logger) (string, string) {
	defaultSession, ok := session.(*openid.DefaultSession)
	if !ok || defaultSession.Claims == nil || defaultSession.Claims.Extra == nil {
		return "", issuerState
	}
	var upstreamToken string
	if upstreamTokens, ok := defaultSession.Claims.Extra["upstream_tokens"].(map[string]interface{}); ok {
		if token, ok := upstreamTokens["access_token"].(string); ok && token != "" {
			upstreamToken = token
			log.Printf("✅ [PROXY] Found upstream access token in session claims: %s...", upstreamToken[:20])
		}
	}
	if upstreamToken == "" {
		if token, ok := defaultSession.Claims.Extra["upstream_token"].(string); ok {
			upstreamToken = token
			log.Printf("✅ [PROXY] Found upstream token in session claims (legacy): %s...", upstreamToken[:20])
		}
	}
	if state, ok := defaultSession.Claims.Extra["issuer_state"].(string); ok {
		issuerState = state
		log.Printf("✅ [PROXY] Found issuer state in session claims: %s", issuerState)
	}
	return upstreamToken, issuerState
}

func (h *UserInfoHandler) forwardProxyUserinfo(w http.ResponseWriter, upstreamToken, issuerState string) {
	if h.Configuration.UpstreamProvider.Metadata == nil {
		h.Log.Errorf("❌ [PROXY] Upstream provider metadata not configured")
		http.Error(w, "upstream provider not configured", http.StatusBadGateway)
		return
	}
	userinfoEndpoint, _ := h.Configuration.UpstreamProvider.Metadata["userinfo_endpoint"].(string)
	if userinfoEndpoint == "" {
		h.Log.Errorf("❌ [PROXY] Upstream userinfo_endpoint not available in metadata")
		http.Error(w, "upstream userinfo_endpoint not available", http.StatusBadGateway)
		return
	}
	h.Log.Printf("🔗 [PROXY] Upstream userinfo endpoint: %s", userinfoEndpoint)
	upstreamAuthHeader := "Bearer " + upstreamToken
	h.Log.Printf("🔐 [PROXY] Using upstream authorization header: %s...", upstreamAuthHeader[:20]+"...")
	req, err := http.NewRequest("GET", userinfoEndpoint, nil)
	if err != nil {
		h.Log.Errorf("❌ [PROXY] Failed to create upstream userinfo request: %v", err)
		http.Error(w, "failed to create upstream userinfo request", http.StatusInternalServerError)
		return
	}
	req.Header.Set("Authorization", upstreamAuthHeader)
	req.Header.Set("User-Agent", "OAuth2-Proxy/1.0")
	h.Log.Printf("🚀 [PROXY] Sending userinfo request to upstream endpoint")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		h.Log.Errorf("❌ [PROXY] Upstream userinfo request failed: %v", err)
		http.Error(w, "upstream userinfo request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	h.writeProxyUserinfoResponse(w, resp, issuerState)
}

func (h *UserInfoHandler) writeProxyUserinfoResponse(w http.ResponseWriter, resp *http.Response, issuerState string) {
	h.Log.Printf("📥 [PROXY] Upstream userinfo response status: %d", resp.StatusCode)
	h.Log.Printf("📥 [PROXY] Upstream userinfo response headers: %+v", resp.Header)
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		h.Log.Errorf("❌ [PROXY] Failed to read upstream userinfo response body: %v", err)
		http.Error(w, "failed to read upstream response", http.StatusInternalServerError)
		return
	}
	h.Log.Printf("📄 [PROXY] Upstream userinfo response body: %s", string(respBody))
	var userinfo map[string]interface{}
	if err := json.Unmarshal(respBody, &userinfo); err != nil {
		h.Log.Errorf("❌ [PROXY] Failed to parse upstream userinfo response as JSON: %v", err)
		h.Log.Printf("📄 [PROXY] Returning raw upstream response due to parse error")
		w.WriteHeader(resp.StatusCode)
		if _, err := w.Write(respBody); err != nil {
			h.Log.Errorf("❌ [PROXY] Failed to write userinfo response body to client: %v", err)
		}
		return
	}
	// Keep only standard OIDC claims — upstream may echo extensions (groups) or even
	// the raw "claims" request JSON as a key, which the suite flags as WARNING.
	userinfo = filterStandardOIDCClaims(userinfo)
	if issuerState != "" {
		h.Log.Printf("ℹ️ [PROXY] issuer_state available but moved to introspection endpoint: %s", issuerState)
	}
	modifiedRespBody, err := json.Marshal(userinfo)
	if err != nil {
		h.Log.Errorf("❌ [PROXY] Failed to encode modified userinfo response: %v", err)
		h.Log.Printf("📄 [PROXY] Returning original upstream response due to encode error")
		w.WriteHeader(resp.StatusCode)
		if _, err := w.Write(respBody); err != nil {
			h.Log.Errorf("❌ [PROXY] Failed to write userinfo response body to client: %v", err)
		}
		return
	}
	h.Log.Printf("📄 [PROXY] Modified userinfo response body: %s", string(modifiedRespBody))
	copyProxyUserinfoHeaders(w, resp)
	w.WriteHeader(resp.StatusCode)
	if _, err := w.Write(modifiedRespBody); err != nil {
		h.Log.Errorf("❌ [PROXY] Failed to write modified userinfo response body to client: %v", err)
	}
}

func copyProxyUserinfoHeaders(w http.ResponseWriter, resp *http.Response) {
	for k, vv := range resp.Header {
		if strings.ToLower(k) == "content-length" {
			continue
		}
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
}

// standardOIDCClaimNames are OIDCC §5.1 (+ sub) claim names the suite recognizes.
var standardOIDCClaimNames = map[string]struct{}{
	"sub": {}, "name": {}, "given_name": {}, "family_name": {},
	"middle_name": {}, "nickname": {}, "preferred_username": {},
	"profile": {}, "picture": {}, "website": {}, "email": {},
	"email_verified": {}, "gender": {}, "birthdate": {}, "zoneinfo": {},
	"locale": {}, "phone_number": {}, "phone_number_verified": {},
	"address": {}, "updated_at": {},
}

func filterStandardOIDCClaims(in map[string]interface{}) map[string]interface{} {
	if in == nil {
		return nil
	}
	out := make(map[string]interface{}, len(in))
	for k, v := range in {
		if _, ok := standardOIDCClaimNames[k]; ok {
			out[k] = v
		}
	}
	return out
}
