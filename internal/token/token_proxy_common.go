package token

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"oauth2-server/internal/auth"
	"strings"
	"time"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
	"github.com/ory/fosite/token/jwt"
)

func (h *TokenHandler) upstreamProviderCredentials() (upstreamURL, clientID, clientSecret string) {
	return h.Configuration.UpstreamProvider.ProviderURL,
		h.Configuration.UpstreamProvider.ClientID,
		h.Configuration.UpstreamProvider.ClientSecret
}

func (h *TokenHandler) rejectIncompleteUpstream(tag string, w http.ResponseWriter, upstreamURL, clientID, clientSecret string) bool {
	if upstreamURL == "" || clientID == "" || clientSecret == "" {
		h.Log.Errorf("❌ [%s] Upstream configuration incomplete", tag)
		writeTokenJSONError(w, http.StatusInternalServerError, "server_error", "upstream configuration incomplete")
		return false
	}
	return true
}

func writeTokenJSONError(w http.ResponseWriter, status int, errCode, description string) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": description,
	})
}

func (h *TokenHandler) resolveUpstreamTokenURL(upstreamURL, tag string, logResolve bool) string {
	var tokenURL string
	if h.Configuration.UpstreamProvider.Metadata != nil {
		if tokenEndpoint, ok := h.Configuration.UpstreamProvider.Metadata["token_endpoint"].(string); ok && tokenEndpoint != "" {
			tokenURL = tokenEndpoint
			if logResolve {
				h.Log.Debugf("🔍 [%s] Using token_endpoint from discovery: %s", tag, tokenURL)
			}
		}
	}
	if tokenURL == "" {
		tokenURL = strings.TrimSuffix(upstreamURL, "/") + "/token"
		if logResolve {
			h.Log.Debugf("🔍 [%s] Using constructed token URL: %s", tag, tokenURL)
		}
	}
	return tokenURL
}

func cloneURLValues(in url.Values) url.Values {
	out := make(url.Values)
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func (h *TokenHandler) doUpstreamFormPOST(
	w http.ResponseWriter,
	tokenURL string,
	form url.Values,
	basicUser, basicPass string,
	tag string,
	createLog, createHTTP, doLog, doHTTP, readLog, readHTTP string,
) (*http.Response, []byte, bool) {
	formData := form.Encode()
	req, err := http.NewRequest("POST", tokenURL, strings.NewReader(formData))
	if err != nil {
		h.Log.Errorf("❌ [%s] %s: %v", tag, createLog, err)
		http.Error(w, createHTTP, http.StatusInternalServerError)
		return nil, nil, false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicUser != "" && basicPass != "" {
		req.SetBasicAuth(basicUser, basicPass)
		h.Log.Debugf("🔐 [%s] Added basic auth for upstream client: %s", tag, basicUser)
	}
	httpClient := &http.Client{Timeout: 30 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		h.Log.Errorf("❌ [%s] %s: %v", tag, doLog, err)
		http.Error(w, doHTTP, http.StatusBadGateway)
		return nil, nil, false
	}
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		resp.Body.Close()
		h.Log.Errorf("❌ [%s] %s: %v", tag, readLog, err)
		http.Error(w, readHTTP, http.StatusInternalServerError)
		return nil, nil, false
	}
	return resp, respBody, true
}

func (h *TokenHandler) wrapClientForProxyMint(client fosite.Client, tag string) fosite.Client {
	hasClientCredentials := false
	for _, gt := range client.GetGrantTypes() {
		if gt == "client_credentials" {
			hasClientCredentials = true
			break
		}
	}
	if !hasClientCredentials {
		client = &auth.GrantTypeWrapper{
			Client:          client,
			ExtraGrantTypes: []string{"client_credentials"},
		}
		h.Log.Debugf("🔄 [%s] Wrapped client with client_credentials grant type", tag)
	}
	if client.IsPublic() {
		client = &auth.PublicClientWrapper{
			Client: client,
		}
		h.Log.Debugf("🔄 [%s] Wrapped public client to appear confidential", tag)
	}
	return client
}

func newProxyOIDCSession(clientID string, upstreamTokens map[string]interface{}) *openid.DefaultSession {
	proxySession := &openid.DefaultSession{}
	if proxySession.Claims == nil {
		proxySession.Claims = &jwt.IDTokenClaims{}
	}
	if proxySession.Claims.Extra == nil {
		proxySession.Claims.Extra = make(map[string]interface{})
	}
	if upstreamTokens != nil {
		proxySession.Claims.Extra["upstream_tokens"] = upstreamTokens
	}
	proxySession.Subject = clientID
	proxySession.Username = clientID
	return proxySession
}

func accessResponseExtraString(accessResponse fosite.AccessResponder, key string) (string, bool) {
	val := accessResponse.GetExtra(key)
	if val == nil {
		return "", false
	}
	s, ok := val.(string)
	return s, ok
}

func copyHeadersSkipContentLength(w http.ResponseWriter, header http.Header) {
	for k, vv := range header {
		if strings.ToLower(k) == "content-length" {
			continue
		}
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
}

func (h *TokenHandler) writeUpstreamErrorResponse(tag string, w http.ResponseWriter, resp *http.Response, respBody []byte) {
	h.Log.Debugf("ℹ️ [%s] Returning upstream error response directly", tag)
	copyHeadersSkipContentLength(w, resp.Header)
	w.WriteHeader(resp.StatusCode)
	if _, err := w.Write(respBody); err != nil {
		h.Log.Errorf("❌ [%s] Failed to write response body to client: %v", tag, err)
	}
}

func (h *TokenHandler) writeProxyTokenJSON(tag string, w http.ResponseWriter, payload map[string]interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		h.Log.Errorf("❌ [%s] Failed to encode proxy response: %v", tag, err)
	}
}

func tokenSignaturePart(token string) string {
	lastDot := strings.LastIndex(token, ".")
	if lastDot != -1 && lastDot+1 < len(token) {
		return token[lastDot+1:]
	}
	return ""
}

func sessionNonceFromRequester(accessRequest fosite.AccessRequester) string {
	sess, ok := accessRequest.GetSession().(*openid.DefaultSession)
	if !ok || sess == nil || sess.Claims == nil || sess.Claims.Extra == nil {
		return ""
	}
	nonce, ok := sess.Claims.Extra["nonce"].(string)
	if !ok || nonce == "" {
		return ""
	}
	return nonce
}

func int64FromAny(v interface{}) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	default:
		return 0
	}
}
