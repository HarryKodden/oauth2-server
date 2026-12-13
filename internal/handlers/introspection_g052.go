package handlers

import (
	"encoding/json"
	"net/http"
	"oauth2-server/internal/g052"
	"oauth2-server/pkg/config"
	"strings"
)

// tryG052ProxiedIntrospection handles AARC-G052 foreign JWT routing.
// Returns true if a response was written.
func (h *IntrospectionHandler) tryG052ProxiedIntrospection(w http.ResponseWriter, r *http.Request, token, tokenTypeHint string) bool {
	if token == "" || h.Config == nil {
		return false
	}

	iss, ok := g052.PeekIssuer(token)
	if !ok {
		// Opaque / non-JWT: optional fallback issuer
		if h.Config.G052 != nil && h.Config.G052.FallbackIssuerUnknownTokenIssuer != "" {
			if ri := h.Config.FindRemoteIssuer(h.Config.G052.FallbackIssuerUnknownTokenIssuer); ri != nil {
				h.Log.Infof("🔁 [G052] Unknown/non-JWT token — using fallback issuer %s", ri.IssuerURL)
				h.proxyToRemoteIssuer(w, r, ri, token, tokenTypeHint)
				return true
			}
		}
		h.writeInactiveIntrospection(w)
		return true
	}

	localIss := config.NormalizeIssuerURL(h.Config.PublicBaseURL)
	if config.NormalizeIssuerURL(iss) == localIss && localIss != "" {
		// Token claims to be ours but was not found locally — inactive
		h.Log.Debugf("🔍 [G052] JWT iss matches this AS but token not found locally")
		h.writeInactiveIntrospection(w)
		return true
	}

	ri := h.Config.FindRemoteIssuer(iss)
	if ri == nil && h.Config.G052 != nil && h.Config.G052.FallbackIssuerUnsupportedTokenIssuer != "" {
		ri = h.Config.FindRemoteIssuer(h.Config.G052.FallbackIssuerUnsupportedTokenIssuer)
		if ri != nil {
			h.Log.Infof("🔁 [G052] Unsupported iss %s — using fallback issuer %s", iss, ri.IssuerURL)
		}
	}
	if ri == nil {
		h.Log.Infof("🚫 [G052] Untrusted iss %s — active=false", iss)
		h.writeInactiveIntrospection(w)
		return true
	}

	h.Log.Infof("🔁 [G052] Proxying introspection for iss=%s to %s", iss, ri.IssuerURL)
	h.proxyToRemoteIssuer(w, r, ri, token, tokenTypeHint)
	return true
}

func (h *IntrospectionHandler) proxyToRemoteIssuer(w http.ResponseWriter, r *http.Request, ri *config.RemoteIssuerConfig, token, tokenTypeHint string) {
	proxy := &g052.Proxy{}
	out, err := proxy.IntrospectRemote(r.Context(), ri, token, tokenTypeHint)
	if err != nil {
		h.Log.Errorf("❌ [G052] Remote introspection failed: %v", err)
		// G052: treat remote failure as inactive for the RS (not 5xx), unless auth to remote fails hard —
		// still prefer inactive over leaking AS2 errors.
		h.writeInactiveIntrospection(w)
		return
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(out); err != nil {
		h.Log.Errorf("❌ [G052] Failed to encode response: %v", err)
	}
}

func (h *IntrospectionHandler) writeInactiveIntrospection(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"active": false})
}

func (h *IntrospectionHandler) localIssuer() string {
	if h.Config == nil {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(h.Config.PublicBaseURL), "/")
}

// buildLocalProxyIntrospectionResponse builds an RS-facing response for tokens issued by this AS
// in proxy mode. iss is always this AS (AARC-G052 / "we are the issuer").
func (h *IntrospectionHandler) buildLocalProxyIntrospectionResponse(mapping map[string]interface{}, presentedToken string) map[string]interface{} {
	response := map[string]interface{}{
		"active":          true,
		"token_type":      "bearer",
		"iss":             h.localIssuer(),
		"issued_by_proxy": true,
		"proxy_server":    "oauth2-server",
		"proxy_token":     presentedToken,
	}
	if cid, ok := mapping["client_id"]; ok {
		response["client_id"] = cid
	}
	if is, ok := mapping["issuer_state"]; ok && is != nil && is != "" {
		response["issuer_state"] = is
	}
	copyLocalProxyUpstreamTokenFields(response, mapping, h.parseJWTClaims)
	return response
}

func copyLocalProxyUpstreamTokenFields(response, mapping map[string]interface{}, parseClaims func(string) map[string]interface{}) {
	upstreamTokens, ok := mapping["upstream_tokens"].(map[string]interface{})
	if !ok {
		return
	}
	copyLocalProxyAccessTokenClaims(response, upstreamTokens, parseClaims)
	scope, ok := upstreamTokens["scope"].(string)
	if !ok || scope == "" {
		return
	}
	if _, hasScope := response["scope"]; !hasScope {
		response["scope"] = scope
	}
}

func copyLocalProxyAccessTokenClaims(response, upstreamTokens map[string]interface{}, parseClaims func(string) map[string]interface{}) {
	accessToken, ok := upstreamTokens["access_token"].(string)
	if !ok || accessToken == "" {
		return
	}
	claims := parseClaims(accessToken)
	if claims == nil {
		return
	}
	if sub, ok := claims["sub"].(string); ok {
		response["sub"] = sub
	}
	if scope, ok := claims["scope"].(string); ok {
		response["scope"] = scope
	}
	if exp, ok := claims["exp"].(float64); ok {
		response["exp"] = int64(exp)
	}
	if iat, ok := claims["iat"].(float64); ok {
		response["iat"] = int64(iat)
	}
	if aud, ok := claims["aud"]; ok {
		response["aud"] = aud
	}
}

func (h *IntrospectionHandler) forceLocalIssuer(response map[string]interface{}) {
	if response == nil {
		return
	}
	if active, ok := response["active"].(bool); ok && active {
		if iss := h.localIssuer(); iss != "" {
			response["iss"] = iss
		}
	}
}
