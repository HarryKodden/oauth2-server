package handlers

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"oauth2-server/internal/metrics"
	"oauth2-server/internal/store"
	"oauth2-server/internal/store/types"
	"oauth2-server/internal/utils"
	"oauth2-server/pkg/config"
	"path/filepath"
	"strings"
	"time"

	"github.com/ory/fosite"
	"github.com/sirupsen/logrus"
)

// AuthorizeHandler manages OAuth2 authorization requests
type AuthorizeHandler struct {
	OAuth2Provider     fosite.OAuth2Provider
	Configuration      *config.Config
	Log                *logrus.Logger
	Metrics            *metrics.MetricsCollector
	Storage            store.Storage
	UpstreamSessionMap *map[string]UpstreamSessionData
	ClientAuth         fosite.ClientAuthenticationStrategy
	browserLogins      *browserLoginStore
}

// NewAuthorizeHandler creates a new authorization handler
func NewAuthorizeHandler(oauth2Provider fosite.OAuth2Provider, configuration *config.Config, log *logrus.Logger, metricsCollector *metrics.MetricsCollector, storage store.Storage, upstreamSessionMap *map[string]UpstreamSessionData, clientAuth fosite.ClientAuthenticationStrategy) *AuthorizeHandler {
	return &AuthorizeHandler{
		OAuth2Provider:     oauth2Provider,
		Configuration:      configuration,
		Log:                log,
		Metrics:            metricsCollector,
		Storage:            storage,
		UpstreamSessionMap: upstreamSessionMap,
		ClientAuth:         clientAuth,
		browserLogins:      newBrowserLoginStore(),
	}
}

// ServeHTTP handles authorization requests following fosite-example patterns
func (h *AuthorizeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.Log.Printf("🚀 [AUTH-HANDLER] Authorization request received: %s %s", r.Method, r.URL.String())

	if r.Method == http.MethodPost && h.isPushedAuthorizeRequest(r) {
		h.Log.Printf("🚀 [PUSHED-AUTHORIZE-REQUEST-HANDLER] Pushed Authorization Request detected on /authorize")
		h.handlePushedAuthorizeRequest(w, r)
		return
	}
	if r.Method == http.MethodPost {
		h.Log.Printf("🔐 [AUTH-HANDLER] Login form submission detected, proceeding with authorization")
	}

	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		h.Log.Errorf("❌ [AUTH-HANDLER] Invalid method: %s", r.Method)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !h.enforcePushedAuthorizationRequired(w, r) {
		return
	}

	h.Log.Printf("🔍 IsProxyMode: %t, ProviderURL: %s", h.Configuration.IsProxyMode(), h.Configuration.UpstreamProvider.ProviderURL)
	if h.Configuration.IsProxyMode() {
		h.Log.Printf("🔄 [AUTH-HANDLER] Proxy mode detected, calling handleProxyAuthorize")
		h.handleProxyAuthorize(w, r)
		return
	}

	h.Log.Printf("🏠 [AUTH-HANDLER] Local mode, proceeding with regular authorization")
	h.serveLocalAuthorize(w, r)
}

// enforcePushedAuthorizationRequired rejects front-channel authorize requests that
// omit request_uri when require_pushed_authorization_requests is advertised.
// Login/consent form continuations (username/password/consent) are allowed through.
func (h *AuthorizeHandler) enforcePushedAuthorizationRequired(w http.ResponseWriter, r *http.Request) bool {
	_ = r.ParseForm()
	if r.Form.Get("request_uri") != "" {
		return true
	}
	if r.Form.Get("username") != "" || r.Form.Get("password") != "" ||
		r.Form.Get("consent") != "" || r.Form.Get("action") != "" {
		return true
	}
	clientID := r.Form.Get("client_id")
	if clientID == "" {
		return true // not an OAuth authorize request
	}

	h.Log.Warnf("⚠️ [AUTH-HANDLER] Rejecting authorize without request_uri (PAR required) client_id=%s", clientID)
	redirectURI := r.Form.Get("redirect_uri")
	state := r.Form.Get("state")
	if redirectURI != "" {
		sep := "?"
		if strings.Contains(redirectURI, "?") {
			sep = "&"
		}
		loc := redirectURI + sep + "error=invalid_request&error_description=" +
			url.QueryEscape("Pushed Authorization Request required; use request_uri")
		if state != "" {
			loc += "&state=" + url.QueryEscape(state)
		}
		issuer := strings.TrimRight(h.Configuration.PublicBaseURL, "/")
		if issuer != "" {
			loc += "&iss=" + url.QueryEscape(issuer)
		}
		http.Redirect(w, r, loc, http.StatusFound)
		return false
	}
	http.Error(w, "invalid_request: Pushed Authorization Request required", http.StatusBadRequest)
	return false
}

// ServePAR handles RFC 9126 Pushed Authorization Requests at /par.
func (h *AuthorizeHandler) ServePAR(w http.ResponseWriter, r *http.Request) {
	h.Log.Printf("🚀 [PAR] Request received: %s %s", r.Method, r.URL.String())
	if r.Method != http.MethodPost {
		writePARError(w, http.StatusMethodNotAllowed, "invalid_request", "PAR endpoint only accepts POST")
		return
	}
	h.handlePushedAuthorizeRequest(w, r)
}

func writePARError(w http.ResponseWriter, status int, errCode, description string) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": description,
	})
}

// AuthTemplateData represents the data structure for the unified authorization template
type AuthTemplateData struct {
	IsDeviceFlow  bool
	ShowLoginForm bool
	Username      string
	ClientID      string
	ClientName    string
	RedirectURI   string
	State         string
	CodeChallenge string
	Scopes        []string
	Error         string
	FormAction    string
	HiddenFields  map[string]string
	UserCode      string
	DeviceCode    string
}

// showAuthorizationTemplate renders the unified authorization template
func (h *AuthorizeHandler) showAuthorizationTemplate(w http.ResponseWriter, r *http.Request, ar fosite.AuthorizeRequester, errorMsg string, isAuthenticated bool) {
	// Prepare template data
	data := AuthTemplateData{
		IsDeviceFlow:  false, // This is authorization code flow
		ShowLoginForm: !isAuthenticated,
		ClientID:      ar.GetClient().GetID(),
		RedirectURI:   ar.GetRedirectURI().String(),
		State:         ar.GetState(),
		Scopes:        ar.GetRequestedScopes(),
		Error:         errorMsg,
		FormAction:    r.URL.Path,
		HiddenFields:  make(map[string]string),
	}

	// Check for PKCE
	if challenge := ar.GetRequestForm().Get("code_challenge"); challenge != "" {
		data.CodeChallenge = challenge
	}

	// Preserve OAuth parameters as hidden fields. Must include r.Form (POST body),
	// not only the query string — oidcc-ensure-post-request-succeeds posts the
	// authorize request with no query, then Selenium POSTs username/password.
	skipHidden := map[string]bool{
		"username": true, "password": true, "consent": true, "action": true,
	}
	addHidden := func(key, value string) {
		if value == "" || skipHidden[key] {
			return
		}
		if _, exists := data.HiddenFields[key]; !exists {
			data.HiddenFields[key] = value
		}
	}
	for key, values := range r.Form {
		if len(values) > 0 {
			addHidden(key, values[0])
		}
	}
	if ar != nil {
		for key, values := range ar.GetRequestForm() {
			if len(values) > 0 {
				addHidden(key, values[0])
			}
		}
		addHidden("client_id", ar.GetClient().GetID())
		if ar.GetRedirectURI() != nil {
			addHidden("redirect_uri", ar.GetRedirectURI().String())
		}
		addHidden("state", ar.GetState())
		if scopes := ar.GetRequestedScopes(); len(scopes) > 0 {
			addHidden("scope", strings.Join([]string(scopes), " "))
		}
		if rts := ar.GetResponseTypes(); len(rts) > 0 {
			addHidden("response_type", strings.Join([]string(rts), " "))
		}
	}

	// Load and execute template
	templatePath := filepath.Join("templates", "unified_auth.html")
	tmpl, err := template.ParseFiles(templatePath)
	if err != nil {
		h.Log.Errorf("❌ Error loading template: %v", err)
		http.Error(w, "Template error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.Execute(w, data); err != nil {
		h.Log.Errorf("❌ Error executing template: %v", err)
		http.Error(w, "Template execution error", http.StatusInternalServerError)
		return
	}
}

// handleProxyAuthorize proxies /authorize requests to the upstream provider,
// mapping state/nonce/pkce to internal proxy values so we can correlate the
// upstream callback back to the original client redirect.
func (h *AuthorizeHandler) handleProxyAuthorize(w http.ResponseWriter, r *http.Request) {
	h.Log.Printf("🔄 [PROXY-AUTH] Starting proxy authorization request: %s", r.URL.String())

	if h.Configuration.UpstreamProvider.Metadata == nil {
		h.Log.Errorf("❌ [PROXY-AUTH] Upstream provider metadata not configured")
		http.Error(w, "upstream provider not configured", http.StatusBadGateway)
		return
	}

	if err := r.ParseForm(); err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH] Failed to parse form: %v", err)
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	if !h.mergeProxyPAR(w, r) {
		return
	}

	q := r.Form // Use Form instead of URL.Query() to support both GET and POST with PAR
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	h.Log.Printf("🔍 [PROXY-AUTH] ClientID: %s, RedirectURI: %s", clientID, redirectURI)

	if strings.TrimSpace(redirectURI) == "" {
		h.Log.Warnf("⚠️ [PROXY-AUTH] redirect_uri missing after PAR merge (client_id=%s)", clientID)
		http.Error(w, "invalid_request: redirect_uri is missing from the request", http.StatusBadRequest)
		return
	}
	if rt := strings.TrimSpace(q.Get("response_type")); rt != "" && rt != "code" {
		h.Log.Warnf("⚠️ [PROXY-AUTH] rejecting response_type=%q", rt)
		http.Error(w, "invalid_request: response_type must be code", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(q.Get("code_challenge")) == "" {
		h.Log.Warnf("⚠️ [PROXY-AUTH] code_challenge missing after PAR merge (client_id=%s)", clientID)
		http.Error(w, "invalid_request: code_challenge / code_challenge_method are missing from the request", http.StatusBadRequest)
		return
	}
	if m := strings.TrimSpace(q.Get("code_challenge_method")); m != "" && !strings.EqualFold(m, "S256") {
		h.Log.Warnf("⚠️ [PROXY-AUTH] rejecting code_challenge_method=%q", m)
		http.Error(w, "invalid_request: code_challenge_method must be S256", http.StatusBadRequest)
		return
	}

	client, customClient, ok := h.proxyAuthorizeClient(w, r, clientID)
	if !ok {
		return
	}

	dpopJKT, ok := h.proxyAuthorizeDPoP(w, r)
	if !ok {
		return
	}

	proxyState, proxyNonce, originalCodeChallenge := h.storeProxyAuthorizeSession(q, clientID, redirectURI, dpopJKT)
	dropConsumedRequestURI(r)

	authzEndpoint, ok := h.proxyAuthzEndpoint(w)
	if !ok {
		return
	}

	vals := h.buildProxyAuthorizeQuery(q, client, customClient, clientID, proxyState, proxyNonce, originalCodeChallenge)
	upstreamURL := authzEndpoint + "?" + vals.Encode()
	h.Log.Printf("🔄 [PROXY-AUTH] Redirecting to upstream: %s", upstreamURL)
	http.Redirect(w, r, upstreamURL, http.StatusSeeOther)
}

// mergeProxyPAR loads a pushed authorization request into r.Form.
// It returns false when an error response was already written.
func (h *AuthorizeHandler) mergeProxyPAR(w http.ResponseWriter, r *http.Request) bool {
	requestURI := r.Form.Get("request_uri")
	if requestURI == "" {
		return true
	}
	h.Log.Printf("🔍 [PROXY-AUTH] [PAR] Handling request_uri: %s", requestURI)

	parRequest, err := h.Storage.GetPARRequest(r.Context(), requestURI)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH] [PAR] Failed to retrieve PAR request: %v", err)
		http.Error(w, "Invalid or expired request_uri", http.StatusBadRequest)
		return false
	}

	formClientID := r.Form.Get("client_id")
	if formClientID != "" && formClientID != parRequest.ClientID {
		h.Log.Errorf("❌ [PROXY-AUTH] [PAR] Client ID mismatch: expected %s, got %s", parRequest.ClientID, formClientID)
		http.Error(w, "client_id does not match the pushed authorization request", http.StatusBadRequest)
		return false
	}

	h.Log.Printf("✅ [PROXY-AUTH] [PAR] Retrieved stored parameters for client %s", parRequest.ClientID)

	// FAPI2: only client_id (+ request_uri) belong on the front channel; PAR params win.
	// Drop front-channel-only values (e.g. state outside the pushed request).
	merged := make(url.Values)
	for key, value := range parRequest.Parameters {
		merged.Set(key, value)
		h.Log.Printf("🔄 [PROXY-AUTH] [PAR] Applied stored parameter: %s = %s", key, value)
	}
	if formClientID != "" {
		merged.Set("client_id", formClientID)
	} else if merged.Get("client_id") == "" {
		merged.Set("client_id", parRequest.ClientID)
	}
	merged.Set("request_uri", requestURI)
	r.Form = merged
	r.PostForm = merged

	// Defer PAR deletion until authorization completes (callback), so pre-auth
	// reuse of request_uri succeeds (FAPI2 one-time-use guidance).
	// request_uri stays on the form briefly so the proxy session can record it;
	// handleProxyAuthorize drops it after storeProxyAuthorizeSession.
	return true
}

func (h *AuthorizeHandler) proxyAuthorizeClient(w http.ResponseWriter, r *http.Request, clientID string) (fosite.Client, *types.CustomClient, bool) {
	h.Log.Printf("🔍 [PROXY-AUTH] Validating client exists: %s", clientID)
	client, err := h.Storage.GetClient(r.Context(), clientID)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH] Client validation failed: %v", err)
		http.Error(w, "unknown or unregistered client_id", http.StatusBadRequest)
		return nil, nil, false
	}
	h.Log.Printf("✅ [PROXY-AUTH] Client validation passed")

	customClient, _ := client.(*types.CustomClient)
	return client, customClient, true
}

func (h *AuthorizeHandler) proxyAuthorizeDPoP(w http.ResponseWriter, r *http.Request) (string, bool) {
	if h.Configuration.DPoP == nil || !h.Configuration.DPoP.Enabled {
		return "", true
	}
	dpopJKT, err := ExtractAuthorizeDPoPJKT(r)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH] Invalid DPoP binding: %v", err)
		http.Error(w, "Invalid DPoP proof", http.StatusBadRequest)
		return "", false
	}
	return dpopJKT, true
}

func (h *AuthorizeHandler) storeProxyAuthorizeSession(q url.Values, clientID, redirectURI, dpopJKT string) (proxyState, proxyNonce, originalCodeChallenge string) {
	originalState := q.Get("state")
	originalNonce := q.Get("nonce")
	originalIssuerState := q.Get("issuer_state")
	originalCodeChallenge = q.Get("code_challenge")

	proxyState = utils.GenerateState()
	proxyNonce = utils.GenerateNonce()
	proxyCodeChallenge := originalCodeChallenge

	sessionID := proxyState
	h.Log.Printf("🔄 [PROXY-AUTH] Generated session ID: %s", sessionID)

	(*h.UpstreamSessionMap)[sessionID] = UpstreamSessionData{
		OriginalIssuerState:   originalIssuerState,
		OriginalState:         originalState,
		OriginalNonce:         originalNonce,
		OriginalRedirectURI:   redirectURI,
		OriginalCodeChallenge: originalCodeChallenge,
		ProxyState:            proxyState,
		ProxyNonce:            proxyNonce,
		ProxyCodeChallenge:    proxyCodeChallenge,
		ClientID:              clientID,
		DPoPJKT:               dpopJKT,
		RequestURI:            q.Get("request_uri"),
	}
	h.Log.Printf("✅ [PROXY-AUTH] Session data stored")
	return proxyState, proxyNonce, originalCodeChallenge
}

func (h *AuthorizeHandler) proxyAuthzEndpoint(w http.ResponseWriter) (string, bool) {
	authzEndpoint, _ := h.Configuration.UpstreamProvider.Metadata["authorization_endpoint"].(string)
	if authzEndpoint == "" {
		h.Log.Errorf("❌ [PROXY-AUTH] Authorization endpoint not available in metadata")
		http.Error(w, "upstream authorization_endpoint not available", http.StatusBadGateway)
		return "", false
	}
	h.Log.Printf("🔗 [PROXY-AUTH] Upstream auth endpoint: %s", authzEndpoint)
	return authzEndpoint, true
}

func (h *AuthorizeHandler) buildProxyAuthorizeQuery(q url.Values, client fosite.Client, customClient *types.CustomClient, clientID, proxyState, proxyNonce, originalCodeChallenge string) url.Values {
	vals := make(url.Values)
	vals.Set("client_id", h.Configuration.UpstreamProvider.ClientID)
	upstreamRedirectURI := h.Configuration.UpstreamProvider.CallbackURL
	if strings.TrimSpace(upstreamRedirectURI) == "" {
		upstreamRedirectURI = strings.TrimRight(h.Configuration.PublicBaseURL, "/") + "/callback"
		h.Log.Printf("⚠️ [PROXY-AUTH] UPSTREAM_CALLBACK_URL empty; using PublicBaseURL callback: %s", upstreamRedirectURI)
	}
	vals.Set("redirect_uri", upstreamRedirectURI)
	vals.Set("response_type", q.Get("response_type"))

	h.applyProxyClaims(vals, q, customClient)
	h.applyProxyScopes(vals, q, client, clientID)

	authorizationDetailsJSON, hasAuthorizationDetails := getAuthorizationDetailsJSON(q)
	if hasAuthorizationDetails {
		vals.Set("authorization_details", authorizationDetailsJSON)
	}

	existingPrompt, suppressForcedPrompts := h.resolveProxyPrompt(q, vals, authorizationDetailsJSON, customClient)
	h.applyProxyPrompt(vals, customClient, existingPrompt, suppressForcedPrompts)

	vals.Set("state", proxyState)
	vals.Set("nonce", proxyNonce)
	if originalCodeChallenge != "" {
		vals.Set("code_challenge", originalCodeChallenge)
		if m := q.Get("code_challenge_method"); m != "" {
			vals.Set("code_challenge_method", m)
		}
	}
	return vals
}

func (h *AuthorizeHandler) applyProxyClaims(vals url.Values, q url.Values, customClient *types.CustomClient) {
	claimsParam := q.Get("claims")
	var upstreamClaims string
	if claimsParam == "" {
		if customClient != nil {
			clientClaims := customClient.GetClaims()
			if len(clientClaims) > 0 {
				upstreamClaims = h.buildClaimsJSON(clientClaims)
				h.Log.Printf("🔍 [PROXY-AUTH] No claims provided, using client's registered claims: %s", upstreamClaims)
			}
		}
	} else {
		upstreamClaims = h.buildClaimsJSON(strings.Fields(claimsParam))
		h.Log.Printf("🔍 [PROXY-AUTH] Forwarding claims to upstream: %s", upstreamClaims)
	}
	if upstreamClaims != "" {
		vals.Set("claims", upstreamClaims)
	}
}

func (h *AuthorizeHandler) applyProxyScopes(vals url.Values, q url.Values, client fosite.Client, clientID string) {
	requestedScopesRaw := q.Get("scope")
	allowedScopes := client.GetScopes()

	if requestedScopesRaw == "" {
		if len(allowedScopes) > 0 {
			requestedScopesRaw = strings.Join(allowedScopes, " ")
			h.Log.Printf("🔍 [PROXY-AUTH] No scope provided, using client's registered scopes: %s", requestedScopesRaw)
		} else {
			requestedScopesRaw = "openid"
			h.Log.Printf("🔍 [PROXY-AUTH] No scope provided and client has no registered scopes, using default: %s", requestedScopesRaw)
		}
	}

	requestedScopes := strings.Fields(requestedScopesRaw)
	if len(allowedScopes) == 0 {
		vals.Set("scope", strings.Join(requestedScopes, " "))
		return
	}

	allowedSet := make(map[string]struct{}, len(allowedScopes))
	for _, s := range allowedScopes {
		allowedSet[s] = struct{}{}
	}

	filtered := make([]string, 0, len(requestedScopes))
	removed := make([]string, 0)
	for _, s := range requestedScopes {
		if _, ok := allowedSet[s]; ok {
			filtered = append(filtered, s)
			continue
		}
		removed = append(removed, s)
	}

	if len(removed) > 0 {
		h.Log.Infof("ℹ️ [PROXY-AUTH] Removing scopes not registered for client %s: %v", clientID, removed)
	}
	if len(filtered) == 0 {
		filtered = allowedScopes
		h.Log.Infof("ℹ️ [PROXY-AUTH] All requested scopes filtered out; defaulting to client's registered scopes: %v", filtered)
	}
	vals.Set("scope", strings.Join(filtered, " "))
}

func (h *AuthorizeHandler) resolveProxyPrompt(q url.Values, vals url.Values, authorizationDetailsJSON string, customClient *types.CustomClient) (string, bool) {
	existingPrompt := q.Get("prompt")
	if h.Configuration == nil {
		return existingPrompt, false
	}

	effectiveScopes := strings.Fields(vals.Get("scope"))
	if len(h.Configuration.UpstreamPromptPolicies) > 0 {
		return h.applyNamedUpstreamPromptPolicies(existingPrompt, effectiveScopes, authorizationDetailsJSON, customClient)
	}
	if !h.Configuration.UpstreamPromptPolicy.Enabled {
		return existingPrompt, false
	}
	return h.applyLegacyUpstreamPromptPolicy(existingPrompt, effectiveScopes, authorizationDetailsJSON, customClient), false
}

func (h *AuthorizeHandler) applyNamedUpstreamPromptPolicies(existingPrompt string, effectiveScopes []string, authorizationDetailsJSON string, customClient *types.CustomClient) (string, bool) {
	suppressForcedPrompts := false
	for _, rule := range h.Configuration.UpstreamPromptPolicies {
		if !rule.Enabled {
			continue
		}
		if !policyRuleMatches(effectiveScopes, authorizationDetailsJSON, rule) {
			continue
		}
		existingPrompt, suppressForcedPrompts = applyMatchedPromptRule(existingPrompt, customClient, rule)
		h.Log.Printf("🔍 [PROXY-AUTH] Upstream prompt policy matched (name=%s, mode=%s, action=%s), resolved prompt seed: %q", rule.Name, rule.Mode, rule.Action, existingPrompt)
		break
	}
	return existingPrompt, suppressForcedPrompts
}

func applyMatchedPromptRule(existingPrompt string, customClient *types.CustomClient, rule config.UpstreamPromptPolicyRule) (string, bool) {
	mode := strings.ToLower(strings.TrimSpace(rule.Mode))
	action := strings.ToLower(strings.TrimSpace(rule.Action))
	if action == "remove" {
		return applyRemovePromptAction(existingPrompt, mode)
	}
	return applySetPromptAction(existingPrompt, customClient, mode, strings.TrimSpace(rule.Prompt)), false
}

func applyRemovePromptAction(existingPrompt, mode string) (string, bool) {
	if mode == "override" {
		return "", true
	}
	if existingPrompt == "" {
		return "", true
	}
	return existingPrompt, false
}

func applySetPromptAction(existingPrompt string, customClient *types.CustomClient, mode, policyPrompt string) string {
	if policyPrompt == "" {
		return existingPrompt
	}
	switch mode {
	case "override":
		return policyPrompt
	case "append":
		if existingPrompt == "" {
			return policyPrompt
		}
		return policyPrompt + " " + existingPrompt
	default: // set_if_missing
		if existingPrompt == "" && !clientForcesPrompts(customClient) {
			return policyPrompt
		}
		return existingPrompt
	}
}

func (h *AuthorizeHandler) applyLegacyUpstreamPromptPolicy(existingPrompt string, effectiveScopes []string, authorizationDetailsJSON string, customClient *types.CustomClient) string {
	policy := h.Configuration.UpstreamPromptPolicy
	isCustom := isCustomFlow(effectiveScopes, authorizationDetailsJSON, policy)
	policyPrompt := policy.DefaultPrompt
	if isCustom {
		policyPrompt = policy.CustomPrompt
	}

	switch strings.ToLower(strings.TrimSpace(policy.Mode)) {
	case "override":
		existingPrompt = policyPrompt
	case "append":
		if existingPrompt == "" {
			existingPrompt = policyPrompt
		} else {
			existingPrompt = policyPrompt + " " + existingPrompt
		}
	default: // "set_if_missing"
		if existingPrompt == "" && !clientForcesPrompts(customClient) {
			existingPrompt = policyPrompt
		}
	}

	h.Log.Printf("🔍 [PROXY-AUTH] Upstream prompt policy enabled (mode=%s, isCustom=%t), resolved prompt seed: %q", policy.Mode, isCustom, existingPrompt)
	return existingPrompt
}

func clientForcesPrompts(customClient *types.CustomClient) bool {
	return customClient != nil && (customClient.ForceAuthentication || customClient.ForceConsent)
}

func (h *AuthorizeHandler) applyProxyPrompt(vals url.Values, customClient *types.CustomClient, existingPrompt string, suppressForcedPrompts bool) {
	if !((clientForcesPrompts(customClient) && !suppressForcedPrompts) || existingPrompt != "") {
		return
	}

	seen := make(map[string]struct{})
	promptValues := make([]string, 0, 3)
	appendPrompt := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		if _, ok := seen[value]; ok {
			return
		}
		seen[value] = struct{}{}
		promptValues = append(promptValues, value)
	}

	if customClient != nil && !suppressForcedPrompts {
		if customClient.ForceAuthentication {
			appendPrompt("login")
		}
		if customClient.ForceConsent {
			appendPrompt("consent")
		}
	}
	for _, token := range strings.Fields(existingPrompt) {
		appendPrompt(token)
	}
	if len(promptValues) == 0 {
		return
	}
	promptValue := strings.Join(promptValues, " ")
	vals.Set("prompt", promptValue)
	h.Log.Printf("🔍 [PROXY-AUTH] Applied prompt parameter: %s", promptValue)
}

// buildClaimsJSON builds a proper OIDC claims parameter JSON from a list of claim names
func (h *AuthorizeHandler) buildClaimsJSON(claims []string) string {
	if len(claims) == 0 {
		return ""
	}

	claimsMap := make(map[string]interface{})
	for _, claim := range claims {
		claimsMap[claim] = nil
	}

	userinfoClaims := map[string]interface{}{
		"userinfo": claimsMap,
	}

	jsonBytes, err := json.Marshal(userinfoClaims)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH] Failed to marshal claims JSON: %v", err)
		return ""
	}

	return string(jsonBytes)
}

// isPushedAuthorizeRequest determines if a POST to /authorize is RFC 9126 PAR.
//
// OIDCC (and OIDC Core) also allow the authorization request itself via HTTP POST
// without client authentication — that must render the login UI, not return a
// request_uri. PAR requires client authentication (RFC 9126 §2), so we only treat
// the request as PAR when client auth material is present.
func (h *AuthorizeHandler) isPushedAuthorizeRequest(r *http.Request) bool {
	if err := r.ParseForm(); err != nil {
		h.Log.Debugf("🔍 [PAR-DETECT] Failed to parse form, not a PAR request: %v", err)
		return false
	}

	// Login / consent form posts always include these.
	if r.PostForm.Get("username") != "" || r.PostForm.Get("password") != "" ||
		r.PostForm.Get("consent") != "" || r.PostForm.Get("action") != "" {
		h.Log.Debugf("🔍 [PAR-DETECT] Interactive form fields present — not PAR")
		return false
	}

	// Browser-driven authorize POST (OIDCC ensure-post-request-succeeds) sends
	// OAuth params with Accept: text/html and no client authentication.
	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "text/html") && !h.hasPARClientAuthentication(r) {
		h.Log.Debugf("🔍 [PAR-DETECT] text/html Accept without client auth — browser authorize POST")
		return false
	}

	if !h.hasPARClientAuthentication(r) {
		// OAuth params in the body without client auth → front-channel authorize POST.
		h.Log.Debugf("🔍 [PAR-DETECT] No client authentication — treating as authorize POST, not PAR")
		return false
	}

	clientID := r.PostForm.Get("client_id")
	if clientID == "" {
		// client_id may arrive via Basic auth user-id for PAR
		if u, _, ok := r.BasicAuth(); ok {
			clientID = u
		}
	}
	if clientID == "" && r.PostForm.Get("response_type") == "" && r.PostForm.Get("request") == "" {
		h.Log.Debugf("🔍 [PAR-DETECT] Authenticated POST but no authorize/PAR parameters")
		return false
	}

	h.Log.Debugf("🔍 [PAR-DETECT] Client-authenticated authorize POST — treating as PAR (client_id=%s)", clientID)
	return true
}

func (h *AuthorizeHandler) hasPARClientAuthentication(r *http.Request) bool {
	if _, _, ok := r.BasicAuth(); ok {
		return true
	}
	if r.PostForm.Get("client_secret") != "" {
		return true
	}
	if r.PostForm.Get("client_assertion") != "" {
		return true
	}
	auth := r.Header.Get("Authorization")
	if auth != "" && !strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		// private_key_jwt / client_secret_jwt via assertion usually in body;
		// non-Bearer Authorization is treated as client auth attempt.
		return true
	}
	return false
}

// handlePushedAuthorizeRequest handles RFC 9126 PAR (POST /par or client-auth POST /authorize).
func (h *AuthorizeHandler) handlePushedAuthorizeRequest(w http.ResponseWriter, r *http.Request) {
	h.Log.Printf("🚀 [PUSHED-AUTHORIZE-REQUEST-HANDLER] Pushed Authorization Request received: %s %s", r.Method, r.URL.String())

	if err := r.ParseForm(); err != nil {
		h.Log.Errorf("❌ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Failed to parse form: %v", err)
		writePARError(w, http.StatusBadRequest, "invalid_request", "Invalid form data")
		return
	}

	// CIMD clients are created on first use. With PAR required, /par is that first request.
	if !h.ensureCIMDClient(r.Context(), w, r) {
		return
	}

	clientID, ok := h.authenticatePARClient(w, r)
	if !ok {
		return
	}

	// RFC 9126: request_uri must not appear in the PAR request body.
	if r.Form.Get("request_uri") != "" {
		h.Log.Warnf("⚠️ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Rejecting PAR that includes request_uri")
		writePARError(w, http.StatusBadRequest, "invalid_request", "request_uri must not be included in a pushed authorization request")
		return
	}

	// FAPI2-SP-FINAL §5.3.2.2-6: redirect_uri is required in pushed authorization requests.
	if strings.TrimSpace(r.Form.Get("redirect_uri")) == "" {
		h.Log.Warnf("⚠️ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Rejecting PAR without redirect_uri (client_id=%s)", clientID)
		writePARError(w, http.StatusBadRequest, "invalid_request", "redirect_uri is missing from the request")
		return
	}

	if rt := strings.TrimSpace(r.Form.Get("response_type")); rt != "" && rt != "code" {
		h.Log.Warnf("⚠️ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Rejecting PAR response_type=%q", rt)
		writePARError(w, http.StatusBadRequest, "invalid_request", "response_type must be code")
		return
	}

	if strings.TrimSpace(r.Form.Get("code_challenge")) == "" {
		h.Log.Warnf("⚠️ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Rejecting PAR without code_challenge")
		writePARError(w, http.StatusBadRequest, "invalid_request", "code_challenge is required")
		return
	}
	if m := strings.TrimSpace(r.Form.Get("code_challenge_method")); !strings.EqualFold(m, "S256") {
		h.Log.Warnf("⚠️ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Rejecting PAR code_challenge_method=%q", m)
		writePARError(w, http.StatusBadRequest, "invalid_request", "code_challenge_method must be S256")
		return
	}

	requestURI, err := h.generateRequestURI()
	if err != nil {
		h.Log.Errorf("❌ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Failed to generate request URI: %v", err)
		writePARError(w, http.StatusInternalServerError, "server_error", "Internal server error")
		return
	}

	parameters := make(map[string]string)
	for key, values := range r.Form {
		if len(values) > 0 {
			parameters[key] = values[0]
		}
	}
	// Ensure client_id is stored even when supplied only via Basic auth
	if parameters["client_id"] == "" {
		parameters["client_id"] = clientID
	}

	// RFC 9449 §10.1: DPoP on PAR binds the authorization to the proof key
	if h.Configuration.DPoP != nil && h.Configuration.DPoP.Enabled {
		if jkt, err := ExtractAuthorizeDPoPJKT(r); err != nil {
			h.Log.Errorf("❌ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Invalid DPoP binding: %v", err)
			writePARError(w, http.StatusBadRequest, "invalid_dpop_proof", "Invalid DPoP proof")
			return
		} else if jkt != "" {
			parameters["dpop_jkt"] = jkt
			h.Log.Printf("✅ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Bound PAR to dpop_jkt: %s", jkt)
		}
	}

	// FAPI2-SP-FINAL §5.3.2.2-12: expires_in must be < 600 seconds.
	const parLifetime = 90 * time.Second
	parRequest := &types.PARRequest{
		RequestURI: requestURI,
		ClientID:   clientID,
		ExpiresAt:  time.Now().Add(parLifetime),
		Parameters: parameters,
	}

	if err := h.Storage.StorePARRequest(r.Context(), parRequest); err != nil {
		h.Log.Errorf("❌ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Failed to store PAR request: %v", err)
		writePARError(w, http.StatusInternalServerError, "server_error", "Internal server error")
		return
	}

	h.Log.Printf("✅ [PUSHED-AUTHORIZE-REQUEST-HANDLER] PAR request stored with URI: %s", requestURI)

	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusCreated) // RFC 9126 §2.2
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"request_uri": requestURI,
		"expires_in":  int(parLifetime.Seconds()),
	})
}

// authenticatePARClient verifies client authentication (RFC 9126 §2) and returns the client_id.
func (h *AuthorizeHandler) authenticatePARClient(w http.ResponseWriter, r *http.Request) (string, bool) {
	if h.ClientAuth != nil {
		form := r.PostForm
		if len(form) == 0 {
			form = r.Form
		}
		client, err := h.ClientAuth(r.Context(), r, form)
		if err != nil {
			h.Log.Errorf("❌ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Client authentication failed: %v", err)
			desc := "Client authentication failed"
			if rfcErr := fosite.ErrorToRFC6749Error(err); rfcErr != nil {
				if rfcErr.HintField != "" {
					desc = rfcErr.HintField
				} else if rfcErr.DescriptionField != "" {
					desc = rfcErr.DescriptionField
				}
			}
			writePARError(w, http.StatusUnauthorized, "invalid_client", desc)
			return "", false
		}
		return client.GetID(), true
	}

	// Fallback when strategy is not wired (should not happen in production)
	clientID := r.Form.Get("client_id")
	if clientID == "" {
		if u, _, ok := r.BasicAuth(); ok {
			clientID = u
		}
	}
	if clientID == "" {
		writePARError(w, http.StatusBadRequest, "invalid_request", "Missing client_id")
		return "", false
	}
	if _, err := h.Storage.GetClient(r.Context(), clientID); err != nil {
		writePARError(w, http.StatusUnauthorized, "invalid_client", "Unknown client")
		return "", false
	}
	return clientID, true
}

// generateRequestURI generates a unique request URI for PAR
func (h *AuthorizeHandler) generateRequestURI() (string, error) {
	// Generate random bytes
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}

	// Base64url encode
	encoded := base64.RawURLEncoding.EncodeToString(bytes)

	// Create request URI
	requestURI := "urn:ietf:params:oauth:request_uri:" + encoded

	return requestURI, nil
}
