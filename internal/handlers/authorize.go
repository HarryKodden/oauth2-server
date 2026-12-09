package handlers

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"oauth2-server/internal/cimd"
	"oauth2-server/internal/metrics"
	"oauth2-server/internal/store"
	"oauth2-server/internal/store/types"
	"oauth2-server/internal/utils"
	"oauth2-server/pkg/config"
	"path/filepath"
	"strconv"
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
	browserLogins      *browserLoginStore
}

// NewAuthorizeHandler creates a new authorization handler
func NewAuthorizeHandler(oauth2Provider fosite.OAuth2Provider, configuration *config.Config, log *logrus.Logger, metricsCollector *metrics.MetricsCollector, storage store.Storage, upstreamSessionMap *map[string]UpstreamSessionData) *AuthorizeHandler {
	return &AuthorizeHandler{
		OAuth2Provider:     oauth2Provider,
		Configuration:      configuration,
		Log:                log,
		Metrics:            metricsCollector,
		Storage:            storage,
		UpstreamSessionMap: upstreamSessionMap,
		browserLogins:      newBrowserLoginStore(),
	}
}

// ServeHTTP handles authorization requests following fosite-example patterns
func (h *AuthorizeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.Log.Printf("🚀 [AUTH-HANDLER] Authorization request received: %s %s", r.Method, r.URL.String())

	// Handle POST requests - check if this is a Pushed Authorization Request (PAR)
	if r.Method == http.MethodPost {
		// Check if this is a PAR request by looking for OAuth2 parameters in POST body
		if h.isPushedAuthorizeRequest(r) {
			h.Log.Printf("🚀 [PUSHED-AUTHORIZE-REQUEST-HANDLER] Pushed Authorization Request detected")
			h.handlePushedAuthorizeRequest(w, r)
			return
		}
		// Otherwise, treat as login form submission (parameters in query string)
		h.Log.Printf("🔐 [AUTH-HANDLER] Login form submission detected, proceeding with authorization")
	}

	// Handle GET requests and login form submissions as normal authorization
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		h.Log.Errorf("❌ [AUTH-HANDLER] Invalid method: %s", r.Method)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	h.Log.Printf("🔍 IsProxyMode: %t, ProviderURL: %s", h.Configuration.IsProxyMode(), h.Configuration.UpstreamProvider.ProviderURL)

	// Check if proxy mode is enabled
	if h.Configuration.IsProxyMode() {
		h.Log.Printf("🔄 [AUTH-HANDLER] Proxy mode detected, calling handleProxyAuthorize")
		h.handleProxyAuthorize(w, r)
		return
	}

	h.Log.Printf("🏠 [AUTH-HANDLER] Local mode, proceeding with regular authorization")

	// Add panic recovery to catch any internal fosite panics
	defer func() {
		if rec := recover(); rec != nil {
			h.Log.Errorf("🚨 PANIC in authorization handler: %v", rec)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
		}
	}()

	// This context will be passed to all methods.
	ctx := r.Context()

	h.Log.Printf("🔍 Authorization request: %s %s", r.Method, r.URL.String())

	// Parse form data before creating authorize request
	r.ParseForm()

	// CIMD: If enabled and client_id looks like a CIMD URL, attempt to auto-register
	if h.Configuration.CIMD.Enabled {
		clientID := r.Form.Get("client_id")
		if clientID != "" && cimd.IsCIMDClientID(clientID, h.Configuration) {
			h.Log.Printf("🔍 CIMD: Detected CIMD client_id: %s", clientID)
			// AlwaysRetrieved: try to re-retrieve metadata even if client exists
			if h.Configuration.CIMD.AlwaysRetrieved {
				h.Log.Printf("🔄 CIMD: AlwaysRetrieved enabled, attempting to re-fetch and register metadata for %s", clientID)
				if _, err := cimd.RegisterClientFromMetadata(ctx, h.Configuration, h.Storage, clientID); err != nil {
					h.Log.Warnf("⚠️ CIMD: Failed to re-retrieve metadata for %s: %v", clientID, err)
					// Continue - do not fail authorization request on metadata refresh errors
				} else {
					h.Log.Printf("✅ CIMD: Re-retrieved and updated metadata for %s", clientID)
				}
			} else if _, err := h.Storage.GetClient(ctx, clientID); err != nil {
				h.Log.Printf("🔄 CIMD: Client %s not found, attempting to fetch and register metadata", clientID)
				if _, err := cimd.RegisterClientFromMetadata(ctx, h.Configuration, h.Storage, clientID); err != nil {
					h.Log.Errorf("❌ CIMD: Failed to register client from metadata %s: %v", clientID, err)
					h.OAuth2Provider.WriteAuthorizeError(ctx, w, nil, fosite.ErrInvalidClient.WithHint("Failed to register client metadata"))
					return
				}
				h.Log.Printf("✅ CIMD: Registered client %s from metadata", clientID)
			}
		}
	}

	// For GET requests, also populate form with query parameters since Fosite expects them in r.Form
	if r.Method == "GET" {
		for key, values := range r.URL.Query() {
			if _, exists := r.Form[key]; !exists {
				r.Form[key] = values
			}
		}
	}

	// Handle PAR (Pushed Authorization Request) - if request_uri is provided, load stored parameters
	requestURI := r.Form.Get("request_uri")
	if requestURI != "" {
		h.Log.Printf("🔍 [PAR] Handling request_uri: %s", requestURI)

		// Retrieve the stored PAR request
		parRequest, err := h.Storage.GetPARRequest(ctx, requestURI)
		if err != nil {
			h.Log.Errorf("❌ [PAR] Failed to retrieve PAR request: %v", err)
			http.Error(w, "Invalid or expired request_uri", http.StatusBadRequest)
			return
		}

		// Validate client_id matches
		clientID := r.Form.Get("client_id")
		if clientID != "" && clientID != parRequest.ClientID {
			h.Log.Errorf("❌ [PAR] Client ID mismatch: expected %s, got %s", parRequest.ClientID, clientID)
			http.Error(w, "client_id does not match the pushed authorization request", http.StatusBadRequest)
			return
		}

		h.Log.Printf("✅ [PAR] Retrieved stored parameters for client %s", parRequest.ClientID)

		// Merge stored parameters with current request parameters
		// Stored parameters take precedence over URL parameters, but allow overrides for certain parameters
		for key, value := range parRequest.Parameters {
			if _, exists := r.Form[key]; !exists {
				r.Form[key] = []string{value}
				h.Log.Printf("🔄 [PAR] Added stored parameter: %s = %s", key, value)
			} else {
				h.Log.Printf("🔄 [PAR] Parameter %s already present in request, keeping request value", key)
			}
		}

		// Set client_id from stored request if not provided
		if clientID == "" {
			r.Form.Set("client_id", parRequest.ClientID)
			h.Log.Printf("🔄 [PAR] Set client_id from stored request: %s", parRequest.ClientID)
		}

		// Clean up the used PAR request (but not for HEAD requests - they should not have side effects)
		if r.Method != http.MethodHead {
			if err := h.Storage.DeletePARRequest(ctx, requestURI); err != nil {
				h.Log.Warnf("⚠️ [PAR] Failed to delete used PAR request: %v", err)
			} else {
				h.Log.Printf("✅ [PAR] Deleted used PAR request: %s", requestURI)
			}
		} else {
			h.Log.Printf("🔍 [PAR] Skipping PAR deletion for HEAD request")
		}
	}

	h.Log.Printf("🔍 Form values: %v", r.Form)

	// Let's create an AuthorizeRequest object!
	// It will analyze the request and extract important information like scopes, response type and others.
	ar, err := h.OAuth2Provider.NewAuthorizeRequest(ctx, r)
	if err != nil {
		h.Log.Errorf("❌ Error occurred in NewAuthorizeRequest: %v", err)
		if h.Metrics != nil {
			h.Metrics.RecordAuthRequest("unknown", "unknown", "error")
		}
		h.OAuth2Provider.WriteAuthorizeError(ctx, w, ar, err)
		return
	}

	prompt := r.Form.Get("prompt")
	if prompt == "" {
		prompt = r.URL.Query().Get("prompt")
	}
	promptValues := strings.Fields(prompt)
	promptNone := false
	promptLogin := false
	for _, p := range promptValues {
		switch p {
		case "none":
			promptNone = true
		case "login":
			promptLogin = true
		}
	}
	maxAge := int64(-1)
	if maxAgeStr := r.Form.Get("max_age"); maxAgeStr == "" {
		maxAgeStr = r.URL.Query().Get("max_age")
		if maxAgeStr != "" {
			if v, err := strconv.ParseInt(maxAgeStr, 10, 64); err == nil {
				maxAge = v
			}
		}
	} else if v, err := strconv.ParseInt(maxAgeStr, 10, 64); err == nil {
		maxAge = v
	}

	username := r.PostForm.Get("username")
	existingLogin := h.readBrowserLoginSession(r)
	authTime := time.Time{}
	var authenticatedUser *config.UserConfig

	if username != "" {
		// Interactive login form submission
		for i := range h.Configuration.Users {
			if h.Configuration.Users[i].Username == username {
				authenticatedUser = &h.Configuration.Users[i]
				break
			}
		}
		if authenticatedUser == nil {
			h.Log.Errorf("❌ Invalid username: %s", username)
			h.showAuthorizationTemplate(w, r, ar, "Invalid username or password", false)
			return
		}
		authTime = time.Now().UTC()
		h.writeBrowserLoginSession(w, authenticatedUser.ID, authenticatedUser.Username, authTime)
		h.Log.Printf("✅ User authenticated: %s (id=%s)", authenticatedUser.Username, authenticatedUser.ID)
	} else if existingLogin != nil && !promptLogin && (maxAge < 0 || time.Since(existingLogin.AuthTime) <= time.Duration(maxAge)*time.Second) {
		// Cookie SSO — reuse prior authentication (required for prompt=none / id_token_hint)
		for i := range h.Configuration.Users {
			if h.Configuration.Users[i].Username == existingLogin.Username || h.Configuration.Users[i].ID == existingLogin.UserID {
				authenticatedUser = &h.Configuration.Users[i]
				break
			}
		}
		if authenticatedUser != nil {
			authTime = existingLogin.AuthTime
			h.Log.Printf("✅ Browser SSO session for %s (auth_time=%s)", authenticatedUser.Username, authTime.Format(time.RFC3339))
		}
	}

	if authenticatedUser == nil {
		if promptNone {
			h.Log.Printf("⚠️ prompt=none but no authenticated browser session — login_required")
			h.OAuth2Provider.WriteAuthorizeError(ctx, w, ar, fosite.ErrLoginRequired)
			return
		}
		// Show login form (also for prompt=login / max_age expiry)
		h.showAuthorizationTemplate(w, r, ar, "", false)
		return
	}

	// Grant requested scopes
	scopeParam := r.Form.Get("scope")
	if scopeParam != "" {
		scopes := strings.Split(scopeParam, " ")
		for _, scope := range scopes {
			if scope != "" {
				ar.GrantScope(scope)
			}
		}
	} else {
		// Default to openid scope
		ar.GrantScope("openid")
	}

	// OIDC "sub" must be the stable user ID (same value UserInfo returns).
	subject := authenticatedUser.ID
	if subject == "" {
		subject = authenticatedUser.Username
	}

	// Now that the user is authorized, we set up a session using the proper newSession helper:
	clientID := ar.GetClient().GetID()
	mySessionData := userSession(h.Configuration.PublicBaseURL, subject, authenticatedUser.Username, []string{clientID}, authTime, ar.GetRequestedAt())

	// OIDC: nonce must be in ID Token claims when present on the authorize request
	nonce := r.Form.Get("nonce")
	if nonce == "" {
		nonce = r.URL.Query().Get("nonce")
	}
	if nonce != "" {
		mySessionData.Claims.Nonce = nonce
	}

	// Claims.Extra is mirrored into the ID token — stripIDTokenInternalClaims removes
	// server-only keys before minting. Do not store these in Headers.Extra (JWT header).
	if mySessionData.Claims.Extra == nil {
		mySessionData.Claims.Extra = make(map[string]interface{})
	}
	mySessionData.Claims.Extra["granted_scopes"] = ar.GetGrantedScopes()

	// RFC 9449 §10: bind authorization code to DPoP key when dpop_jkt / DPoP proof provided
	if h.Configuration.DPoP != nil && h.Configuration.DPoP.Enabled {
		if jkt, err := extractAuthorizeDPoPJKT(r); err != nil {
			h.Log.Errorf("❌ Invalid DPoP binding on authorize: %v", err)
			http.Error(w, "Invalid DPoP proof", http.StatusBadRequest)
			return
		} else if jkt != "" {
			mySessionData.Claims.Extra["dpop_jkt"] = jkt
			h.Log.Printf("✅ Stored dpop_jkt authorization binding: %s", jkt)
		}
	}

	// oidcc-claims-essential asks for userinfo name via claims= without profile scope.
	// Grant profile so UserInfo includes name; ID token stays free of profile claims.
	if claimsParam := r.Form.Get("claims"); claimsRequestsUserInfoProfile(claimsParam) {
		ar.GrantScope("profile")
		mySessionData.Claims.Extra["granted_scopes"] = ar.GetGrantedScopes()
		h.Log.Printf("✅ Granted profile scope from essential userinfo claims request")
	}

	issuerState := r.Form.Get("issuer_state")
	if issuerState == "" {
		issuerState = r.URL.Query().Get("issuer_state")
	}
	if issuerState != "" {
		mySessionData.Claims.Extra["issuer_state"] = issuerState
		h.Log.Printf("🔍 Stored issuer state in session: %s", issuerState)
	}

	// Debug: Log session creation
	h.Log.Printf("✅ Created session for user: %s", username)
	h.Log.Printf("🔍 Session subject: %s", mySessionData.Claims.Subject)
	h.Log.Printf("🔍 Session issuer: %s", mySessionData.Claims.Issuer)

	// When using the HMACSHA strategy you must use something that implements the HMACSessionContainer.
	// It brings you the power of overriding the default values.
	//
	// mySessionData.HMACSession = &strategy.HMACSession{
	//	AccessTokenExpiry: time.Now().Add(time.Day),
	//	AuthorizeCodeExpiry: time.Now().Add(time.Day),
	// }

	// If you're using the JWT strategy, there's currently no distinction between access token and authorize code claims.
	// Therefore, you both access token and authorize code will have the same "exp" claim. If this is something you
	// need let us know on github.
	//
	// mySessionData.JWTClaims.ExpiresAt = time.Now().Add(time.Day)

	// It's also wise to check the requested scopes, e.g.:
	// if ar.GetRequestedScopes().Has("admin") {
	//     http.Error(w, "you're not allowed to do that", http.StatusForbidden)
	//     return
	// }

	h.Log.Printf("🔍 About to create authorization response...")
	h.Log.Printf("🔍 Granted scopes: %v", ar.GetGrantedScopes())
	h.Log.Printf("🔍 Session subject: %s", mySessionData.Claims.Subject)
	h.Log.Printf("🔍 Session issuer: %s", mySessionData.Claims.Issuer)

	// Add very detailed debugging before NewAuthorizeResponse
	h.Log.Printf("🔍 Debugging session data before NewAuthorizeResponse:")
	h.Log.Printf("🔍 Session type: %T", mySessionData)
	h.Log.Printf("🔍 Session Claims: %+v", mySessionData.Claims)
	h.Log.Printf("🔍 Session Headers: %+v", mySessionData.Headers)
	h.Log.Printf("🔍 Authorization request details:")
	h.Log.Printf("🔍 AR Client: %+v", ar.GetClient())
	h.Log.Printf("🔍 AR ResponseTypes: %+v", ar.GetResponseTypes())
	h.Log.Printf("🔍 AR GrantedScopes: %+v", ar.GetGrantedScopes())
	h.Log.Printf("🔍 AR RequestedScopes: %+v", ar.GetRequestedScopes())
	h.Log.Printf("🔍 AR RedirectURI: %s", ar.GetRedirectURI())

	// Try with enhanced error capture
	var response fosite.AuthorizeResponder
	var authErr error
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				h.Log.Errorf("🚨 PANIC in NewAuthorizeResponse: %v", rec)
				authErr = fosite.ErrServerError.WithHint("Internal panic during authorization response generation")
			}
		}()
		// Now we need to get a response. This is the place where the AuthorizeEndpointHandlers kick in and start processing the request.
		// NewAuthorizeResponse is capable of running multiple response type handlers which in turn enables this library
		// to support open id connect.
		h.Log.Printf("🔍 Calling NewAuthorizeResponse with context and session...")
		h.Log.Printf("🔍 Session pointer address: %p", mySessionData)
		h.Log.Printf("🔍 Session GetSubject(): %s", mySessionData.GetSubject())
		response, authErr = h.OAuth2Provider.NewAuthorizeResponse(ctx, ar, mySessionData)
		h.Log.Printf("🔍 NewAuthorizeResponse completed - response: %+v, error: %v", response, authErr)
		if response != nil {
			h.Log.Printf("🔍 Response parameters: %+v", response.GetParameters())
			h.Log.Printf("🔍 Response code (if any): %s", response.GetParameters().Get("code"))
		}
	}()

	// Catch any errors, e.g.:
	// * unknown client
	// * invalid redirect
	// * ...
	if authErr != nil {
		h.Log.Errorf("❌ Error occurred in NewAuthorizeResponse: %v", authErr)
		h.Log.Printf("🔍 Error type: %T", authErr)
		h.Log.Printf("🔍 Error details: %+v", authErr)

		// Try to get more details about the error
		if fositeErr, ok := authErr.(*fosite.RFC6749Error); ok {
			h.Log.Printf("🔍 Fosite error code: %s", fositeErr.ErrorField)
			h.Log.Printf("🔍 Fosite error description: %s", fositeErr.DescriptionField)
			h.Log.Printf("🔍 Fosite error hint: %s", fositeErr.HintField)
		}

		// Record authorization error metrics
		if h.Metrics != nil {
			clientID := ar.GetClient().GetID()
			responseType := ""
			if len(ar.GetResponseTypes()) > 0 {
				responseType = ar.GetResponseTypes()[0]
			}
			h.Metrics.RecordAuthRequest(clientID, responseType, "error")
		}

		h.OAuth2Provider.WriteAuthorizeError(ctx, w, ar, authErr)
		return
	}
	h.Log.Printf("🔍 Sending back response to requestor...")
	h.Log.Printf("🔍 Response details before WriteAuthorizeResponse:")
	h.Log.Printf("🔍 Response headers: %+v", response.GetHeader())
	h.Log.Printf("🔍 Response parameters: %+v", response.GetParameters())
	h.Log.Printf("🔍 Redirect URI from request: %s", ar.GetRedirectURI().String())

	// Add response headers logging after WriteAuthorizeResponse
	h.Log.Printf("🔍 About to call WriteAuthorizeResponse...")

	// Last but not least, send the response!
	h.OAuth2Provider.WriteAuthorizeResponse(ctx, w, ar, response)

	// Record successful authorization metrics
	if h.Metrics != nil {
		clientID := ar.GetClient().GetID()
		responseType := ""
		if len(ar.GetResponseTypes()) > 0 {
			responseType = ar.GetResponseTypes()[0]
		}
		h.Metrics.RecordAuthRequest(clientID, responseType, "success")
	}

	h.Log.Printf("🔍 WriteAuthorizeResponse completed")
	h.Log.Printf("🔍 HTTP response headers after WriteAuthorizeResponse: %+v", w.Header())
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

	// Parse form to handle both query and POST parameters
	if err := r.ParseForm(); err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH] Failed to parse form: %v", err)
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	// Handle PAR (Pushed Authorization Request) - if request_uri is provided, load stored parameters
	requestURI := r.Form.Get("request_uri")
	if requestURI != "" {
		h.Log.Printf("🔍 [PROXY-AUTH] [PAR] Handling request_uri: %s", requestURI)

		// Retrieve the stored PAR request
		parRequest, err := h.Storage.GetPARRequest(r.Context(), requestURI)
		if err != nil {
			h.Log.Errorf("❌ [PROXY-AUTH] [PAR] Failed to retrieve PAR request: %v", err)
			http.Error(w, "Invalid or expired request_uri", http.StatusBadRequest)
			return
		}

		// Validate client_id matches
		formClientID := r.Form.Get("client_id")
		if formClientID != "" && formClientID != parRequest.ClientID {
			h.Log.Errorf("❌ [PROXY-AUTH] [PAR] Client ID mismatch: expected %s, got %s", parRequest.ClientID, formClientID)
			http.Error(w, "client_id does not match the pushed authorization request", http.StatusBadRequest)
			return
		}

		h.Log.Printf("✅ [PROXY-AUTH] [PAR] Retrieved stored parameters for client %s", parRequest.ClientID)

		// Merge stored parameters with current request parameters
		for key, value := range parRequest.Parameters {
			if _, exists := r.Form[key]; !exists {
				r.Form[key] = []string{value}
				h.Log.Printf("🔄 [PROXY-AUTH] [PAR] Added stored parameter: %s = %s", key, value)
			}
		}

		// Set client_id from stored request if not provided
		if formClientID == "" {
			r.Form.Set("client_id", parRequest.ClientID)
			h.Log.Printf("🔄 [PROXY-AUTH] [PAR] Set client_id from stored request: %s", parRequest.ClientID)
		}

		// Clean up the used PAR request (but not for HEAD requests - they should not have side effects)
		if r.Method != http.MethodHead {
			if err := h.Storage.DeletePARRequest(r.Context(), requestURI); err != nil {
				h.Log.Warnf("⚠️ [PROXY-AUTH] [PAR] Failed to delete used PAR request: %v", err)
			} else {
				h.Log.Printf("✅ [PROXY-AUTH] [PAR] Deleted used PAR request: %s", requestURI)
			}
		} else {
			h.Log.Printf("🔍 [PROXY-AUTH] [PAR] Skipping PAR deletion for HEAD request")
		}
	}

	q := r.Form // Use Form instead of URL.Query() to support both GET and POST with PAR
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	h.Log.Printf("🔍 [PROXY-AUTH] ClientID: %s, RedirectURI: %s", clientID, redirectURI)

	// Validate client exists in our storage and keep reference for scope checks
	h.Log.Printf("🔍 [PROXY-AUTH] Validating client exists: %s", clientID)
	client, err := h.Storage.GetClient(r.Context(), clientID)
	if err != nil {
		h.Log.Errorf("❌ [PROXY-AUTH] Client validation failed: %v", err)
		http.Error(w, "unknown or unregistered client_id", http.StatusBadRequest)
		return
	}
	h.Log.Printf("✅ [PROXY-AUTH] Client validation passed")

	var customClient *types.CustomClient
	if cc, ok := client.(*types.CustomClient); ok {
		customClient = cc
	}

	originalState := q.Get("state")
	originalNonce := q.Get("nonce")
	originalIssuerState := q.Get("issuer_state")
	originalCodeChallenge := q.Get("code_challenge")

	var dpopJKT string
	if h.Configuration.DPoP != nil && h.Configuration.DPoP.Enabled {
		var err error
		dpopJKT, err = extractAuthorizeDPoPJKT(r)
		if err != nil {
			h.Log.Errorf("❌ [PROXY-AUTH] Invalid DPoP binding: %v", err)
			http.Error(w, "Invalid DPoP proof", http.StatusBadRequest)
			return
		}
	}

	proxyState := utils.GenerateState()
	proxyNonce := utils.GenerateNonce()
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
	}
	h.Log.Printf("✅ [PROXY-AUTH] Session data stored")

	// Build upstream authorization URL
	authzEndpoint, _ := h.Configuration.UpstreamProvider.Metadata["authorization_endpoint"].(string)
	if authzEndpoint == "" {
		h.Log.Errorf("❌ [PROXY-AUTH] Authorization endpoint not available in metadata")
		http.Error(w, "upstream authorization_endpoint not available", http.StatusBadGateway)
		return
	}
	h.Log.Printf("🔗 [PROXY-AUTH] Upstream auth endpoint: %s", authzEndpoint)

	vals := make(url.Values)
	vals.Set("client_id", h.Configuration.UpstreamProvider.ClientID)
	upstreamRedirectURI := h.Configuration.UpstreamProvider.CallbackURL
	if strings.TrimSpace(upstreamRedirectURI) == "" {
		upstreamRedirectURI = strings.TrimRight(h.Configuration.PublicBaseURL, "/") + "/callback"
		h.Log.Printf("⚠️ [PROXY-AUTH] UPSTREAM_CALLBACK_URL empty; using PublicBaseURL callback: %s", upstreamRedirectURI)
	}
	vals.Set("redirect_uri", upstreamRedirectURI)
	vals.Set("response_type", q.Get("response_type"))

	// Handle claims parameter - use client's registered claims if none provided
	claimsParam := q.Get("claims")
	var upstreamClaims string
	if claimsParam == "" {
		// No claims provided, use client's registered claims
		if customClient != nil {
			clientClaims := customClient.GetClaims()
			if len(clientClaims) > 0 {
				upstreamClaims = h.buildClaimsJSON(clientClaims)
				h.Log.Printf("🔍 [PROXY-AUTH] No claims provided, using client's registered claims: %s", upstreamClaims)
			}
		}
	} else {
		// Parse the claims parameter - could be space-separated or JSON
		upstreamClaims = h.buildClaimsJSON(strings.Fields(claimsParam))
		h.Log.Printf("🔍 [PROXY-AUTH] Forwarding claims to upstream: %s", upstreamClaims)
	}
	if upstreamClaims != "" {
		vals.Set("claims", upstreamClaims)
	}

	// Handle scope parameter - clamp to client's registered scopes
	requestedScopesRaw := q.Get("scope")
	allowedScopes := client.GetScopes()

	if requestedScopesRaw == "" {
		// No scope provided, use client's registered scopes
		if len(allowedScopes) > 0 {
			requestedScopesRaw = strings.Join(allowedScopes, " ")
			h.Log.Printf("🔍 [PROXY-AUTH] No scope provided, using client's registered scopes: %s", requestedScopesRaw)
		} else {
			requestedScopesRaw = "openid"
			h.Log.Printf("🔍 [PROXY-AUTH] No scope provided and client has no registered scopes, using default: %s", requestedScopesRaw)
		}
	}

	requestedScopes := strings.Fields(requestedScopesRaw)

	if len(allowedScopes) > 0 {
		allowedSet := make(map[string]struct{}, len(allowedScopes))
		for _, s := range allowedScopes {
			allowedSet[s] = struct{}{}
		}

		filtered := make([]string, 0, len(requestedScopes))
		removed := make([]string, 0)
		for _, s := range requestedScopes {
			if _, ok := allowedSet[s]; ok {
				filtered = append(filtered, s)
			} else {
				removed = append(removed, s)
			}
		}

		if len(removed) > 0 {
			h.Log.Infof("ℹ️ [PROXY-AUTH] Removing scopes not registered for client %s: %v", clientID, removed)
		}

		if len(filtered) == 0 {
			// If everything was removed, fall back to all allowed scopes to keep request valid
			filtered = allowedScopes
			h.Log.Infof("ℹ️ [PROXY-AUTH] All requested scopes filtered out; defaulting to client's registered scopes: %v", filtered)
		}

		scopeParam := strings.Join(filtered, " ")
		vals.Set("scope", scopeParam)
	} else {
		// No allowed scopes registered; pass through requested scopes as-is
		vals.Set("scope", strings.Join(requestedScopes, " "))
	}

	// Forward authorization_details to upstream (if present) and use it for custom flow detection.
	authorizationDetailsJSON, hasAuthorizationDetails := getAuthorizationDetailsJSON(q)
	if hasAuthorizationDetails {
		vals.Set("authorization_details", authorizationDetailsJSON)
	}

	existingPrompt := q.Get("prompt")
	suppressForcedPrompts := false
	if h.Configuration != nil {
		effectiveScopes := strings.Fields(vals.Get("scope"))

		// Prefer named policies when configured (first match wins).
		if len(h.Configuration.UpstreamPromptPolicies) > 0 {
			for _, rule := range h.Configuration.UpstreamPromptPolicies {
				if !rule.Enabled {
					continue
				}

				if !policyRuleMatches(effectiveScopes, authorizationDetailsJSON, rule) {
					continue
				}

				mode := strings.ToLower(strings.TrimSpace(rule.Mode))
				action := strings.ToLower(strings.TrimSpace(rule.Action))

				switch action {
				case "remove":
					switch mode {
					case "override":
						existingPrompt = ""
						suppressForcedPrompts = true
					default: // set_if_missing
						if existingPrompt == "" {
							existingPrompt = ""
							suppressForcedPrompts = true
						}
					}
				default: // "set"
					policyPrompt := strings.TrimSpace(rule.Prompt)
					if policyPrompt != "" {
						switch mode {
						case "override":
							existingPrompt = policyPrompt
						case "append":
							if existingPrompt == "" {
								existingPrompt = policyPrompt
							} else {
								existingPrompt = policyPrompt + " " + existingPrompt
							}
						default: // set_if_missing
							if existingPrompt == "" && !(customClient != nil && (customClient.ForceAuthentication || customClient.ForceConsent)) {
								existingPrompt = policyPrompt
							}
						}
					}
				}

				h.Log.Printf("🔍 [PROXY-AUTH] Upstream prompt policy matched (name=%s, mode=%s, action=%s), resolved prompt seed: %q", rule.Name, rule.Mode, rule.Action, existingPrompt)
				break
			}
		} else if h.Configuration.UpstreamPromptPolicy.Enabled {
			// Backwards compatible single-policy behavior.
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
				if existingPrompt == "" && !(customClient != nil && (customClient.ForceAuthentication || customClient.ForceConsent)) {
					existingPrompt = policyPrompt
				}
			}

			h.Log.Printf("🔍 [PROXY-AUTH] Upstream prompt policy enabled (mode=%s, isCustom=%t), resolved prompt seed: %q", policy.Mode, isCustom, existingPrompt)
		}
	}

	if ((customClient != nil && (customClient.ForceAuthentication || customClient.ForceConsent)) && !suppressForcedPrompts) || existingPrompt != "" {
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

		if len(promptValues) > 0 {
			promptValue := strings.Join(promptValues, " ")
			vals.Set("prompt", promptValue)
			h.Log.Printf("🔍 [PROXY-AUTH] Applied prompt parameter: %s", promptValue)
		}
	}

	vals.Set("state", proxyState)
	vals.Set("nonce", proxyNonce)
	if originalCodeChallenge != "" {
		vals.Set("code_challenge", proxyCodeChallenge)
		if m := q.Get("code_challenge_method"); m != "" {
			vals.Set("code_challenge_method", m)
		}
	}

	upstreamURL := authzEndpoint + "?" + vals.Encode()
	h.Log.Printf("🔄 [PROXY-AUTH] Redirecting to upstream: %s", upstreamURL)

	http.Redirect(w, r, upstreamURL, http.StatusSeeOther)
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

// handlePushedAuthorizeRequest handles POST requests to /authorize for Pushed Authorization Requests
func (h *AuthorizeHandler) handlePushedAuthorizeRequest(w http.ResponseWriter, r *http.Request) {
	h.Log.Printf("🚀 [PUSHED-AUTHORIZE-REQUEST-HANDLER] Pushed Authorization Request received: %s %s", r.Method, r.URL.String())

	// Parse form data
	if err := r.ParseForm(); err != nil {
		h.Log.Errorf("❌ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Failed to parse form: %v", err)
		http.Error(w, "Invalid form data", http.StatusBadRequest)
		return
	}

	// Extract client_id
	clientID := r.Form.Get("client_id")
	if clientID == "" {
		h.Log.Errorf("❌ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Missing client_id")
		http.Error(w, "Missing client_id", http.StatusBadRequest)
		return
	}

	// Validate client exists
	if _, err := h.Storage.GetClient(r.Context(), clientID); err != nil {
		h.Log.Errorf("❌ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Client validation failed: %v", err)
		http.Error(w, "Unknown client", http.StatusBadRequest)
		return
	}

	// Generate request URI
	requestURI, err := h.generateRequestURI()
	if err != nil {
		h.Log.Errorf("❌ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Failed to generate request URI: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Store PAR request parameters
	parameters := make(map[string]string)
	for key, values := range r.Form {
		if len(values) > 0 {
			parameters[key] = values[0]
		}
	}

	// RFC 9449 §10.1: DPoP on PAR binds the authorization to the proof key
	if h.Configuration.DPoP != nil && h.Configuration.DPoP.Enabled {
		if jkt, err := extractAuthorizeDPoPJKT(r); err != nil {
			h.Log.Errorf("❌ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Invalid DPoP binding: %v", err)
			http.Error(w, "Invalid DPoP proof", http.StatusBadRequest)
			return
		} else if jkt != "" {
			parameters["dpop_jkt"] = jkt
			h.Log.Printf("✅ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Bound PAR to dpop_jkt: %s", jkt)
		}
	}

	parRequest := &types.PARRequest{
		RequestURI: requestURI,
		ClientID:   clientID,
		ExpiresAt:  time.Now().Add(10 * time.Minute), // PAR requests expire in 10 minutes per RFC
		Parameters: parameters,
	}

	// Store in storage
	if err := h.Storage.StorePARRequest(r.Context(), parRequest); err != nil {
		h.Log.Errorf("❌ [PUSHED-AUTHORIZE-REQUEST-HANDLER] Failed to store PAR request: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	h.Log.Printf("✅ [PUSHED-AUTHORIZE-REQUEST-HANDLER] PAR request stored with URI: %s", requestURI)

	// Return response
	response := map[string]interface{}{
		"request_uri": requestURI,
		"expires_in":  600, // 10 minutes in seconds
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	json.NewEncoder(w).Encode(response)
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
