package handlers

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"oauth2-server/internal/cimd"
	"oauth2-server/pkg/config"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
)

func (h *AuthorizeHandler) serveLocalAuthorize(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			h.Log.Errorf("🚨 PANIC in authorization handler: %v", rec)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
		}
	}()

	ctx := r.Context()
	h.Log.Printf("🔍 Authorization request: %s %s", r.Method, r.URL.String())
	r.ParseForm()
	if !h.ensureCIMDClient(ctx, w, r) {
		return
	}
	copyQueryIntoForm(r)
	if !h.mergeAuthorizePAR(ctx, w, r) {
		return
	}
	h.Log.Printf("🔍 Form values: %v", r.Form)

	ar, err := h.OAuth2Provider.NewAuthorizeRequest(ctx, r)
	if err != nil {
		h.Log.Errorf("❌ Error occurred in NewAuthorizeRequest: %v", err)
		if h.Metrics != nil {
			h.Metrics.RecordAuthRequest("unknown", "unknown", "error")
		}
		h.OAuth2Provider.WriteAuthorizeError(ctx, w, ar, err)
		return
	}

	promptNone, promptLogin, maxAge := parseAuthorizePromptAndMaxAge(r)
	username := r.PostForm.Get("username")
	authenticatedUser, authTime, ok := h.authenticateAuthorizeUser(w, r, ar, ctx, username, promptNone, promptLogin, maxAge)
	if !ok {
		return
	}
	grantAuthorizeScopes(ar, r)
	session := h.buildAuthorizeSession(w, r, ar, authenticatedUser, authTime)
	if session == nil {
		return
	}
	h.Log.Printf("✅ Created session for user: %s", username)
	h.logAuthorizeSession(ar, session)
	h.writeLocalAuthorizeResponse(ctx, w, ar, session)
}

func (h *AuthorizeHandler) ensureCIMDClient(ctx context.Context, w http.ResponseWriter, r *http.Request) bool {
	if !h.Configuration.CIMD.Enabled {
		return true
	}
	clientID := r.Form.Get("client_id")
	if clientID == "" || !cimd.IsCIMDClientID(clientID, h.Configuration) {
		return true
	}
	h.Log.Printf("🔍 CIMD: Detected CIMD client_id: %s", clientID)
	if h.Configuration.CIMD.AlwaysRetrieved {
		return h.refreshCIMDClient(ctx, clientID)
	}
	return h.registerMissingCIMDClient(ctx, w, clientID)
}

func (h *AuthorizeHandler) refreshCIMDClient(ctx context.Context, clientID string) bool {
	h.Log.Printf("🔄 CIMD: AlwaysRetrieved enabled, attempting to re-fetch and register metadata for %s", clientID)
	if _, err := cimd.RegisterClientFromMetadata(ctx, h.Configuration, h.Storage, clientID); err != nil {
		h.Log.Warnf("⚠️ CIMD: Failed to re-retrieve metadata for %s: %v", clientID, err)
		return true
	}
	h.Log.Printf("✅ CIMD: Re-retrieved and updated metadata for %s", clientID)
	return true
}

func (h *AuthorizeHandler) registerMissingCIMDClient(ctx context.Context, w http.ResponseWriter, clientID string) bool {
	if _, err := h.Storage.GetClient(ctx, clientID); err == nil {
		return true
	}
	h.Log.Printf("🔄 CIMD: Client %s not found, attempting to fetch and register metadata", clientID)
	if _, err := cimd.RegisterClientFromMetadata(ctx, h.Configuration, h.Storage, clientID); err != nil {
		h.Log.Errorf("❌ CIMD: Failed to register client from metadata %s: %v", clientID, err)
		h.OAuth2Provider.WriteAuthorizeError(ctx, w, nil, fosite.ErrInvalidClient.WithHint("Failed to register client metadata"))
		return false
	}
	h.Log.Printf("✅ CIMD: Registered client %s from metadata", clientID)
	return true
}

func copyQueryIntoForm(r *http.Request) {
	if r.Method != "GET" {
		return
	}
	for key, values := range r.URL.Query() {
		if _, exists := r.Form[key]; !exists {
			r.Form[key] = values
		}
	}
}

func (h *AuthorizeHandler) mergeAuthorizePAR(ctx context.Context, w http.ResponseWriter, r *http.Request) bool {
	requestURI := r.Form.Get("request_uri")
	if requestURI == "" {
		return true
	}
	h.Log.Printf("🔍 [PAR] Handling request_uri: %s", requestURI)
	parRequest, err := h.Storage.GetPARRequest(ctx, requestURI)
	if err != nil {
		h.Log.Errorf("❌ [PAR] Failed to retrieve PAR request: %v", err)
		http.Error(w, "Invalid or expired request_uri", http.StatusBadRequest)
		return false
	}
	clientID := r.Form.Get("client_id")
	if clientID != "" && clientID != parRequest.ClientID {
		h.Log.Errorf("❌ [PAR] Client ID mismatch: expected %s, got %s", parRequest.ClientID, clientID)
		http.Error(w, "client_id does not match the pushed authorization request", http.StatusBadRequest)
		return false
	}
	h.Log.Printf("✅ [PAR] Retrieved stored parameters for client %s", parRequest.ClientID)
	h.mergePARParameters(r, parRequest.Parameters)
	if clientID == "" {
		r.Form.Set("client_id", parRequest.ClientID)
		h.Log.Printf("🔄 [PAR] Set client_id from stored request: %s", parRequest.ClientID)
	}
	// Parameters are now on the form. Drop request_uri so fosite does not
	// treat this as its own PAR session (that store is not used here).
	dropConsumedRequestURI(r)
	h.deleteUsedPARRequest(ctx, r, requestURI)
	return true
}

// dropConsumedRequestURI removes a PAR request_uri after its parameters have
// been copied onto the form.
func dropConsumedRequestURI(r *http.Request) {
	r.Form.Del("request_uri")
	r.PostForm.Del("request_uri")
}

func (h *AuthorizeHandler) mergePARParameters(r *http.Request, parameters map[string]string) {
	// PAR parameters take precedence over front-channel duplicates (FAPI2 / RFC 9126).
	clientID := r.Form.Get("client_id")
	requestURI := r.Form.Get("request_uri")
	merged := make(url.Values)
	for key, value := range parameters {
		merged.Set(key, value)
		h.Log.Printf("🔄 [PAR] Applied stored parameter: %s = %s", key, value)
	}
	if clientID != "" {
		merged.Set("client_id", clientID)
	}
	if requestURI != "" {
		merged.Set("request_uri", requestURI)
	}
	r.Form = merged
	r.PostForm = merged
}

func (h *AuthorizeHandler) deleteUsedPARRequest(ctx context.Context, r *http.Request, requestURI string) {
	if r.Method == http.MethodHead {
		h.Log.Printf("🔍 [PAR] Skipping PAR deletion for HEAD request")
		return
	}
	if err := h.Storage.DeletePARRequest(ctx, requestURI); err != nil {
		h.Log.Warnf("⚠️ [PAR] Failed to delete used PAR request: %v", err)
		return
	}
	h.Log.Printf("✅ [PAR] Deleted used PAR request: %s", requestURI)
}

func parseAuthorizePromptAndMaxAge(r *http.Request) (promptNone, promptLogin bool, maxAge int64) {
	prompt := r.Form.Get("prompt")
	if prompt == "" {
		prompt = r.URL.Query().Get("prompt")
	}
	for _, p := range strings.Fields(prompt) {
		switch p {
		case "none":
			promptNone = true
		case "login":
			promptLogin = true
		}
	}
	return promptNone, promptLogin, parseAuthorizeMaxAge(r)
}

func parseAuthorizeMaxAge(r *http.Request) int64 {
	maxAgeStr := r.Form.Get("max_age")
	if maxAgeStr == "" {
		maxAgeStr = r.URL.Query().Get("max_age")
	}
	if maxAgeStr == "" {
		return -1
	}
	v, err := strconv.ParseInt(maxAgeStr, 10, 64)
	if err != nil {
		return -1
	}
	return v
}

func (h *AuthorizeHandler) authenticateAuthorizeUser(w http.ResponseWriter, r *http.Request, ar fosite.AuthorizeRequester, ctx context.Context, username string, promptNone, promptLogin bool, maxAge int64) (*config.UserConfig, time.Time, bool) {
	if username != "" {
		return h.authenticateFormUser(w, r, ar, username)
	}
	user, authTime := h.authenticateBrowserSSO(r, promptLogin, maxAge)
	if user != nil {
		return user, authTime, true
	}
	if promptNone {
		h.Log.Printf("⚠️ prompt=none but no authenticated browser session — login_required")
		h.OAuth2Provider.WriteAuthorizeError(ctx, w, ar, fosite.ErrLoginRequired)
		return nil, time.Time{}, false
	}
	h.showAuthorizationTemplate(w, r, ar, "", false)
	return nil, time.Time{}, false
}

func (h *AuthorizeHandler) authenticateFormUser(w http.ResponseWriter, r *http.Request, ar fosite.AuthorizeRequester, username string) (*config.UserConfig, time.Time, bool) {
	user := h.userByUsername(username)
	if user == nil {
		h.Log.Errorf("❌ Invalid username: %s", username)
		h.showAuthorizationTemplate(w, r, ar, "Invalid username or password", false)
		return nil, time.Time{}, false
	}
	authTime := time.Now().UTC()
	h.writeBrowserLoginSession(w, user.ID, user.Username, authTime)
	h.Log.Printf("✅ User authenticated: %s (id=%s)", user.Username, user.ID)
	return user, authTime, true
}

func (h *AuthorizeHandler) authenticateBrowserSSO(r *http.Request, promptLogin bool, maxAge int64) (*config.UserConfig, time.Time) {
	existingLogin := h.readBrowserLoginSession(r)
	if existingLogin == nil || promptLogin {
		return nil, time.Time{}
	}
	if maxAge >= 0 && time.Since(existingLogin.AuthTime) > time.Duration(maxAge)*time.Second {
		return nil, time.Time{}
	}
	user := h.userByUsernameOrID(existingLogin.Username, existingLogin.UserID)
	if user == nil {
		return nil, time.Time{}
	}
	h.Log.Printf("✅ Browser SSO session for %s (auth_time=%s)", user.Username, existingLogin.AuthTime.Format(time.RFC3339))
	return user, existingLogin.AuthTime
}

func (h *AuthorizeHandler) userByUsername(username string) *config.UserConfig {
	for i := range h.Configuration.Users {
		if h.Configuration.Users[i].Username == username {
			return &h.Configuration.Users[i]
		}
	}
	return nil
}

func (h *AuthorizeHandler) userByUsernameOrID(username, userID string) *config.UserConfig {
	for i := range h.Configuration.Users {
		if h.Configuration.Users[i].Username == username || h.Configuration.Users[i].ID == userID {
			return &h.Configuration.Users[i]
		}
	}
	return nil
}

func grantAuthorizeScopes(ar fosite.AuthorizeRequester, r *http.Request) {
	scopeParam := r.Form.Get("scope")
	if scopeParam == "" {
		ar.GrantScope("openid")
		return
	}
	for _, scope := range strings.Split(scopeParam, " ") {
		if scope != "" {
			ar.GrantScope(scope)
		}
	}
}

func (h *AuthorizeHandler) buildAuthorizeSession(w http.ResponseWriter, r *http.Request, ar fosite.AuthorizeRequester, user *config.UserConfig, authTime time.Time) *openid.DefaultSession {
	subject := user.ID
	if subject == "" {
		subject = user.Username
	}
	clientID := ar.GetClient().GetID()
	session := userSession(h.Configuration.PublicBaseURL, subject, user.Username, []string{clientID}, authTime, ar.GetRequestedAt())
	if nonce := formOrQuery(r, "nonce"); nonce != "" {
		session.Claims.Nonce = nonce
	}
	if session.Claims.Extra == nil {
		session.Claims.Extra = make(map[string]interface{})
	}
	session.Claims.Extra["granted_scopes"] = ar.GetGrantedScopes()
	if !h.bindAuthorizeDPoP(w, r, session) {
		return nil
	}
	h.grantProfileFromEssentialClaims(r, ar, session)
	if issuerState := formOrQuery(r, "issuer_state"); issuerState != "" {
		session.Claims.Extra["issuer_state"] = issuerState
		h.Log.Printf("🔍 Stored issuer state in session: %s", issuerState)
	}
	return session
}

func formOrQuery(r *http.Request, key string) string {
	value := r.Form.Get(key)
	if value == "" {
		return r.URL.Query().Get(key)
	}
	return value
}

func (h *AuthorizeHandler) bindAuthorizeDPoP(w http.ResponseWriter, r *http.Request, session *openid.DefaultSession) bool {
	if h.Configuration.DPoP == nil || !h.Configuration.DPoP.Enabled {
		return true
	}
	jkt, err := ExtractAuthorizeDPoPJKT(r)
	if err != nil {
		h.Log.Errorf("❌ Invalid DPoP binding on authorize: %v", err)
		http.Error(w, "Invalid DPoP proof", http.StatusBadRequest)
		return false
	}
	if jkt == "" {
		return true
	}
	session.Claims.Extra["dpop_jkt"] = jkt
	h.Log.Printf("✅ Stored dpop_jkt authorization binding: %s", jkt)
	return true
}

func (h *AuthorizeHandler) grantProfileFromEssentialClaims(r *http.Request, ar fosite.AuthorizeRequester, session *openid.DefaultSession) {
	if !claimsRequestsUserInfoProfile(r.Form.Get("claims")) {
		return
	}
	ar.GrantScope("profile")
	session.Claims.Extra["granted_scopes"] = ar.GetGrantedScopes()
	h.Log.Printf("✅ Granted profile scope from essential userinfo claims request")
}

func (h *AuthorizeHandler) logAuthorizeSession(ar fosite.AuthorizeRequester, session *openid.DefaultSession) {
	h.Log.Printf("🔍 Session subject: %s", session.Claims.Subject)
	h.Log.Printf("🔍 Session issuer: %s", session.Claims.Issuer)
	h.Log.Printf("🔍 About to create authorization response...")
	h.Log.Printf("🔍 Granted scopes: %v", ar.GetGrantedScopes())
	h.Log.Printf("🔍 Session subject: %s", session.Claims.Subject)
	h.Log.Printf("🔍 Session issuer: %s", session.Claims.Issuer)
	h.Log.Printf("🔍 Debugging session data before NewAuthorizeResponse:")
	h.Log.Printf("🔍 Session type: %T", session)
	h.Log.Printf("🔍 Session Claims: %+v", session.Claims)
	h.Log.Printf("🔍 Session Headers: %+v", session.Headers)
	h.Log.Printf("🔍 Authorization request details:")
	h.Log.Printf("🔍 AR Client: %+v", ar.GetClient())
	h.Log.Printf("🔍 AR ResponseTypes: %+v", ar.GetResponseTypes())
	h.Log.Printf("🔍 AR GrantedScopes: %+v", ar.GetGrantedScopes())
	h.Log.Printf("🔍 AR RequestedScopes: %+v", ar.GetRequestedScopes())
	h.Log.Printf("🔍 AR RedirectURI: %s", ar.GetRedirectURI())
}

func (h *AuthorizeHandler) writeLocalAuthorizeResponse(ctx context.Context, w http.ResponseWriter, ar fosite.AuthorizeRequester, session *openid.DefaultSession) {
	response, authErr := h.newAuthorizeResponseSafe(ctx, ar, session)
	if authErr != nil {
		h.logAuthorizeResponseError(ar, authErr)
		h.recordAuthorizeOutcome(ar, "error")
		h.OAuth2Provider.WriteAuthorizeError(ctx, w, ar, authErr)
		return
	}
	// RFC 9207 — include iss in the authorization response
	issuer := strings.TrimRight(h.Configuration.PublicBaseURL, "/")
	if issuer != "" {
		response.AddParameter("iss", issuer)
	}
	h.Log.Printf("🔍 Sending back response to requestor...")
	h.Log.Printf("🔍 Response details before WriteAuthorizeResponse:")
	h.Log.Printf("🔍 Response headers: %+v", response.GetHeader())
	h.Log.Printf("🔍 Response parameters: %+v", response.GetParameters())
	h.Log.Printf("🔍 Redirect URI from request: %s", ar.GetRedirectURI().String())
	h.Log.Printf("🔍 About to call WriteAuthorizeResponse...")
	h.OAuth2Provider.WriteAuthorizeResponse(ctx, w, ar, response)
	h.recordAuthorizeOutcome(ar, "success")
	h.Log.Printf("🔍 WriteAuthorizeResponse completed")
	h.Log.Printf("🔍 HTTP response headers after WriteAuthorizeResponse: %+v", w.Header())
}

func (h *AuthorizeHandler) newAuthorizeResponseSafe(ctx context.Context, ar fosite.AuthorizeRequester, session *openid.DefaultSession) (response fosite.AuthorizeResponder, authErr error) {
	defer func() {
		if rec := recover(); rec != nil {
			h.Log.Errorf("🚨 PANIC in NewAuthorizeResponse: %v", rec)
			authErr = fosite.ErrServerError.WithHint("Internal panic during authorization response generation")
		}
	}()
	h.Log.Printf("🔍 Calling NewAuthorizeResponse with context and session...")
	h.Log.Printf("🔍 Session pointer address: %p", session)
	h.Log.Printf("🔍 Session GetSubject(): %s", session.GetSubject())
	response, authErr = h.OAuth2Provider.NewAuthorizeResponse(ctx, ar, session)
	h.Log.Printf("🔍 NewAuthorizeResponse completed - response: %+v, error: %v", response, authErr)
	if response != nil {
		h.Log.Printf("🔍 Response parameters: %+v", response.GetParameters())
		h.Log.Printf("🔍 Response code (if any): %s", response.GetParameters().Get("code"))
	}
	return response, authErr
}

func (h *AuthorizeHandler) logAuthorizeResponseError(ar fosite.AuthorizeRequester, authErr error) {
	h.Log.Errorf("❌ Error occurred in NewAuthorizeResponse: %v", authErr)
	h.Log.Printf("🔍 Error type: %T", authErr)
	h.Log.Printf("🔍 Error details: %+v", authErr)
	fositeErr, ok := authErr.(*fosite.RFC6749Error)
	if !ok {
		return
	}
	h.Log.Printf("🔍 Fosite error code: %s", fositeErr.ErrorField)
	h.Log.Printf("🔍 Fosite error description: %s", fositeErr.DescriptionField)
	h.Log.Printf("🔍 Fosite error hint: %s", fositeErr.HintField)
}

func (h *AuthorizeHandler) recordAuthorizeOutcome(ar fosite.AuthorizeRequester, status string) {
	if h.Metrics == nil {
		return
	}
	responseType := ""
	if types := ar.GetResponseTypes(); len(types) > 0 {
		responseType = types[0]
	}
	h.Metrics.RecordAuthRequest(ar.GetClient().GetID(), responseType, status)
}
