package handlers

import (
	"time"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
	"github.com/ory/fosite/token/jwt"
)

// UpstreamSessionData represents the session data for proxying OAuth2 flows
type UpstreamSessionData struct {
	OriginalIssuerState   string
	OriginalState         string
	OriginalNonce         string
	OriginalRedirectURI   string
	OriginalCodeChallenge string
	ProxyState            string
	ProxyNonce            string
	ProxyCodeChallenge    string
	ClientID              string // Client ID for consent checking
	DPoPJKT               string // RFC 9449 authorization-time DPoP key thumbprint
	RequestURI            string // PAR request_uri; deleted when auth completes
	// Device flow specific fields
	UpstreamDeviceCode      string
	UpstreamUserCode        string
	ProxyDeviceCode         string
	ProxyUserCode           string
	Scope                   string // Requested scope for device flow
	UpstreamVerificationURI string // Browser page from the upstream device response
}

// DeviceCodeMapping represents the mapping data for device codes
type DeviceCodeMapping struct {
	UpstreamDeviceCode string
	Scope              string
}

// userSession builds an OIDC session. subject must be the stable user identifier
// (user.ID) used as the ID Token / UserInfo "sub"; username is the login name.
// authTime is the End-User authentication time (cookie SSO uses the prior login).
// requestedAt is when the authorize request was registered (fosite AuthorizeRequester.GetRequestedAt).
//
// fosite compares AuthTime vs RequestedAt for prompt=login / prompt=none:
//   - prompt=login requires AuthTime >= RequestedAt (fresh re-auth)
//   - prompt=none requires AuthTime <= RequestedAt (no login during this request)
//
// Using time.Now() for RequestedAt after capturing authTime makes AuthTime appear
// microseconds earlier and fails prompt=login.
func userSession(issuer, subject, username string, audience []string, authTime, requestedAt time.Time) *openid.DefaultSession {
	if username == "" {
		username = subject
	}
	now := time.Now().UTC()
	if authTime.IsZero() {
		authTime = now
	}
	if requestedAt.IsZero() {
		// Prefer authTime so prompt=login (AuthTime >= RequestedAt) still holds when
		// the caller did not pass the authorize request timestamp.
		requestedAt = authTime
	}
	return &openid.DefaultSession{
		Claims: &jwt.IDTokenClaims{
			Issuer:    issuer,
			Subject:   subject,
			Audience:  audience,
			ExpiresAt: now.Add(time.Hour * 6),
			IssuedAt:  now,
			// RequestedAt is required for fosite prompt=login/none checks during
			// authorize; stripIDTokenInternalClaims clears it before the ID token
			// is minted so OIDCC does not warn about the non-standard "rat" claim.
			RequestedAt: requestedAt.UTC(),
			AuthTime:    authTime.UTC(),
			Extra:       make(map[string]interface{}),
		},
		Headers: &jwt.Headers{
			Extra: make(map[string]interface{}),
		},
		// CRITICAL: Set Subject and Username at the session level
		// fosite uses these fields for GetSubject() and GetUsername()
		Subject:  subject,
		Username: username,
	}
}

// idTokenInternalExtraKeys must not appear in the ID token. DPoP keys (dpop_jkt/cnf)
// stay so the access-token session remains sender-constrained.
var idTokenInternalExtraKeys = []string{
	"granted_scopes", "upstream_tokens", "upstream_token",
	"attestation", "oidc_claims", "issuer_state",
}

// stripIDTokenInternalClaims removes server-only Extra keys before the ID token is
// minted. Never move these into Headers.Extra — fosite copies Headers into the JWT
// header.
//
// RequestedAt ("rat") is cleared only when fosite will not re-check prompt/max_age
// at ID-token mint time. Clearing it unconditionally breaks prompt=none / max_age
// (AuthTime appears after a zero RequestedAt).
func StripIDTokenInternalClaims(session *openid.DefaultSession, requestForm interface{ Get(string) string }) {
	if session == nil || session.Claims == nil {
		return
	}
	if session.Claims.Extra != nil {
		for _, k := range idTokenInternalExtraKeys {
			delete(session.Claims.Extra, k)
		}
	}
	if session.Headers != nil && session.Headers.Extra != nil {
		for _, k := range idTokenInternalExtraKeys {
			delete(session.Headers.Extra, k)
		}
		delete(session.Headers.Extra, "granted_scopes")
	}

	// Always keep RequestedAt. Fosite re-validates prompt=none / prompt=login / max_age
	// when minting the ID token using session AuthTime vs RequestedAt. The token-endpoint
	// request form usually has no "prompt", so we cannot safely detect when clearing is OK.
	// OIDCC may WARN about the non-standard "rat" claim; that is preferable to FAILUREs.
	_ = requestForm
}

func SessionGrantedScopes(session *openid.DefaultSession) []string {
	if session == nil {
		return nil
	}
	if session.Claims != nil && session.Claims.Extra != nil {
		if scopes := coerceStringSlice(session.Claims.Extra["granted_scopes"]); len(scopes) > 0 {
			return scopes
		}
	}
	if session.Headers != nil && session.Headers.Extra != nil {
		if scopes := coerceStringSlice(session.Headers.Extra["granted_scopes"]); len(scopes) > 0 {
			return scopes
		}
	}
	return nil
}

func SetSessionGrantedScopes(session *openid.DefaultSession, scopes []string) {
	if session == nil {
		return
	}
	if session.Claims == nil {
		session.Claims = &jwt.IDTokenClaims{}
	}
	if session.Claims.Extra == nil {
		session.Claims.Extra = make(map[string]interface{})
	}
	session.Claims.Extra["granted_scopes"] = scopes
}

func coerceStringSlice(v interface{}) []string {
	switch t := v.(type) {
	case []string:
		return append([]string(nil), t...)
	case fosite.Arguments:
		return append([]string(nil), t...)
	case []interface{}:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func newSession() *openid.DefaultSession {
	return userSession("", "", "", []string{}, time.Time{}, time.Time{})
}
