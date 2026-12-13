package handlers

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"oauth2-server/internal/attestation"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
)

func (h *IntrospectionHandler) handlePrivilegedIntrospectionWithAttestation(w http.ResponseWriter, r *http.Request, attestedClientID string) {
	tokenValue := r.FormValue("token")
	if tokenValue == "" {
		h.Log.Errorf("❌ No token provided for privileged introspection")
		http.Error(w, "invalid_request: missing token", http.StatusBadRequest)
		return
	}
	h.Log.Debugf("🔄 Creating privileged introspection request for attested client: %s", attestedClientID)
	h.logTokenClaims(tokenValue)

	localReq, err := h.newLocalIntrospectionHTTPRequest(r, tokenValue)
	if err != nil {
		h.Log.Errorf("❌ Failed to create privileged introspection request: %v", err)
		http.Error(w, "failed to create privileged introspection request", http.StatusInternalServerError)
		return
	}
	if !h.setPrivilegedIntrospectionAuth(w, localReq) {
		return
	}
	h.runCapturedIntrospection(w, localReq, attestedClientID, true)
}

func (h *IntrospectionHandler) handleLocalIntrospectionWithCredentials(w http.ResponseWriter, r *http.Request, clientID string) {
	tokenValue := r.FormValue("token")
	if tokenValue == "" {
		h.Log.Errorf("❌ No token provided for local introspection")
		http.Error(w, "invalid_request: missing token", http.StatusBadRequest)
		return
	}
	h.Log.Debugf("🔄 Creating local introspection request for JWT-authenticated client: %s", clientID)
	h.logTokenClaims(tokenValue)

	localReq, err := h.newLocalIntrospectionHTTPRequest(r, tokenValue)
	if err != nil {
		h.Log.Errorf("❌ Failed to create local introspection request: %v", err)
		http.Error(w, "failed to create local introspection request", http.StatusInternalServerError)
		return
	}
	secret, ok := GetClientSecret(r.Context(), clientID, h.Storage, h.SecretManager)
	if !ok {
		h.Log.Errorf("❌ No stored credentials found for client: %s", clientID)
		h.handleManualIntrospection(w, r, clientID)
		return
	}
	localReq.SetBasicAuth(clientID, secret)
	h.Log.Debugf("✅ Used stored credentials for basic auth in local introspection")
	h.runCapturedIntrospection(w, localReq, "", false)
}

func (h *IntrospectionHandler) newLocalIntrospectionHTTPRequest(r *http.Request, tokenValue string) (*http.Request, error) {
	localForm := make(url.Values)
	localForm.Set("token", tokenValue)
	if tokenTypeHint := r.FormValue("token_type_hint"); tokenTypeHint != "" {
		localForm.Set("token_type_hint", tokenTypeHint)
	}
	localReq, err := http.NewRequest("POST", "http://localhost:8080/introspect", strings.NewReader(localForm.Encode()))
	if err != nil {
		return nil, err
	}
	localReq = localReq.WithContext(r.Context())
	localReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	localReq.PostForm = localForm
	return localReq, nil
}

func (h *IntrospectionHandler) setPrivilegedIntrospectionAuth(w http.ResponseWriter, localReq *http.Request) bool {
	privilegedClientID := h.Config.Security.PrivilegedClientID
	if privilegedClientID == "" {
		h.Log.Errorf("❌ No privileged client configured")
		http.Error(w, "server configuration error", http.StatusInternalServerError)
		return false
	}
	privilegedClientSecret, exists := h.PrivilegedClientSecrets[privilegedClientID]
	if !exists {
		h.Log.Errorf("❌ Privileged client secret not found for client: %s", privilegedClientID)
		http.Error(w, "server configuration error", http.StatusInternalServerError)
		return false
	}
	localReq.SetBasicAuth(privilegedClientID, privilegedClientSecret)
	h.Log.Debugf("✅ Using privileged client %s for introspection", privilegedClientID)
	return true
}

func (h *IntrospectionHandler) runCapturedIntrospection(w http.ResponseWriter, localReq *http.Request, attestedClientID string, privileged bool) {
	ctx := localReq.Context()
	ir, err := h.OAuth2Provider.NewIntrospectionRequest(ctx, localReq, newSession())
	if err != nil {
		if privileged {
			h.Log.Errorf("❌ Error creating privileged introspection request: %v", err)
		} else {
			h.Log.Errorf("❌ Error creating local introspection request: %v", err)
		}
		h.OAuth2Provider.WriteIntrospectionError(ctx, w, err)
		return
	}
	h.logCapturedIntrospectionSession(ir, privileged)
	capture := newResponseCapture(w)
	h.OAuth2Provider.WriteIntrospectionResponse(ctx, capture, ir)
	h.writeEnrichedCapturedIntrospection(w, capture, ir, attestedClientID, privileged)
}

func (h *IntrospectionHandler) logCapturedIntrospectionSession(ir fosite.IntrospectionResponder, privileged bool) {
	resp, ok := ir.(*fosite.IntrospectionResponse)
	if !ok {
		return
	}
	session := resp.AccessRequester.GetSession()
	ds, ok := session.(*openid.DefaultSession)
	if !ok {
		return
	}
	if privileged {
		h.Log.Debugf("🔍 Privileged Introspection Session Subject: '%s'", ds.GetSubject())
	} else {
		h.Log.Debugf("🔍 Introspection Session Subject: '%s'", ds.GetSubject())
	}
	if ds.Claims == nil {
		if privileged {
			h.Log.Debugf("🔍 Privileged Introspection Session has no Claims")
		} else {
			h.Log.Debugf("🔍 Introspection Session has no Claims")
		}
		return
	}
	if privileged {
		h.Log.Debugf("🔍 Privileged Introspection Session Extra Claims: %+v", ds.Claims.Extra)
		for key, value := range ds.Claims.Extra {
			h.Log.Debugf("🔍 Privileged Introspection Session Extra Claim [%s]: %v", key, value)
		}
		return
	}
	h.Log.Debugf("🔍 Introspection Session Extra Claims: %+v", ds.Claims.Extra)
	for key, value := range ds.Claims.Extra {
		h.Log.Debugf("🔍 Introspection Session Extra Claim [%s]: %v", key, value)
	}
}

func (h *IntrospectionHandler) writeEnrichedCapturedIntrospection(w http.ResponseWriter, capture *responseCapture, ir fosite.IntrospectionResponder, attestedClientID string, privileged bool) {
	var response map[string]interface{}
	if err := json.Unmarshal(capture.body.Bytes(), &response); err != nil {
		if privileged {
			h.Log.Errorf("❌ Error parsing privileged introspection response: %v", err)
		} else {
			h.Log.Errorf("❌ Error parsing local introspection response: %v", err)
		}
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if privileged {
		h.Log.Debugf("🔍 Privileged Introspection Response Keys: %v", getMapKeysInterface(response))
		for key, value := range response {
			h.Log.Debugf("🔍 Privileged Response [%s]: %v", key, value)
		}
	} else {
		h.Log.Debugf("🔍 Introspection Response Keys: %v", getMapKeysInterface(response))
		for key, value := range response {
			h.Log.Debugf("🔍 Response [%s]: %v", key, value)
		}
	}
	h.enrichActiveCapturedIntrospection(response, ir, attestedClientID, privileged)
	if privileged {
		h.Log.Debugf("🔍 Final privileged response before encoding: %+v", response)
	} else {
		h.Log.Debugf("🔍 Final response before encoding: %+v", response)
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(capture.statusCode)
	json.NewEncoder(w).Encode(response)
}

func (h *IntrospectionHandler) enrichActiveCapturedIntrospection(response map[string]interface{}, ir fosite.IntrospectionResponder, attestedClientID string, privileged bool) {
	active, ok := response["active"].(bool)
	if !ok || !active {
		if privileged {
			h.Log.Errorf("⚠️ Token is not active (active=%t, ok=%t)", active, ok)
		} else {
			h.Log.Debugf("⚠️ Token is not active (active=%t, ok=%t)", active, ok)
		}
		return
	}
	h.Log.Debugf("🔍 Token is active, checking for issuer_state and attestation")
	if attestedClientID != "" {
		response["attested_client_id"] = attestedClientID
		h.Log.Debugf("🔍 Added attested client ID to response: %s", attestedClientID)
	}
	h.copyIntrospectionExtraClaims(response, ir, privileged)
	h.addScopeIfMissing(response, ir)
	if privileged {
		h.Log.Debugf("✅ Attestation and issuer_state info added from privileged introspection session")
	} else {
		h.Log.Debugf("✅ Attestation and issuer_state info added from introspection session")
	}
}

func (h *IntrospectionHandler) copyIntrospectionExtraClaims(response map[string]interface{}, ir fosite.IntrospectionResponder, privileged bool) {
	resp, ok := ir.(*fosite.IntrospectionResponse)
	if !ok {
		return
	}
	session := resp.AccessRequester.GetSession()
	ds, ok := session.(*openid.DefaultSession)
	if !ok || ds.Claims == nil || ds.Claims.Extra == nil {
		return
	}
	for key, value := range ds.Claims.Extra {
		response[key] = value
		if privileged {
			h.Log.Debugf("🔍 Added extra claim to privileged response [%s]: %v", key, value)
		} else {
			h.Log.Debugf("🔍 Added extra claim to response [%s]: %v", key, value)
		}
	}
}

func (h *IntrospectionHandler) handleManualIntrospection(w http.ResponseWriter, r *http.Request, clientID string) {
	tokenValue := r.FormValue("token")
	if tokenValue == "" {
		h.Log.Errorf("❌ No token provided for manual introspection")
		http.Error(w, "invalid_request: missing token", http.StatusBadRequest)
		return
	}
	h.Log.Debugf("🔍 Performing manual introspection for token from client: %s", clientID)
	claims, ok := h.decodeManualIntrospectionClaims(w, tokenValue)
	if !ok {
		return
	}
	now := time.Now().Unix()
	var exp int64
	if expVal, ok := claims["exp"].(float64); ok {
		exp = int64(expVal)
	}
	active := exp == 0 || exp > now
	response := map[string]interface{}{"active": active}
	if active {
		copyActiveJWTClaimsToIntrospection(response, claims, exp)
		attachManualAttestationInfo(response, r)
	}
	h.Log.Debugf("✅ Manual introspection completed - Active: %t", active)
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(response)
}

func (h *IntrospectionHandler) decodeManualIntrospectionClaims(w http.ResponseWriter, tokenValue string) (map[string]interface{}, bool) {
	parts := strings.Split(tokenValue, ".")
	if len(parts) != 3 {
		h.Log.Errorf("❌ Invalid JWT format for manual introspection")
		writeManualInactiveToken(w)
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		h.Log.Errorf("❌ Error decoding JWT payload: %v", err)
		writeManualInactiveToken(w)
		return nil, false
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		h.Log.Errorf("❌ Error parsing JWT claims: %v", err)
		writeManualInactiveToken(w)
		return nil, false
	}
	return claims, true
}

func writeManualInactiveToken(w http.ResponseWriter) {
	response := map[string]interface{}{
		"active": false,
		"error":  "invalid_token",
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(response)
}

func copyActiveJWTClaimsToIntrospection(response, claims map[string]interface{}, exp int64) {
	copyStringClaim(response, claims, "sub")
	copyStringClaim(response, claims, "iss")
	copyStringClaim(response, claims, "aud")
	if clientId, ok := claims["client_id"].(string); ok {
		response["client_id"] = clientId
	}
	copyStringClaim(response, claims, "scope")
	copyStringClaim(response, claims, "token_type")
	if exp > 0 {
		response["exp"] = exp
	}
	if iat, ok := claims["iat"].(float64); ok {
		response["iat"] = int64(iat)
	}
	if issuerState, exists := claims["issuer_state"]; exists {
		response["issuer_state"] = issuerState
	}
}

func copyStringClaim(response, claims map[string]interface{}, key string) {
	if v, ok := claims[key].(string); ok {
		response[key] = v
	}
}

func attachManualAttestationInfo(response map[string]interface{}, r *http.Request) {
	attestationResult, hasAttestation := attestation.GetAttestationResult(r.Context())
	if !hasAttestation || !attestationResult.Valid {
		return
	}
	attestationInfo := map[string]interface{}{
		"attestation_verified":    true,
		"attestation_trust_level": attestationResult.TrustLevel,
		"attestation_issued_at":   attestationResult.IssuedAt.Unix(),
		"attestation_expires_at":  attestationResult.ExpiresAt.Unix(),
	}
	fillManualAttestationClaims(attestationInfo, attestationResult.Claims)
	response["attestation"] = attestationInfo
}

func fillManualAttestationClaims(attestationInfo map[string]interface{}, claims map[string]interface{}) {
	if claims == nil {
		return
	}
	if keyId, ok := claims["att_device_id"].(string); ok && keyId != "" {
		attestationInfo["attestation_key_id"] = keyId
	} else if issuerKeyId, ok := claims["iss"].(string); ok && strings.Contains(issuerKeyId, "hsm:") {
		parts := strings.Split(issuerKeyId, ":")
		if len(parts) == 2 {
			attestationInfo["attestation_key_id"] = parts[1]
		}
	}
	if hsmBacked, ok := claims["att_hardware_backed"].(bool); ok {
		attestationInfo["hsm_backed"] = hsmBacked
	}
	if bioAuth, ok := claims["att_biometric"].(bool); ok {
		attestationInfo["bio_authenticated"] = bioAuth
	}
}
