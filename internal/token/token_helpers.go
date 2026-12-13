package token

import (
	"context"
	"net/http"
	"oauth2-server/internal/attestation"
	"strings"

	"github.com/ory/fosite/handler/openid"
	"github.com/ory/fosite/token/jwt"
)

// storeAttestationInSession stores attestation results in session claims
func (h *TokenHandler) storeAttestationInSession(ctx context.Context, session *openid.DefaultSession) {
	attestationResult, hasAttestation := attestation.GetAttestationResult(ctx)
	if !hasAttestation || !attestationResult.Valid {
		h.Log.Debugf("⚠️ Not storing attestation: hasAttestation=%t, valid=%t", hasAttestation, false)
		return
	}
	h.Log.Debugf("🔍 Storing attestation result in session claims: hasAttestation=%t, valid=%t", hasAttestation, attestationResult.Valid)

	if session.Claims == nil {
		session.Claims = &jwt.IDTokenClaims{}
	}
	if session.Claims.Extra == nil {
		session.Claims.Extra = make(map[string]interface{})
	}

	attestationInfo := map[string]interface{}{
		"attestation_verified":    true,
		"attestation_trust_level": attestationResult.TrustLevel,
		"attestation_issued_at":   attestationResult.IssuedAt.Unix(),
		"attestation_expires_at":  attestationResult.ExpiresAt.Unix(),
	}
	fillAttestationInfoFromClaims(attestationInfo, attestationResult.Claims)
	session.Claims.Extra["attestation"] = attestationInfo
	h.Log.Debugf("✅ Stored attestation info in session claims")
}

func fillAttestationInfoFromClaims(attestationInfo map[string]interface{}, claims map[string]interface{}) {
	if claims == nil {
		return
	}
	if keyId, ok := claims["att_device_id"].(string); ok && keyId != "" {
		attestationInfo["attestation_key_id"] = keyId
	} else {
		fillAttestationKeyIDFromIssuer(attestationInfo, claims)
	}
	if hsmBacked, ok := claims["att_hardware_backed"].(bool); ok {
		attestationInfo["hsm_backed"] = hsmBacked
	}
	if bioAuth, ok := claims["att_biometric"].(bool); ok {
		attestationInfo["bio_authenticated"] = bioAuth
	}
}

func fillAttestationKeyIDFromIssuer(attestationInfo map[string]interface{}, claims map[string]interface{}) {
	issuerKeyId, ok := claims["iss"].(string)
	if !ok || !strings.Contains(issuerKeyId, "hsm:") {
		return
	}
	parts := strings.Split(issuerKeyId, ":")
	if len(parts) != 2 {
		return
	}
	attestationInfo["attestation_key_id"] = parts[1]
}

// storeIssuerStateInSession stores issuer_state in session claims if available
func (h *TokenHandler) storeIssuerStateInSession(r *http.Request, session *openid.DefaultSession) {
	// Store issuer_state in session claims if available (for authorization code flow)
	authCode := r.FormValue("code")
	h.Log.Printf("🔍 storeIssuerStateInSession called with authCode: %s", authCode)
	if authCode != "" && h.AuthCodeToStateMap != nil {
		h.Log.Printf("🔍 AuthCodeToStateMap has %d entries", len(*h.AuthCodeToStateMap))
		for k, v := range *h.AuthCodeToStateMap {
			keyPrefix := k
			if len(keyPrefix) > 10 {
				keyPrefix = keyPrefix[:10] + "..."
			}
			valuePrefix := v
			if len(valuePrefix) > 10 {
				valuePrefix = valuePrefix[:10] + "..."
			}
			h.Log.Printf("🔍 Map entry: %s -> %s", keyPrefix, valuePrefix)
		}
		if issuerState, exists := (*h.AuthCodeToStateMap)[authCode]; exists {
			h.Log.Printf("🔍 Found issuer_state in map: %s", issuerState)

			// Initialize claims if nil
			if session.Claims == nil {
				session.Claims = &jwt.IDTokenClaims{}
			}
			if session.Claims.Extra == nil {
				session.Claims.Extra = make(map[string]interface{})
			}

			session.Claims.Extra["issuer_state"] = issuerState
			h.Log.Printf("✅ Stored issuer_state in session claims")
			// Clean up the authorization code mapping
			delete(*h.AuthCodeToStateMap, authCode)
		} else {
			h.Log.Printf("⚠️ issuer_state not found in AuthCodeToStateMap for authCode: %s", authCode)
		}
	} else {
		h.Log.Printf("⚠️ No authCode or AuthCodeToStateMap is nil")
	}
}
