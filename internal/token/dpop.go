package token

import (
	"encoding/json"
	"errors"
	"net/http"
	"oauth2-server/internal/dpop"
	"oauth2-server/internal/handlers"

	"github.com/ory/fosite"
)

func (h *TokenHandler) getDPoPVerifier() *dpop.Verifier {
	skew := 120
	nonceRequired := false
	if h.Configuration != nil && h.Configuration.DPoP != nil {
		if h.Configuration.DPoP.MaxClockSkewSeconds > 0 {
			skew = h.Configuration.DPoP.MaxClockSkewSeconds
		}
		nonceRequired = h.Configuration.DPoP.NonceRequired
	}
	return handlers.SharedDPoPVerifier(skew, nonceRequired)
}

func (h *TokenHandler) dpopEnabled() bool {
	return h.Configuration != nil && h.Configuration.DPoP != nil && h.Configuration.DPoP.Enabled
}

func (h *TokenHandler) dpopRequired() bool {
	// When DPoP is enabled, require proofs at the token endpoint (FAPI2 sender-constrain).
	// DPOP_REQUIRED=false still requires a proof if one is enabled on this AS.
	if !h.dpopEnabled() {
		return false
	}
	return true
}

func (h *TokenHandler) dpopNonceRequired() bool {
	return h.dpopEnabled() && h.Configuration.DPoP.NonceRequired
}

// handlers.WriteUseDPoPNonce writes RFC 9449 §8 use_dpop_nonce error response.
func (h *TokenHandler) processDPoPForTokenRequest(r *http.Request, session fosite.Session, boundJKT string) (jkt string, err error) {
	proofHeader := r.Header.Get(dpop.HeaderName)
	needsProof := h.dpopRequired() || boundJKT != ""

	if proofHeader == "" {
		if needsProof {
			return "", fosite.ErrInvalidRequest.WithHint("DPoP proof is required (RFC 9449)")
		}
		return "", nil
	}
	if !h.dpopEnabled() {
		h.Log.Debugf("⚠️ DPoP header present but DPOP_ENABLED=false — ignoring")
		return "", nil
	}

	baseURL := h.Configuration.GetEffectiveBaseURL(r)
	htu := dpop.HTTPURIFromRequest(baseURL, r)
	verifier := h.getDPoPVerifier()
	proof, verr := verifier.VerifyWithOptions(proofHeader, r.Method, htu, dpop.VerifyOptions{
		RequireNonce: h.dpopNonceRequired(),
	})
	if verr != nil {
		if errors.Is(verr, dpop.ErrUseNonce) {
			return "", handlers.ErrUseDPoPNonce
		}
		h.Log.Errorf("❌ DPoP proof validation failed: %v", verr)
		return "", fosite.ErrInvalidRequest.WithHint("Invalid DPoP proof").WithDebug(verr.Error())
	}

	if boundJKT != "" && proof.JKT != boundJKT {
		// Refresh may present a new DPoP key (suite regenerates); rebind below.
		if r.FormValue("grant_type") != "refresh_token" {
			return "", fosite.ErrInvalidGrant.WithHint("DPoP proof key does not match authorization binding (dpop_jkt)")
		}
		h.Log.Infof("ℹ️ DPoP refresh with new jkt (was %s, now %s) — rebinding", boundJKT, proof.JKT)
	}

	if err := handlers.StoreDPoPJKTInSession(session, proof.JKT); err != nil {
		return "", fosite.ErrServerError.WithDebug(err.Error())
	}
	h.Log.Debugf("✅ DPoP proof accepted, jkt=%s", proof.JKT)
	return proof.JKT, nil
}

func (h *TokenHandler) lookupBoundDPoPJKT(r *http.Request, session fosite.Session) string {
	if jkt := handlers.GetDPoPJKTFromSession(session); jkt != "" {
		return jkt
	}
	if r.FormValue("grant_type") == "authorization_code" && h.AuthCodeToDPoPJKTMap != nil {
		if code := r.FormValue("code"); code != "" {
			if jkt, ok := (*h.AuthCodeToDPoPJKTMap)[code]; ok {
				return jkt
			}
		}
	}
	return ""
}

// applyProxyDPoP validates DPoP for proxy mint paths and returns the bound jkt.
// On error it writes the HTTP response and returns ok=false.
func (h *TokenHandler) applyProxyDPoP(w http.ResponseWriter, r *http.Request, session fosite.Session) (jkt string, ok bool) {
	boundJKT := h.lookupBoundDPoPJKT(r, session)
	jkt, err := h.processDPoPForTokenRequest(r, session, boundJKT)
	if err != nil {
		if errors.Is(err, handlers.ErrUseDPoPNonce) {
			handlers.WriteUseDPoPNonce(w, h.getDPoPVerifier())
			return "", false
		}
		h.Log.Errorf("❌ DPoP processing failed: %v", err)
		w.Header().Set("Content-Type", "application/json")
		status := http.StatusBadRequest
		code := "invalid_request"
		desc := "Invalid DPoP proof"
		var rfcErr *fosite.RFC6749Error
		if errors.As(err, &rfcErr) {
			if rfcErr.CodeField > 0 {
				status = rfcErr.CodeField
			}
			if rfcErr.ErrorField != "" {
				code = rfcErr.ErrorField
			}
			if rfcErr.HintField != "" {
				desc = rfcErr.HintField
			}
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             code,
			"error_description": desc,
		})
		return "", false
	}
	return jkt, true
}

// setDPoPNonceResponseHeader offers a fresh nonce for subsequent proofs (RFC 9449 §8.2).
func (h *TokenHandler) setDPoPNonceResponseHeader(w http.ResponseWriter, jkt string) {
	if jkt == "" {
		return
	}
	w.Header().Set("DPoP-Nonce", h.getDPoPVerifier().Nonces.Issue())
}
