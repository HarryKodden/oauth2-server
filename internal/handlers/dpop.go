package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"oauth2-server/internal/dpop"
	"strings"
	"sync"
	"time"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
	"github.com/ory/fosite/handler/rfc8693"
	"github.com/ory/fosite/token/jwt"
)

var (
	dpopVerifierOnce sync.Once
	dpopVerifier     *dpop.Verifier
	// ErrUseDPoPNonce is a sentinel checked by token handlers to emit the RFC nonce challenge.
	ErrUseDPoPNonce = errors.New("use_dpop_nonce")
)

func SharedDPoPVerifier(maxSkewSeconds int, nonceRequired bool) *dpop.Verifier {
	dpopVerifierOnce.Do(func() {
		skew := 2 * time.Minute
		if maxSkewSeconds > 0 {
			skew = time.Duration(maxSkewSeconds) * time.Second
		}
		dpopVerifier = dpop.NewVerifier(skew)
		dpopVerifier.RequireNonce = nonceRequired
	})
	// Keep RequireNonce in sync if config changes after first init (test-friendly)
	if dpopVerifier != nil {
		dpopVerifier.RequireNonce = nonceRequired
	}
	return dpopVerifier
}

func WriteUseDPoPNonce(w http.ResponseWriter, verifier *dpop.Verifier) {
	nonce := verifier.Nonces.Issue()
	w.Header().Set("DPoP-Nonce", nonce)
	w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             "use_dpop_nonce",
		"error_description": "Authorization server requires nonce in DPoP proof",
	})
}

// processDPoPForTokenRequest validates an optional/required DPoP proof on the token endpoint
// and binds the resulting jkt onto the access request session when present.
// boundJKT, when non-empty, is an authorization-time binding that the proof must match.
func StoreDPoPJKTInSession(session fosite.Session, jkt string) error {
	if jkt == "" {
		return nil
	}
	switch s := session.(type) {
	case *openid.DefaultSession:
		if s.Claims == nil {
			s.Claims = &jwt.IDTokenClaims{}
		}
		if s.Claims.Extra == nil {
			s.Claims.Extra = make(map[string]interface{})
		}
		s.Claims.Extra["dpop_jkt"] = jkt
		s.Claims.Extra["cnf"] = dpop.ConfirmationClaim(jkt)
		return nil
	case *rfc8693.TokenExchangeSession:
		if s.Extra == nil {
			s.Extra = make(map[string]interface{})
		}
		s.Extra["dpop_jkt"] = jkt
		s.Extra["cnf"] = dpop.ConfirmationClaim(jkt)
		return nil
	default:
		return fmt.Errorf("unsupported session type %T for DPoP binding", session)
	}
}

func GetDPoPJKTFromSession(session fosite.Session) string {
	if session == nil {
		return ""
	}
	switch s := session.(type) {
	case *openid.DefaultSession:
		if s.Headers != nil {
			if jkt := JKTFromExtraMap(s.Headers.Extra); jkt != "" {
				return jkt
			}
		}
		if s.Claims != nil {
			if jkt := JKTFromExtraMap(s.Claims.Extra); jkt != "" {
				return jkt
			}
		}
	case *rfc8693.TokenExchangeSession:
		return JKTFromExtraMap(s.Extra)
	}
	return ""
}

func JKTFromExtraMap(extra map[string]interface{}) string {
	if extra == nil {
		return ""
	}
	if jkt, ok := extra["dpop_jkt"].(string); ok {
		return jkt
	}
	cnf, ok := extra["cnf"].(map[string]interface{})
	if !ok {
		return ""
	}
	jkt, _ := cnf["jkt"].(string)
	return jkt
}

func ApplyDPoPToAccessResponse(accessResponse fosite.AccessResponder, jkt string) {
	if jkt == "" || accessResponse == nil {
		return
	}
	accessResponse.SetTokenType(dpop.TokenType)
	accessResponse.SetExtra("cnf", dpop.ConfirmationClaim(jkt))
}

// ApplyDPoPToProxyJSON mutates a proxy token JSON map when jkt is set.
func ApplyDPoPToProxyJSON(resp map[string]interface{}, jkt string) {
	if jkt == "" || resp == nil {
		return
	}
	resp["token_type"] = dpop.TokenType
	resp["cnf"] = dpop.ConfirmationClaim(jkt)
}

// ExtractAccessTokenFromAuth returns the access token from Bearer or DPoP Authorization schemes.
func ExtractAccessTokenFromAuth(authHeader string) (scheme, token string, ok bool) {
	return dpop.ParseAuthorization(authHeader)
}

// RequireDPoPForBoundToken validates DPoP proof when the token is DPoP-bound.
func RequireDPoPForBoundToken(r *http.Request, baseURL string, verifier *dpop.Verifier, session fosite.Session, scheme, token string) error {
	jkt := GetDPoPJKTFromSession(session)
	if jkt == "" {
		if strings.EqualFold(scheme, dpop.AuthScheme) {
			return fmt.Errorf("token is not DPoP-bound")
		}
		return nil
	}
	if !strings.EqualFold(scheme, dpop.AuthScheme) {
		return fmt.Errorf("DPoP-bound token requires Authorization: DPoP")
	}
	htu := dpop.HTTPURIFromRequest(baseURL, r)
	proof, err := verifier.VerifyHeader(r, htu, token)
	if err != nil {
		return err
	}
	if proof.JKT != jkt {
		return dpop.ErrJKTMismatch
	}
	return nil
}

// ExtractAuthorizeDPoPJKT resolves a DPoP key thumbprint for authorization/PAR binding
// from either the dpop_jkt parameter or a DPoP proof header (RFC 9449 §10 / §10.1).
// When both are present they must match.
func ExtractAuthorizeDPoPJKT(r *http.Request) (string, error) {
	paramJKT := strings.TrimSpace(r.FormValue("dpop_jkt"))
	if paramJKT == "" {
		paramJKT = strings.TrimSpace(r.URL.Query().Get("dpop_jkt"))
	}
	proofs := r.Header.Values(dpop.HeaderName)
	if len(proofs) > 1 {
		return "", dpop.ErrMultipleProofs
	}
	proof := ""
	if len(proofs) == 1 {
		proof = proofs[0]
	}
	if proof == "" {
		return paramJKT, nil
	}
	proofJKT, err := dpop.ExtractJKTFromProof(proof)
	if err != nil {
		return "", err
	}
	if paramJKT != "" && paramJKT != proofJKT {
		return "", fmt.Errorf("%w: dpop_jkt does not match DPoP proof", dpop.ErrJKTMismatch)
	}
	if paramJKT != "" {
		return paramJKT, nil
	}
	return proofJKT, nil
}
