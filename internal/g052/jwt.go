package g052

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

// PeekIssuer extracts the iss claim from a compact JWS/JWT without verifying the signature.
// Returns ("", false) for opaque / non-JWT tokens (AARC-G052 routing requires iss).
func PeekIssuer(token string) (string, bool) {
	claims, ok := PeekClaims(token)
	if !ok {
		return "", false
	}
	iss, _ := claims["iss"].(string)
	iss = strings.TrimSpace(iss)
	if iss == "" {
		return "", false
	}
	return iss, true
}

// PeekClaims parses the JWT payload without signature verification.
func PeekClaims(token string) (map[string]interface{}, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// Some tokens use standard base64url with padding
		payload, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, false
		}
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, false
	}
	return claims, true
}

// LooksLikeJWT reports whether token has three base64url-ish segments.
func LooksLikeJWT(token string) bool {
	parts := strings.Split(token, ".")
	return len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != ""
}
