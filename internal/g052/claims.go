package g052

import (
	"oauth2-server/pkg/config"
	"strings"
)

// ApplyClaimTransforms applies rename / value-mapping / drop while preserving
// AARC-G052 §3 protected claims (iss, exp, iat, nbf, token_type, client_id, jti).
//
// Order:
//  1. Value-map standard claims: sub, username (strings); scope, aud (string_arrays)
//  2. For remaining claims: drop by original name → rename key → value-map using original name
func ApplyClaimTransforms(in map[string]interface{}, ri *config.RemoteIssuerConfig) map[string]interface{} {
	if in == nil {
		return map[string]interface{}{"active": false}
	}
	if ri == nil {
		out := make(map[string]interface{}, len(in))
		for k, v := range in {
			out[k] = v
		}
		return out
	}

	drop := make(map[string]struct{}, len(ri.DropClaims))
	for _, k := range ri.DropClaims {
		drop[k] = struct{}{}
	}

	out := make(map[string]interface{}, len(in))

	// Always copy active as-is when present.
	if v, ok := in["active"]; ok {
		out["active"] = v
	}

	// Protected claims: copy unchanged.
	for k := range ProtectedClaims {
		if v, ok := in[k]; ok {
			out[k] = v
		}
	}

	mapping := ri.ClaimMapping

	// Standard string claims.
	if v, ok := in["sub"].(string); ok {
		out["sub"] = mapping.TranslateString("sub", v)
	} else if v, ok := in["sub"]; ok {
		out["sub"] = v
	}
	if v, ok := in["username"].(string); ok {
		out["username"] = mapping.TranslateString("username", v)
	} else if v, ok := in["username"]; ok {
		out["username"] = v
	}

	// scope: space-separated → string_arrays mapping
	if v, ok := in["scope"].(string); ok {
		parts := splitScope(v)
		mapped := mapping.TranslateStringSlice("scope", parts)
		out["scope"] = strings.Join(mapped, " ")
	} else if v, ok := in["scope"]; ok {
		out["scope"] = v
	}

	// aud: string or []string / []any → string_arrays mapping
	if v, ok := in["aud"]; ok {
		out["aud"] = mapAud(mapping, v)
	}

	// Remaining / extra claims: drop → rename → value-map (lookup by original name).
	handled := map[string]struct{}{
		"active": {}, "sub": {}, "username": {}, "scope": {}, "aud": {},
	}
	for k := range ProtectedClaims {
		handled[k] = struct{}{}
	}

	for k, v := range in {
		if _, ok := handled[k]; ok {
			continue
		}
		if _, ok := drop[k]; ok {
			continue
		}
		newK := k
		if renamed, ok := ri.ClaimRenaming[k]; ok && renamed != "" {
			if _, protected := ProtectedClaims[renamed]; !protected {
				newK = renamed
			}
		}
		out[newK] = mapExtraValue(mapping, k, v)
	}

	return out
}

func mapAud(m config.ClaimMapping, v interface{}) interface{} {
	switch typed := v.(type) {
	case string:
		mapped := m.TranslateStringSlice("aud", []string{typed})
		if len(mapped) == 1 {
			return mapped[0]
		}
		return mapped
	case []string:
		return m.TranslateStringSlice("aud", typed)
	case []interface{}:
		asStrings := make([]string, 0, len(typed))
		for _, item := range typed {
			s, ok := item.(string)
			if !ok {
				return v
			}
			asStrings = append(asStrings, s)
		}
		return m.TranslateStringSlice("aud", asStrings)
	default:
		return v
	}
}

func mapExtraValue(m config.ClaimMapping, originalClaim string, v interface{}) interface{} {
	switch typed := v.(type) {
	case string:
		return m.TranslateString(originalClaim, typed)
	case []string:
		return m.TranslateStringSlice(originalClaim, typed)
	case []interface{}:
		if len(typed) == 0 {
			return v
		}
		asStrings := make([]string, 0, len(typed))
		for _, item := range typed {
			s, ok := item.(string)
			if !ok {
				return v
			}
			asStrings = append(asStrings, s)
		}
		return m.TranslateStringSlice(originalClaim, asStrings)
	default:
		return v
	}
}

func splitScope(scope string) []string {
	fields := strings.Fields(scope)
	if len(fields) == 0 {
		return nil
	}
	return fields
}
