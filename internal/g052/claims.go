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
		return cloneStringAnyMap(in)
	}

	drop := dropClaimSet(ri.DropClaims)
	out := make(map[string]interface{}, len(in))
	copyStandardClaims(in, out, ri.ClaimMapping)
	applyExtraClaimTransforms(in, out, drop, ri)
	return out
}

func cloneStringAnyMap(in map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func dropClaimSet(names []string) map[string]struct{} {
	drop := make(map[string]struct{}, len(names))
	for _, k := range names {
		drop[k] = struct{}{}
	}
	return drop
}

func copyStandardClaims(in, out map[string]interface{}, mapping config.ClaimMapping) {
	if v, ok := in["active"]; ok {
		out["active"] = v
	}
	for k := range ProtectedClaims {
		if v, ok := in[k]; ok {
			out[k] = v
		}
	}
	copyMappedStringClaim(in, out, mapping, "sub")
	copyMappedStringClaim(in, out, mapping, "username")
	copyMappedScope(in, out, mapping)
	if v, ok := in["aud"]; ok {
		out["aud"] = mapAud(mapping, v)
	}
}

func copyMappedStringClaim(in, out map[string]interface{}, mapping config.ClaimMapping, key string) {
	if v, ok := in[key].(string); ok {
		out[key] = mapping.TranslateString(key, v)
		return
	}
	if v, ok := in[key]; ok {
		out[key] = v
	}
}

func copyMappedScope(in, out map[string]interface{}, mapping config.ClaimMapping) {
	if v, ok := in["scope"].(string); ok {
		mapped := mapping.TranslateStringSlice("scope", splitScope(v))
		out["scope"] = strings.Join(mapped, " ")
		return
	}
	if v, ok := in["scope"]; ok {
		out["scope"] = v
	}
}

func applyExtraClaimTransforms(in, out map[string]interface{}, drop map[string]struct{}, ri *config.RemoteIssuerConfig) {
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
		out[renamedClaimKey(ri, k)] = mapExtraValue(ri.ClaimMapping, k, v)
	}
}

func renamedClaimKey(ri *config.RemoteIssuerConfig, k string) string {
	renamed, ok := ri.ClaimRenaming[k]
	if !ok || renamed == "" {
		return k
	}
	if _, protected := ProtectedClaims[renamed]; protected {
		return k
	}
	return renamed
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
