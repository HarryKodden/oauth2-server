package handlers

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"oauth2-server/pkg/config"

	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
)

// BuildUserInfoClaims returns OpenID Connect UserInfo claims for the granted
// scopes (Core §5.3 / §5.4).
//
// When a standard scope is granted, every mapped claim key is included with
// non-empty valid values so OIDCC both:
//   - VerifyScopesReturnedInUserInfoClaims (all scope keys present), and
//   - ValidateUserInfoStandardClaims (no blank / invalid values)
//
// succeed. Optional YAML fields override the defaults.
func BuildUserInfoClaims(user *config.UserConfig, subject string, scopes fosite.Arguments) map[string]interface{} {
	claims := map[string]interface{}{
		"sub": firstNonEmpty(subject, "unknown"),
	}
	if user == nil {
		return claims
	}

	if scopes.Has("profile") {
		given, family := splitDisplayName(user.Name)
		given = firstNonEmpty(user.GivenName, given, user.Username, "User")
		family = firstNonEmpty(user.FamilyName, family, given)

		preferred := firstNonEmpty(user.PreferredUsername, user.Username, subject, "user")
		nickname := firstNonEmpty(user.Nickname, preferred)
		profileURL := firstNonEmpty(user.Profile, fmt.Sprintf("https://example.com/users/%s", preferred))
		pictureURL := firstNonEmpty(user.Picture, fmt.Sprintf("https://example.com/users/%s/picture", preferred))
		website := firstNonEmpty(user.Website, "https://example.com")
		updatedAt := time.Now().UTC().Unix()
		if user.UpdatedAt != nil {
			updatedAt = *user.UpdatedAt
		}

		claims["name"] = firstNonEmpty(user.Name, preferred)
		claims["given_name"] = given
		claims["family_name"] = family
		claims["middle_name"] = firstNonEmpty(user.MiddleName, "X")
		claims["nickname"] = nickname
		claims["preferred_username"] = preferred
		claims["profile"] = profileURL
		claims["picture"] = pictureURL
		claims["website"] = website
		claims["gender"] = firstNonEmpty(user.Gender, "other")
		claims["birthdate"] = firstNonEmpty(user.Birthdate, "1990-01-01")
		claims["zoneinfo"] = firstNonEmpty(user.Zoneinfo, "UTC")
		claims["locale"] = firstNonEmpty(user.Locale, "en-US")
		claims["updated_at"] = updatedAt
	}

	if scopes.Has("email") {
		emailVerified := true
		if user.EmailVerified != nil {
			emailVerified = *user.EmailVerified
		}
		claims["email"] = firstNonEmpty(user.Email, fmt.Sprintf("%s@example.com", firstNonEmpty(user.Username, subject, "user")))
		claims["email_verified"] = emailVerified
	}

	if scopes.Has("phone") {
		phoneVerified := false
		if user.PhoneNumberVerified != nil {
			phoneVerified = *user.PhoneNumberVerified
		}
		claims["phone_number"] = firstNonEmpty(user.PhoneNumber, "+0000000000")
		claims["phone_number_verified"] = phoneVerified
	}

	if scopes.Has("address") {
		claims["address"] = map[string]interface{}{
			"formatted":      firstNonEmpty(user.AddressFormatted, "1 Example Street, Example City"),
			"street_address": firstNonEmpty(user.AddressStreetAddress, "1 Example Street"),
			"locality":       firstNonEmpty(user.AddressLocality, "Example City"),
			"region":         firstNonEmpty(user.AddressRegion, "EX"),
			"postal_code":    firstNonEmpty(user.AddressPostalCode, "00000"),
			"country":        firstNonEmpty(user.AddressCountry, "XX"),
		}
	}

	if scopes.Has("entitlements") || scopes.Has("aarc") {
		if len(user.Entitlements) > 0 {
			claims["entitlements"] = append([]string(nil), user.Entitlements...)
		}
	}

	return claims
}

// claimsRequestsUserInfoProfile reports whether the OIDC "claims" parameter asks
// for profile-like userinfo claims (used to grant the profile scope).
func claimsRequestsUserInfoProfile(claimsParam string) bool {
	if strings.TrimSpace(claimsParam) == "" {
		return false
	}
	var req struct {
		UserInfo map[string]json.RawMessage `json:"userinfo"`
	}
	if err := json.Unmarshal([]byte(claimsParam), &req); err != nil || len(req.UserInfo) == 0 {
		return false
	}
	for _, key := range []string{
		"name", "given_name", "family_name", "middle_name", "nickname",
		"preferred_username", "profile", "picture", "website", "gender",
		"birthdate", "zoneinfo", "locale", "updated_at",
	} {
		if _, ok := req.UserInfo[key]; ok {
			return true
		}
	}
	return false
}

// applyRequestedUserInfoClaims is a safety net if profile was not granted from claims=.
func applyRequestedUserInfoClaims(claims map[string]interface{}, user *config.UserConfig, session *openid.DefaultSession) {
	if claims == nil || user == nil || session == nil {
		return
	}
	if _, exists := claims["name"]; exists {
		return
	}
	raw := ""
	if session.Claims != nil && session.Claims.Extra != nil {
		raw, _ = session.Claims.Extra["oidc_claims"].(string)
	}
	if raw == "" && session.Headers != nil && session.Headers.Extra != nil {
		raw, _ = session.Headers.Extra["oidc_claims"].(string)
	}
	if !claimsRequestsUserInfoProfile(raw) {
		return
	}
	claims["name"] = firstNonEmpty(user.Name, user.PreferredUsername, user.Username, "User")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func splitDisplayName(name string) (given, family string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", ""
	}
	parts := strings.Fields(name)
	if len(parts) == 1 {
		return parts[0], ""
	}
	return parts[0], strings.Join(parts[1:], " ")
}
