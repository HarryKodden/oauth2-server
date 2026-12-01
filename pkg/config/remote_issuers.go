package config

import (
	"fmt"
	"net/url"
	"strings"
)

// RemoteIssuerConfig is a trusted remote Authorization Server (AS2) for AARC-G052
// proxied token introspection. Distinct from UpstreamProvider (user-login proxy IdP).
type RemoteIssuerConfig struct {
	// IssuerURL is the iss claim value for tokens issued by this AS (required).
	IssuerURL string `yaml:"issuer_url" json:"issuer_url"`

	// IntrospectionEndpoint is optional; when empty, discovered from
	// {issuer}/.well-known/oauth-authorization-server or openid-configuration.
	IntrospectionEndpoint string `yaml:"introspection_endpoint,omitempty" json:"introspection_endpoint,omitempty"`

	// Client credentials used by this AS when calling the remote introspection endpoint.
	ClientID     string `yaml:"client_id,omitempty" json:"client_id,omitempty"`
	ClientSecret string `yaml:"client_secret,omitempty" json:"client_secret,omitempty"`

	// ClaimRenaming renames claim keys in the remote introspection response (from → to).
	// Protected claims (iss, exp, iat, nbf, token_type, client_id, jti) are never renamed.
	// Use the original claim name as the key.
	ClaimRenaming map[string]string `yaml:"claim_renaming,omitempty" json:"claim_renaming,omitempty"`

	// ClaimMapping translates claim *values*, not claim names.
	// See ClaimMapping. If a claim is also renamed, mapping keys use the original name.
	ClaimMapping ClaimMapping `yaml:"claim_mapping,omitempty" json:"claim_mapping,omitempty"`

	// DropClaims removes claim keys from the remote response (by original name).
	// Protected claims cannot be dropped.
	DropClaims []string `yaml:"drop_claims,omitempty" json:"drop_claims,omitempty"`
}

// ClaimMapping holds value translation for string and string-array claims.
type ClaimMapping struct {
	// Strings maps claim name → (old value → new value).
	Strings map[string]map[string]string `yaml:"strings,omitempty" json:"strings,omitempty"`

	// StringArrays maps claim name → (old value → list of replacement values).
	// A single entitlement can expand to multiple values; unlisted values pass through.
	StringArrays map[string]map[string][]string `yaml:"string_arrays,omitempty" json:"string_arrays,omitempty"`
}

// TranslateString returns the mapped value for a string claim, or the original if unmapped.
func (m ClaimMapping) TranslateString(claim, value string) string {
	cm, found := m.Strings[claim]
	if !found {
		return value
	}
	if transformed, ok := cm[value]; ok {
		return transformed
	}
	return value
}

// TranslateStringSlice maps each value; a mapped entry may expand to multiple strings.
func (m ClaimMapping) TranslateStringSlice(claim string, values []string) []string {
	cm, found := m.StringArrays[claim]
	if !found {
		return values
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if transformed, ok := cm[v]; ok {
			out = append(out, transformed...)
		} else {
			out = append(out, v)
		}
	}
	return out
}

// G052Config holds optional fallbacks for AARC-G052 proxied introspection.
type G052Config struct {
	// FallbackIssuerUnknownTokenIssuer is used when the token is not a JWT / has no iss
	// (optional; empty → respond active:false).
	FallbackIssuerUnknownTokenIssuer string `yaml:"fallback_issuer_unknown_token_issuer,omitempty" json:"fallback_issuer_unknown_token_issuer,omitempty"`

	// FallbackIssuerUnsupportedTokenIssuer is used when iss is present but not in remote_issuers
	// (optional; empty → respond active:false).
	FallbackIssuerUnsupportedTokenIssuer string `yaml:"fallback_issuer_unsupported_token_issuer,omitempty" json:"fallback_issuer_unsupported_token_issuer,omitempty"`
}

// NormalizeIssuerURL trims trailing slashes for iss comparison.
func NormalizeIssuerURL(iss string) string {
	return strings.TrimRight(strings.TrimSpace(iss), "/")
}

// FindRemoteIssuer returns the configured remote issuer matching iss, or nil.
func (c *Config) FindRemoteIssuer(iss string) *RemoteIssuerConfig {
	if c == nil {
		return nil
	}
	want := NormalizeIssuerURL(iss)
	if want == "" {
		return nil
	}
	for i := range c.RemoteIssuers {
		if NormalizeIssuerURL(c.RemoteIssuers[i].IssuerURL) == want {
			return &c.RemoteIssuers[i]
		}
	}
	return nil
}

func (c *Config) validateRemoteIssuers() error {
	seen := make(map[string]struct{}, len(c.RemoteIssuers))
	for i, ri := range c.RemoteIssuers {
		if strings.TrimSpace(ri.IssuerURL) == "" {
			return fmt.Errorf("remote_issuers[%d]: issuer_url is required", i)
		}
		if _, err := url.ParseRequestURI(ri.IssuerURL); err != nil {
			return fmt.Errorf("remote_issuers[%d]: invalid issuer_url: %w", i, err)
		}
		key := NormalizeIssuerURL(ri.IssuerURL)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("remote_issuers[%d]: duplicate issuer_url %q", i, ri.IssuerURL)
		}
		seen[key] = struct{}{}
		if ep := strings.TrimSpace(ri.IntrospectionEndpoint); ep != "" {
			if _, err := url.ParseRequestURI(ep); err != nil {
				return fmt.Errorf("remote_issuers[%d]: invalid introspection_endpoint: %w", i, err)
			}
		}
	}
	if c.G052 != nil {
		for _, name := range []struct {
			label string
			value string
		}{
			{"fallback_issuer_unknown_token_issuer", c.G052.FallbackIssuerUnknownTokenIssuer},
			{"fallback_issuer_unsupported_token_issuer", c.G052.FallbackIssuerUnsupportedTokenIssuer},
		} {
			if name.value == "" {
				continue
			}
			if c.FindRemoteIssuer(name.value) == nil {
				return fmt.Errorf("g052.%s %q is not listed in remote_issuers", name.label, name.value)
			}
		}
	}
	return nil
}
