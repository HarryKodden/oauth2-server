package config

import (
	"fmt"
	"net/http"
	"net/url"
	"oauth2-server/internal/utils"
	"os"
	"strings"
)

// AttestationConfig represents the global attestation configuration
type AttestationConfig struct {
	Enabled bool                      `yaml:"enabled"`
	Clients []ClientAttestationConfig `yaml:"clients"`
}

// ClientAttestationConfig represents attestation configuration for a specific client
type ClientAttestationConfig struct {
	ClientID       string   `yaml:"client_id" json:"client_id"`
	AllowedMethods []string `yaml:"allowed_methods" json:"allowed_methods"`
	TrustAnchors   []string `yaml:"trust_anchors" json:"trust_anchors"`
	RequiredLevel  string   `yaml:"required_level,omitempty" json:"required_level,omitempty"`
}

// Validate validates the client attestation configuration
func (c *ClientAttestationConfig) Validate() error {
	// Note: client_id validation is handled by the registration handler
	// since it may be set automatically during registration

	if len(c.AllowedMethods) == 0 {
		return fmt.Errorf("at least one allowed_method is required")
	}

	validMethods := []string{"attest_jwt_client_auth", "attest_tls_client_auth"}
	for _, method := range c.AllowedMethods {
		found := false
		for _, valid := range validMethods {
			if method == valid {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("invalid attestation method: %s", method)
		}
	}

	if len(c.TrustAnchors) == 0 {
		return fmt.Errorf("at least one trust anchor is required")
	}

	if c.RequiredLevel != "" {
		validLevels := []string{"low", "medium", "high"}
		found := false
		for _, level := range validLevels {
			if c.RequiredLevel == level {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("invalid required_level: %s", c.RequiredLevel)
		}
	}

	return nil
}

// Validate validates the global attestation configuration
func (a *AttestationConfig) Validate() error {
	if !a.Enabled {
		return nil // No validation needed when disabled
	}

	// Allow attestation to be enabled without pre-configured clients
	// Clients can be registered dynamically with attestation configuration later

	// Validate each client configuration if any are present
	clientIDs := make(map[string]bool)
	for _, client := range a.Clients {
		// Check for duplicate client IDs
		if clientIDs[client.ClientID] {
			return fmt.Errorf("duplicate client_id in attestation config: %s", client.ClientID)
		}
		clientIDs[client.ClientID] = true

		// Validate individual client config
		if err := client.Validate(); err != nil {
			return fmt.Errorf("invalid attestation config for client %s: %w", client.ClientID, err)
		}
	}

	return nil
}

// Config holds the application configuration
type Config struct {
	// Server configuration
	Server   ServerConfig   `yaml:"server"`
	Security SecurityConfig `yaml:"security"`
	Logging  LoggingConfig  `yaml:"logging"`
	Database DatabaseConfig `yaml:"database"`

	// PublicBaseURL is the public base URL of the server (YAML or PUBLIC_BASE_URL)
	PublicBaseURL string `yaml:"public_base_url,omitempty"`

	// Clients loaded from YAML
	Clients []ClientConfig `yaml:"clients"`

	// Users loaded from YAML (only used in "local" mode)
	Users []UserConfig `yaml:"users"`

	// Upstream Provider (only used in "proxy" mode; YAML or UPSTREAM_* env)
	UpstreamProvider UpstreamProviderConfig `yaml:"upstream_provider,omitempty"`

	// UpstreamPromptPolicy controls how we set/forward the OIDC "prompt" parameter to the upstream provider.
	UpstreamPromptPolicy UpstreamPromptPolicyConfig `yaml:"upstream_prompt_policy,omitempty"`

	// UpstreamPromptPolicies are named rules evaluated in order (first match wins).
	// Primarily configured via environment variables (see README/.env.example).
	UpstreamPromptPolicies []UpstreamPromptPolicyRule `yaml:"upstream_prompt_policies,omitempty"`

	// Attestation configuration
	Attestation *AttestationConfig `yaml:"attestation,omitempty"`

	// CIMD / Client-Initiated Metadata Discovery configuration
	CIMD *CIMDConfig `yaml:"cimd,omitempty"`

	// DPoP (RFC 9449) configuration — opt-in sender-constraining of tokens
	DPoP *DPoPConfig `yaml:"dpop,omitempty"`

	// RemoteIssuers are trusted remote Authorization Servers (AS2) for AARC-G052
	// proxied token introspection. Separate from UpstreamProvider (login IdP).
	RemoteIssuers []RemoteIssuerConfig `yaml:"remote_issuers,omitempty"`

	// G052 optional fallbacks for unknown / unsupported token issuers.
	G052 *G052Config `yaml:"g052,omitempty"`

	// Reverse Proxy Configuration (YAML or env)
	TrustProxyHeaders bool   `yaml:"trust_proxy_headers,omitempty"`
	ForceHTTPS        bool   `yaml:"force_https,omitempty"`
	TrustedProxies    string `yaml:"trusted_proxies,omitempty"`

	// envErrors collects non-fatal-to-parse errors from LoadFromEnv for Validate().
	envErrors []error
}

// DPoPConfig controls RFC 9449 Demonstrating Proof of Possession support.
type DPoPConfig struct {
	// Enabled turns on optional DPoP: clients that send a DPoP header get bound tokens.
	Enabled bool `yaml:"enabled"`
	// Required rejects token requests that do not include a valid DPoP proof when Enabled.
	Required bool `yaml:"required"`
	// MaxClockSkewSeconds is the allowed |now - iat| window for proofs (default 120).
	MaxClockSkewSeconds int `yaml:"max_clock_skew_seconds"`
	// NonceRequired requires proofs to include a server-issued nonce (RFC 9449 §8).
	NonceRequired bool `yaml:"nonce_required"`
}

// UpstreamPromptPolicyRule is a single named policy for deciding how to set or remove the upstream OIDC "prompt" parameter.
type UpstreamPromptPolicyRule struct {
	Name string `yaml:"name"`

	// Enabled turns the policy on/off (default: true if listed in UPSTREAM_PROMPT_POLICIES).
	Enabled bool `yaml:"enabled"`

	// Mode controls how the policy interacts with an incoming prompt parameter.
	// - "set_if_missing": only set/remove prompt when none is provided (default)
	// - "override": always apply, replacing/removing any provided prompt
	// - "append": only meaningful for action=set; adds token in addition to any provided prompt
	Mode string `yaml:"mode"`

	// Action controls what to do when the policy matches.
	// - "set": set prompt to Prompt (subject to Mode)
	// - "remove": remove prompt entirely (subject to Mode)
	Action string `yaml:"action"`

	// Prompt value used for Action="set" (e.g. "login" or "consent").
	Prompt string `yaml:"prompt"`

	// Matchers (AND logic across all configured matchers)
	MatchScope                     string `yaml:"match_scope"`
	MatchAuthorizationDetailsType  string `yaml:"match_authorization_details_type"`
	MatchCredentialConfigurationID string `yaml:"match_credential_configuration_id"`
}

// UpstreamPromptPolicyConfig controls how the proxy sets prompt=login vs prompt=consent when redirecting
// to the upstream provider.
type UpstreamPromptPolicyConfig struct {
	// Enabled turns the policy on/off.
	Enabled bool `yaml:"enabled"`

	// Mode controls how the policy interacts with an incoming prompt parameter.
	// - "set_if_missing": only set prompt when none is provided (default)
	// - "override": always replace any provided prompt with the policy decision
	// - "append": always add the policy decision in addition to any provided prompt
	Mode string `yaml:"mode"`

	// DefaultPrompt is used for non-eduID flows (default: "consent").
	DefaultPrompt string `yaml:"default_prompt"`

	// CustomPrompt is used for the custom flow (default: "login").
	CustomPrompt string `yaml:"custom_prompt"`

	// CustomScope marks a flow as "custom" if present in the effective scope list (default: "CUSTOM").
	CustomScope string `yaml:"custom_scope"`

	// CustomAuthorizationDetailsType marks a flow as custom when authorization_details contains an item with this type (default: "openid_credential").
	CustomAuthorizationDetailsType string `yaml:"custom_authorization_details_type"`

	// CustomCredentialConfigurationID marks a flow as custom when authorization_details contains an item with this credential_configuration_id (default: "CUSTOM").
	CustomCredentialConfigurationID string `yaml:"custom_credential_configuration_id"`
}

// CIMDConfig holds configuration options for Client-Initiated Metadata Discovery
type CIMDConfig struct {
	Enabled               bool     `yaml:"enabled"`
	HttpPermitted         bool     `yaml:"http_permitted"`
	QueryPermitted        bool     `yaml:"query_permitted"`
	AllowlistEnabled      bool     `yaml:"allowlist_enabled"`
	Allowlist             []string `yaml:"allowlist"`
	MetadataPolicyEnabled bool     `yaml:"metadata_policy_enabled"`
	MetadataPolicy        string   `yaml:"metadata_policy"`
	CacheMaxSeconds       int      `yaml:"cache_max_seconds"`
	AlwaysRetrieved       bool     `yaml:"always_retrieved"`
	// Fetch rate limiting (per-host)
	FetchLimit         int `yaml:"fetch_limit"`
	FetchWindowSeconds int `yaml:"fetch_window_seconds"`
}

// ServerConfig holds server-specific configuration
type ServerConfig struct {
	Port            int `yaml:"port"`
	ReadTimeout     int `yaml:"read_timeout"`
	WriteTimeout    int `yaml:"write_timeout"`
	ShutdownTimeout int `yaml:"shutdown_timeout"`
}

// SecurityConfig holds security-related configuration
type SecurityConfig struct {
	JWTSecret                      string `yaml:"jwt_signing_key"`
	TokenExpirySeconds             int    `yaml:"token_expiry_seconds"`
	RefreshTokenExpirySeconds      int    `yaml:"refresh_token_expiry_seconds"`
	DeviceCodeExpirySeconds        int    `yaml:"device_code_expiry_seconds"`
	AuthorizationCodeExpirySeconds int    `yaml:"authorization_code_expiry_seconds"`
	EnablePKCE                     bool   `yaml:"enable_pkce"`
	RequireHTTPS                   bool   `yaml:"require_https"`
	AllowSyntheticIDToken          bool   `yaml:"allow_synthetic_id_token"`
	RequireProxyConsent            bool   `yaml:"require_proxy_consent"`

	// API protection settings
	APIKey                string `yaml:"api_key,omitempty" env:"API_KEY"`
	EnableRegistrationAPI bool   `yaml:"enable_registration_api" env:"ENABLE_REGISTRATION_API"`
	EnableTrustAnchorAPI  bool   `yaml:"enable_trust_anchor_api" env:"ENABLE_TRUST_ANCHOR_API"`

	// Privileged client for server operations
	PrivilegedClientID string `yaml:"privileged_client_id,omitempty"`

	// Encryption settings
	EncryptionKey string `yaml:"encryption_key"`
}

// LoggingConfig holds logging configuration
type LoggingConfig struct {
	Level       string `yaml:"level"`
	Format      string `yaml:"format"`
	EnableAudit bool   `yaml:"enable_audit"`
}

// DatabaseConfig holds database configuration
type DatabaseConfig struct {
	Type string `yaml:"type"` // "memory" or "sqlite"
	Path string `yaml:"path"` // SQLite database file path (ignored for memory)
}

// ClientConfig represents a client configuration from YAML
type ClientConfig struct {
	ID                                string                   `yaml:"id"`
	Secret                            string                   `yaml:"secret"`
	Name                              string                   `yaml:"name"`
	Description                       string                   `yaml:"description"`
	RedirectURIs                      []string                 `yaml:"redirect_uris"`
	GrantTypes                        []string                 `yaml:"grant_types"`
	ResponseTypes                     []string                 `yaml:"response_types"`
	Scopes                            []string                 `yaml:"scopes"`
	Claims                            []string                 `yaml:"claims"`
	ForceAuthentication               bool                     `yaml:"force_authentication" json:"force_authentication,omitempty"`
	ForceConsent                      bool                     `yaml:"force_consent" json:"force_consent,omitempty"`
	Audience                          []string                 `yaml:"audience"`
	TokenEndpointAuthMethod           string                   `yaml:"token_endpoint_auth_method"`
	TokenEndpointAuthSigningAlgorithm string                   `yaml:"token_endpoint_auth_signing_alg"`
	JwksURI                           string                   `yaml:"jwks_uri"`
	Jwks                              string                   `yaml:"jwks"`
	Public                            bool                     `yaml:"public"`
	EnabledFlows                      []string                 `yaml:"enabled_flows"`
	Enabled                           *bool                    `yaml:"enabled,omitempty"` // Pointer to distinguish between false and unset
	AttestationConfig                 *ClientAttestationConfig `yaml:"attestation_config,omitempty"`
}

// ConfigClient is an alias for ClientConfig for backward compatibility
type ConfigClient = ClientConfig

// UserConfig represents a user configuration from YAML
type UserConfig struct {
	ID           string   `yaml:"id"`
	Username     string   `yaml:"username"`
	Password     string   `yaml:"password"`
	Email        string   `yaml:"email"`
	Name         string   `yaml:"name"`
	Entitlements []string `yaml:"entitlements,omitempty"`

	// Optional OpenID Connect Core §5.1 standard claims. Empty fields are
	// filled with sensible defaults when UserInfo is built for the matching scope.
	GivenName            string `yaml:"given_name,omitempty"`
	FamilyName           string `yaml:"family_name,omitempty"`
	MiddleName           string `yaml:"middle_name,omitempty"`
	Nickname             string `yaml:"nickname,omitempty"`
	PreferredUsername    string `yaml:"preferred_username,omitempty"`
	Profile              string `yaml:"profile,omitempty"`
	Picture              string `yaml:"picture,omitempty"`
	Website              string `yaml:"website,omitempty"`
	Gender               string `yaml:"gender,omitempty"`
	Birthdate            string `yaml:"birthdate,omitempty"`
	Zoneinfo             string `yaml:"zoneinfo,omitempty"`
	Locale               string `yaml:"locale,omitempty"`
	UpdatedAt            *int64 `yaml:"updated_at,omitempty"`
	EmailVerified        *bool  `yaml:"email_verified,omitempty"`
	PhoneNumber          string `yaml:"phone_number,omitempty"`
	PhoneNumberVerified  *bool  `yaml:"phone_number_verified,omitempty"`
	AddressFormatted     string `yaml:"address_formatted,omitempty"`
	AddressStreetAddress string `yaml:"address_street_address,omitempty"`
	AddressLocality      string `yaml:"address_locality,omitempty"`
	AddressRegion        string `yaml:"address_region,omitempty"`
	AddressPostalCode    string `yaml:"address_postal_code,omitempty"`
	AddressCountry       string `yaml:"address_country,omitempty"`
}

// UpstreamProviderConfig represents configuration for an upstream OAuth2 provider
type UpstreamProviderConfig struct {
	ProviderURL  string                 `yaml:"provider_url,omitempty"`
	ClientID     string                 `yaml:"client_id,omitempty"`
	ClientSecret string                 `yaml:"client_secret,omitempty"`
	CallbackURL  string                 `yaml:"callback_url,omitempty"`
	Metadata     map[string]interface{} `yaml:"metadata,omitempty"`
}

// IsEnabled returns whether this client is enabled (defaults to true if not specified)
func (c ClientConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true // Default to enabled if not specified
	}
	return *c.Enabled
}

// HasAttestationAuth returns whether this client uses attestation-based authentication
func (c ClientConfig) HasAttestationAuth() bool {
	return c.TokenEndpointAuthMethod == "attest_jwt_client_auth" ||
		c.TokenEndpointAuthMethod == "attest_tls_client_auth"
}

// HasJWTAssertionAuth returns whether this client authenticates with RFC 7523 JWT assertions.
func (c ClientConfig) HasJWTAssertionAuth() bool {
	return c.TokenEndpointAuthMethod == "private_key_jwt" ||
		c.TokenEndpointAuthMethod == "client_secret_jwt"
}

// ValidateRedirectURI validates a redirect URI against this client's registered URIs
func (c ClientConfig) ValidateRedirectURI(requestedURI string) bool {
	return utils.ValidateClientRedirectURI(requestedURI, c.RedirectURIs)
}

// Validate validates the configuration
func (c *Config) Validate() error {
	for _, err := range c.envErrors {
		if err != nil {
			return err
		}
	}

	if c.Security.JWTSecret == "" {
		return fmt.Errorf("JWT secret is required")
	}

	if len(c.Security.JWTSecret) < 32 {
		return fmt.Errorf("JWT secret must be at least 32 characters for security (current length: %d)", len(c.Security.JWTSecret))
	}

	if c.Security.EncryptionKey == "" {
		return fmt.Errorf("encryption key is required")
	}

	if len(c.Security.EncryptionKey) != 32 {
		return fmt.Errorf("encryption key must be exactly 32 bytes (256 bits) for AES-256")
	}

	// if c.Server.Port <= 0 || c.Server.Port > 65535 {
	// 	return fmt.Errorf("invalid server port: %d", c.Server.Port)
	// }

	// if c.Server.Host == "" {
	// 	return fmt.Errorf("server host is required")
	// }

	// Validate mode-specific configuration
	if c.IsLocalMode() {
		if len(c.Users) == 0 {
			return fmt.Errorf("local mode requires at least one user to be configured")
		}
		if c.UpstreamProvider.ProviderURL != "" {
			return fmt.Errorf("upstream_provider should not be configured in local mode")
		}
	} else if c.IsProxyMode() {
		// Check if upstream provider is configured either in YAML (legacy) or environment variables (new)
		hasYAMLConfig := c.UpstreamProvider.ProviderURL != "" && c.UpstreamProvider.ProviderURL != "https://example.com"
		hasEnvConfig := os.Getenv("UPSTREAM_PROVIDER_URL") != ""

		if !hasYAMLConfig && !hasEnvConfig {
			return fmt.Errorf("proxy mode requires upstream_provider.provider_url to be configured either in config.yaml or via UPSTREAM_PROVIDER_URL environment variable")
		}
		// Users can be configured in proxy mode but will be ignored
	}

	if err := c.validateRemoteIssuers(); err != nil {
		return err
	}

	// Validate clients
	for i, client := range c.Clients {
		if client.ID == "" {
			return fmt.Errorf("client %d: client ID is required", i)
		}

		// Skip disabled clients
		if !client.IsEnabled() {
			continue
		}

		// Public clients don't need secrets, but confidential clients do.
		// Exceptions: attestation auth and private_key_jwt (asymmetric) don't require a shared secret.
		needsSecret := !client.Public &&
			!client.HasAttestationAuth() &&
			client.TokenEndpointAuthMethod != "private_key_jwt"
		if needsSecret && client.Secret == "" {
			return fmt.Errorf("client %s: client secret is required for confidential clients", client.ID)
		}
		if client.TokenEndpointAuthMethod == "private_key_jwt" && client.Jwks == "" && client.JwksURI == "" {
			return fmt.Errorf("client %s: private_key_jwt requires jwks or jwks_uri", client.ID)
		}
		if client.TokenEndpointAuthMethod == "client_secret_jwt" && client.Secret == "" {
			return fmt.Errorf("client %s: client_secret_jwt requires a client secret", client.ID)
		}

		// Validate grant types
		for _, grantType := range client.GrantTypes {
			if !isValidGrantType(grantType) {
				return fmt.Errorf("client %s: invalid grant type: %s", client.ID, grantType)
			}
		}

		// Validate token endpoint auth method
		if !isValidTokenEndpointAuthMethod(client.TokenEndpointAuthMethod) {
			return fmt.Errorf("client %s: invalid token endpoint auth method: %s", client.ID, client.TokenEndpointAuthMethod)
		}

		// Validate attestation configuration if using attestation auth
		if client.HasAttestationAuth() {
			if client.AttestationConfig == nil {
				return fmt.Errorf("client %s: attestation configuration required for attestation-based auth", client.ID)
			}
			if err := c.validateAttestationConfig(client); err != nil {
				return fmt.Errorf("client %s: %w", client.ID, err)
			}
		}

		// Authorization code flow requires redirect URIs
		if contains(client.GrantTypes, "authorization_code") && len(client.RedirectURIs) == 0 {
			return fmt.Errorf("client %s: redirect URIs required for authorization_code grant", client.ID)
		}

		// Validate that all redirect URIs are absolute (including custom schemes)
		// or normalized local paths (starting with "/")
		for _, uri := range client.RedirectURIs {
			if uri == "" {
				return fmt.Errorf("client %s: redirect URI cannot be empty", client.ID)
			}
			if strings.HasPrefix(uri, "/") {
				continue
			}

			parsedURI, err := url.Parse(uri)
			if err != nil || !parsedURI.IsAbs() {
				return fmt.Errorf("client %s: redirect URI must be absolute or normalized: %s", client.ID, uri)
			}
		}
	}

	// Validate attestation configuration if present
	if c.Attestation != nil {
		if err := c.Attestation.Validate(); err != nil {
			return fmt.Errorf("attestation configuration: %w", err)
		}
	}

	// Validate database configuration
	if err := c.validateDatabaseConfig(); err != nil {
		return fmt.Errorf("database configuration: %w", err)
	}

	return nil
}

// validateAttestationConfig validates attestation configuration for a client
func (c *Config) validateAttestationConfig(client ClientConfig) error {
	if client.AttestationConfig == nil {
		return fmt.Errorf("attestation config is nil")
	}

	return client.AttestationConfig.Validate()
}

// validateDatabaseConfig validates the database configuration
func (c *Config) validateDatabaseConfig() error {
	// Validate database type
	if c.Database.Type == "" {
		return fmt.Errorf("database type is required")
	}

	validTypes := []string{"memory", "sqlite", "postgres"}
	if !contains(validTypes, c.Database.Type) {
		return fmt.Errorf("invalid database type '%s', must be one of: %s", c.Database.Type, strings.Join(validTypes, ", "))
	}

	// Validate database path for SQLite
	if c.Database.Type == "sqlite" {
		if c.Database.Path == "" {
			return fmt.Errorf("database path is required when using sqlite database type")
		}
		// Basic path validation - should not be just a directory separator or contain invalid characters
		if strings.TrimSpace(c.Database.Path) == "" {
			return fmt.Errorf("database path cannot be empty or only whitespace")
		}
		if strings.Contains(c.Database.Path, "..") {
			return fmt.Errorf("database path cannot contain '..' for security reasons")
		}
	}

	// Validate database path for PostgreSQL (used as connection string)
	if c.Database.Type == "postgres" {
		if c.Database.Path == "" {
			return fmt.Errorf("database connection string is required when using postgres database type")
		}
	}

	return nil
}

// Type alias for backward compatibility
type User = UserConfig

// GetEffectiveBaseURL returns the effective base URL considering proxy headers
func (c *Config) GetEffectiveBaseURL(r *http.Request) string {
	return utils.GetEffectiveBaseURL(c.PublicBaseURL, r)
}

// GetClientByID returns a client by ID
func (c *Config) GetClientByID(clientID string) (*ClientConfig, bool) {
	for _, client := range c.Clients {
		if client.ID == clientID {
			return &client, true
		}
	}
	return nil, false
}

// GetUserByUsername returns a user by username
func (c *Config) GetUserByUsername(username string) (*UserConfig, bool) {
	for _, user := range c.Users {
		if user.Username == username {
			return &user, true
		}
	}
	return nil, false
}

// GetUserByID returns a user by ID
func (c *Config) GetUserByID(userID string) (*UserConfig, bool) {
	for _, user := range c.Users {
		if user.ID == userID {
			return &user, true
		}
	}
	return nil, false
}

// GetFirstClient returns the first configured client (useful for testing)
func (c *Config) GetFirstClient() (*ClientConfig, bool) {
	if len(c.Clients) > 0 {
		return &c.Clients[0], true
	}
	return nil, false
}

// IsProxyMode returns true if the server is configured to proxy to an upstream provider
func (c *Config) IsProxyMode() bool {
	// Check if upstream provider is configured in YAML or environment variables
	return c.UpstreamProvider.ProviderURL != "" && c.UpstreamProvider.ProviderURL != "https://example.com"
}

// IsLocalMode returns true if the server is configured to use local users
func (c *Config) IsLocalMode() bool {
	return !c.IsProxyMode()
}

// SetDefaults sets default values for configuration options that are not specified
func (c *Config) SetDefaults() {
	// Set default security values
	if c.Security.TokenExpirySeconds == 0 {
		c.Security.TokenExpirySeconds = 3600 // 1 hour
	}
	if c.Security.RefreshTokenExpirySeconds == 0 {
		c.Security.RefreshTokenExpirySeconds = 86400 // 24 hours
	}
	if c.Security.AuthorizationCodeExpirySeconds == 0 {
		c.Security.AuthorizationCodeExpirySeconds = 600 // 10 minutes
	}
	if c.Security.DeviceCodeExpirySeconds == 0 {
		c.Security.DeviceCodeExpirySeconds = 1800 // 30 minutes
	}

	// Set default database values
	if c.Database.Type == "" {
		c.Database.Type = "memory" // Default to memory storex
	}
	if c.Database.Path == "" && c.Database.Type == "sqlite" {
		c.Database.Path = "oauth2.db" // Default SQLite path
	}

	// Set default API protection values (disabled by default for security)
	// These should be explicitly enabled by administrators
	if !c.Security.EnableRegistrationAPI && os.Getenv("ENABLE_REGISTRATION_API") == "" {
		// Default is false - registration API is disabled
		c.Security.EnableRegistrationAPI = false
	}
	if !c.Security.EnableTrustAnchorAPI && os.Getenv("ENABLE_TRUST_ANCHOR_API") == "" {
		// Default is false - trust anchor API is disabled
		c.Security.EnableTrustAnchorAPI = false
	}

	// Ensure attestation block exists so handlers can safely check fields
	if c.Attestation == nil {
		c.Attestation = &AttestationConfig{}
	}

	// DPoP defaults (disabled unless explicitly enabled)
	if c.DPoP == nil {
		c.DPoP = &DPoPConfig{}
	}
	if c.DPoP.MaxClockSkewSeconds <= 0 {
		c.DPoP.MaxClockSkewSeconds = 120
	}

	// Set default CIMD configuration
	if c.CIMD == nil {
		c.CIMD = &CIMDConfig{}
	}
	if c.CIMD.CacheMaxSeconds == 0 {
		c.CIMD.CacheMaxSeconds = 86400 // 1 day
	}
	if c.CIMD.FetchLimit == 0 {
		c.CIMD.FetchLimit = 60 // default requests per window
	}
	if c.CIMD.FetchWindowSeconds == 0 {
		c.CIMD.FetchWindowSeconds = 60 // default window in seconds
	}

	// Upstream prompt policy defaults (safe even when disabled)
	if c.UpstreamPromptPolicy.Mode == "" {
		c.UpstreamPromptPolicy.Mode = "set_if_missing"
	}
	if c.UpstreamPromptPolicy.DefaultPrompt == "" {
		c.UpstreamPromptPolicy.DefaultPrompt = "consent"
	}
	if c.UpstreamPromptPolicy.CustomPrompt == "" {
		c.UpstreamPromptPolicy.CustomPrompt = "login"
	}
	if c.UpstreamPromptPolicy.CustomScope == "" {
		c.UpstreamPromptPolicy.CustomScope = "CUSTOM"
	}
	if c.UpstreamPromptPolicy.CustomAuthorizationDetailsType == "" {
		c.UpstreamPromptPolicy.CustomAuthorizationDetailsType = "openid_credential"
	}
	if c.UpstreamPromptPolicy.CustomCredentialConfigurationID == "" {
		c.UpstreamPromptPolicy.CustomCredentialConfigurationID = "CUSTOM"
	}

	// Named upstream prompt policies defaults
	for i := range c.UpstreamPromptPolicies {
		if strings.TrimSpace(c.UpstreamPromptPolicies[i].Name) == "" {
			continue
		}
		if c.UpstreamPromptPolicies[i].Mode == "" {
			c.UpstreamPromptPolicies[i].Mode = "set_if_missing"
		}
		if c.UpstreamPromptPolicies[i].Action == "" {
			c.UpstreamPromptPolicies[i].Action = "set"
		}
	}
}

func isValidGrantType(grantType string) bool {
	validGrantTypes := []string{
		"authorization_code",
		"client_credentials",
		"password",
		"refresh_token",
		"urn:ietf:params:oauth:grant-type:device_code",
		"urn:ietf:params:oauth:grant-type:token-exchange",
	}
	return contains(validGrantTypes, grantType)
}

func isValidTokenEndpointAuthMethod(method string) bool {
	validMethods := []string{
		"client_secret_basic",
		"client_secret_post",
		"client_secret_jwt",
		"private_key_jwt",
		"none",
		"attest_jwt_client_auth", // New attestation method
		"attest_tls_client_auth", // New attestation method
	}
	return contains(validMethods, method)
}

// Helper function to check if a slice contains a string
func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}
