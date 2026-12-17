package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"flag"

	"html/template"
	"os"
	"path/filepath"

	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ory/fosite/storage"
	"github.com/ory/fosite/token/jwt"
	"github.com/sirupsen/logrus"

	"github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/handler/oauth2"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"oauth2-server/internal/attestation"
	"oauth2-server/internal/auth"
	"oauth2-server/internal/handlers"
	"oauth2-server/internal/metrics"
	"oauth2-server/internal/middleware"
	"oauth2-server/internal/store"
	"oauth2-server/internal/token"
	"oauth2-server/pkg/config"
)

// Version information - set during build
var (
	Version   = "dev"
	GitCommit = "unknown"
	BuildTime = "unknown"
)

// Create a logger instance
var log = logrus.New()

var (
	// Application configuration
	configuration *config.Config

	// OAuth2 provider and stores
	oauth2Provider fosite.OAuth2Provider
	dataStore      store.Storage        // Use our custom storage interface
	customStorage  *store.CustomStorage // Custom storage wrapper

	// TokenStrategy
	AccessTokenStrategy  oauth2.AccessTokenStrategy
	RefreshTokenStrategy oauth2.RefreshTokenStrategy

	// Handlers
	registrationHandler               *handlers.RegistrationHandler
	deviceCodeHandler                 *handlers.DeviceCodeHandler
	introspectionHandler              *handlers.IntrospectionHandler
	authorizationIntrospectionHandler *handlers.AuthorizationIntrospectionHandler
	discoveryHandler                  *handlers.DiscoveryHandler
	statusHandler                     *handlers.StatusHandler
	tokenHandler                      *token.TokenHandler
	revokeHandler                     *handlers.RevokeHandler
	jwksHandler                       *handlers.JWKSHandler
	healthHandler                     *handlers.HealthHandler
	oauth2DiscoveryHandler            *handlers.OAuth2DiscoveryHandler
	authorizeHandler                  *handlers.AuthorizeHandler
	claimsHandler                     *handlers.ClaimsHandler
	versionHandler                    *handlers.VersionHandler
	userinfoHandler                   *handlers.UserInfoHandler
	callbackHandler                   *handlers.CallbackHandler
	trustAnchorHandler                *handlers.TrustAnchorHandler

	// Secret manager for encrypted storage
	secretManager *store.SecretManager

	// Metrics collector
	metricsCollector *metrics.MetricsCollector

	// Attestation manager
	attestationManager *attestation.VerifierManager

	// RFC 7523 client assertion verifier
	assertionVerifier *auth.AssertionVerifier

	// Client authentication strategy (token + PAR)
	clientAuthStrategy fosite.ClientAuthenticationStrategy

	// Signer for JWT ID token signing (RS256)
	jwtSigner *jwt.DefaultSigner

	// Templates
	templates *template.Template
)

// Maps for persisting original authorization state through the OAuth2 flow in proxy mode
var authCodeToStateMap = make(map[string]string)                          // authorization_code -> original_state
var authCodeToNonceMap = make(map[string]string)                          // authorization_code -> original_nonce
var authCodeToDPoPJKTMap = make(map[string]string)                        // authorization_code -> dpop_jkt
var authCodeToClientIDMap = make(map[string]string)                       // authorization_code -> client_id
var authCodeIssuedAtMap = make(map[string]time.Time)                      // authorization_code -> issued_at
var deviceCodeToUpstreamMap = make(map[string]handlers.DeviceCodeMapping) // proxy_device_code -> upstream device code mapping
var accessTokenToIssuerStateMap = make(map[string]string)                 // access_token -> issuer_state
var UpstreamSessionMap = make(map[string]handlers.UpstreamSessionData)    // proxy_state -> upstream session data

// Map to store plain text secrets for privileged clients
var privilegedClientSecrets = make(map[string]string)

func main() {
	cli := parseServerFlags()
	if *cli.showHelp || *cli.helpShort {
		flag.Usage()
		return
	}
	if *cli.showVersion || *cli.versionShort {
		printVersion()
		return
	}

	log.Printf("🚀 Starting OAuth2 Server v%s (commit: %s)", Version, GitCommit)
	loadDotEnv()

	configPath := resolveConfigPath(cli)
	mustLoadConfiguration(configPath)
	if *cli.dumpConfig {
		dumpConfigAndExit(*cli.dumpConfigOutput)
		return
	}

	configureLogger()
	initSecretManager()
	logIdentityMode()
	maybeFetchUpstreamOIDC()
	initMetricsAndStores()
	mustInitClientsAndUsers()
	maybeInitAttestation(configPath)
	mustInitOAuth2AndHandlers()
	startHTTPServer()
}

func initializeClients() error {
	loadExistingSQLiteClients()
	for _, client := range configuration.Clients {
		if err := registerConfiguredClient(client); err != nil {
			return err
		}
	}
	log.Printf("✅ Stores initialized with %d clients", len(customStorage.Clients))
	metricsCollector.UpdateRegisteredClients(float64(len(customStorage.Clients)))
	return nil
}

// Add this function to initialize users
func initializeUsers() error {

	// Load users from configuration
	if len(configuration.Users) > 0 {
		for _, user := range configuration.Users {

			// Make a copy of the user to avoid issues with loop variables
			newUser := storage.MemoryUserRelation{
				Username: user.Username,
				Password: user.Password,
			}

			customStorage.Users[user.ID] = newUser

			log.Printf("✅ Registered user: %s (%s)", user.Username, user.ID)
		}
	}

	log.Printf("✅ User store initialized with %d users", len(customStorage.Users))

	// Update metrics with initial user count
	metricsCollector.UpdateRegisteredUsers(float64(len(customStorage.Users)))

	return nil
}

func initializeOAuth2Provider() error {
	log.Printf("🔍 Initializing OAuth2 provider...")
	log.Printf("🔍 Configuration: %v", configuration != nil)
	log.Printf("🔍 MemoryStore: %v", dataStore != nil)

	// Generate RSA key for JWT signing
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("failed to generate RSA key: %w", err)
	}
	log.Printf("✅ RSA key generated")

	// Configure OAuth2 provider with minimal settings
	log.Printf("🔍 Configuration details:")
	log.Printf("🔍   Security.TokenExpirySeconds: %d", configuration.Security.TokenExpirySeconds)
	log.Printf("🔍   Security.JWTSecret length: %d", len(configuration.Security.JWTSecret))
	log.Printf("🔍   Server.BaseURL: %s", configuration.PublicBaseURL)
	tokenURL := strings.TrimRight(configuration.PublicBaseURL, "/") + "/token"
	config := &fosite.Config{
		AccessTokenLifespan:   time.Duration(configuration.Security.TokenExpirySeconds) * time.Second,
		RefreshTokenLifespan:  time.Duration(configuration.Security.RefreshTokenExpirySeconds) * time.Second,
		AuthorizeCodeLifespan: time.Duration(configuration.Security.AuthorizationCodeExpirySeconds) * time.Second,
		// Add some important configuration that might be missing
		ScopeStrategy:              fosite.HierarchicScopeStrategy,
		AudienceMatchingStrategy:   fosite.DefaultAudienceMatchingStrategy,
		SendDebugMessagesToClients: true, // Enable debug messages for development
		// Set the HMAC secret from our configuration
		GlobalSecret: []byte(configuration.Security.JWTSecret),
		// Set the ID token issuer
		IDTokenIssuer: configuration.PublicBaseURL,
		// RFC 7523 audience identity (token endpoint)
		TokenURL: tokenURL,
		// PKCE enforcement (FAPI2 / security best practice)
		EnforcePKCE: configuration.Security.EnablePKCE,
		// RFC 8693
		TokenExchangeEnabled: true,
		TokenExchangeTokenTypes: []string{
			"urn:ietf:params:oauth:token-type:access_token",
			"urn:ietf:params:oauth:token-type:refresh_token",
		},
	}
	log.Printf("✅ Fosite config created (EnforcePKCE=%t)", config.EnforcePKCE)

	// FAPI2-SP-FINAL: private_key_jwt aud must be the AS issuer identifier (not token/PAR URL).
	issuer := strings.TrimRight(configuration.PublicBaseURL, "/")
	assertionAudiences := []string{
		issuer,
		configuration.PublicBaseURL,
	}
	assertionVerifier = auth.NewAssertionVerifier(customStorage, secretManager, assertionAudiences)
	clientAuthStrategy = auth.NewClientAuthStrategy(attestationManager, customStorage, configuration, assertionVerifier)
	config.ClientAuthenticationStrategy = clientAuthStrategy
	log.Printf("✅ Client authentication strategy configured (RFC 7523 + attestation)")

	// Setup the RFC8693 handler...
	AccessTokenStrategy = compose.NewOAuth2HMACStrategy(config)
	RefreshTokenStrategy = compose.NewOAuth2HMACStrategy(config)
	log.Printf("✅ Token strategies created")

	// Custom storage should already be created in main()
	// Just ensure it's properly initialized
	if customStorage == nil {
		log.Fatalf("❌ Custom storage not initialized")
	}

	// Create a selective OAuth2 provider with only the features we need
	log.Printf("🔍 About to call compose.Compose with selective factories...")

	// Define key getter for JWT signing
	keyGetter := func(context.Context) (interface{}, error) {
		return privateKey, nil
	}
	// Initialize package-level jwtSigner for reuse
	jwtSigner = &jwt.DefaultSigner{GetPrivateKey: keyGetter}

	oauth2Provider = compose.Compose(
		config,
		customStorage,
		&compose.CommonStrategy{
			CoreStrategy:               compose.NewOAuth2HMACStrategy(config),
			RFC8628CodeStrategy:        compose.NewDeviceStrategy(config),
			OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(keyGetter, config),
			Signer:                     jwtSigner,
		},
		compose.OAuth2AuthorizeExplicitFactory,
		// OpenID Connect (must follow authorize-code / device factories)
		compose.OpenIDConnectExplicitFactory,
		compose.OpenIDConnectRefreshFactory,
		compose.OpenIDConnectDeviceFactory,
		compose.OAuth2ClientCredentialsGrantFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		// OAuth2ResourceOwnerPasswordCredentialsFactory is deprecated but required for existing tests
		//lint:ignore SA1019 Required for authorization introspection test that uses password grant
		compose.OAuth2ResourceOwnerPasswordCredentialsFactory,
		compose.OAuth2TokenIntrospectionFactory,
		compose.OAuth2TokenRevocationFactory,
		compose.OAuth2PKCEFactory,
		compose.RFC8628DeviceFactory,
		compose.RFC8628DeviceAuthorizationTokenFactory,
		compose.RFC8693TokenExchangeFactory,
	)
	log.Printf("✅ OAuth2 provider created")

	return nil
}

func initializeHandlers() {
	// Initialize OAuth2 handlers

	// Set version information in the handlers package
	handlers.SetVersionInfo(Version, GitCommit, BuildTime)

	registrationHandler = handlers.NewRegistrationHandler(customStorage, secretManager, trustAnchorHandler, attestationManager, configuration, log)
	healthHandler = handlers.NewHealthHandler(configuration, dataStore)
	oauth2DiscoveryHandler = handlers.NewOAuth2DiscoveryHandler(configuration, attestationManager)

	// Initialize OAuth2 flow handlers
	authorizeHandler = handlers.NewAuthorizeHandler(oauth2Provider, configuration, log, metricsCollector, customStorage, &UpstreamSessionMap, clientAuthStrategy)
	tokenHandler = token.NewTokenHandler(oauth2Provider, configuration, log, metricsCollector, attestationManager, customStorage, secretManager, &authCodeToStateMap, &authCodeToNonceMap, &authCodeToDPoPJKTMap, &authCodeToClientIDMap, &authCodeIssuedAtMap, &deviceCodeToUpstreamMap, &accessTokenToIssuerStateMap, AccessTokenStrategy, RefreshTokenStrategy, jwtSigner, clientAuthStrategy)
	introspectionHandler = handlers.NewIntrospectionHandler(oauth2Provider, configuration, log, attestationManager, dataStore, secretManager, assertionVerifier, privilegedClientSecrets, &accessTokenToIssuerStateMap)
	authorizationIntrospectionHandler = handlers.NewAuthorizationIntrospectionHandler(oauth2Provider, configuration, log, dataStore, secretManager, privilegedClientSecrets, &accessTokenToIssuerStateMap)
	revokeHandler = handlers.NewRevokeHandler(oauth2Provider, log)
	userinfoHandler = handlers.NewUserInfoHandler(configuration, oauth2Provider, metricsCollector, log, dataStore, &accessTokenToIssuerStateMap)

	// Initialize discovery and utility handlers
	discoveryHandler = handlers.NewDiscoveryHandler(configuration)
	// Debug: check jwtSigner before wiring into JWKSHandler
	if jwtSigner == nil {
		log.Printf("⚠️ JWKS: jwtSigner is nil when initializing handlers - JWKS will serve placeholder key")
		jwksHandler = handlers.NewJWKSHandler(nil)
	} else {
		log.Printf("🔍 JWKS: jwtSigner present, wiring key getter into JWKS handler")
		jwksHandler = handlers.NewJWKSHandler(jwtSigner.GetPrivateKey)
	}
	statusHandler = handlers.NewStatusHandler(configuration, Version, GitCommit, BuildTime)
	versionHandler = handlers.NewVersionHandler()
	claimsHandler = handlers.NewClaimsHandler(configuration, log)
	callbackHandler = handlers.NewCallbackHandler(configuration, log, &UpstreamSessionMap, &authCodeToStateMap, &authCodeToNonceMap, &authCodeToDPoPJKTMap, &authCodeToClientIDMap, &authCodeIssuedAtMap, claimsHandler, customStorage)

	// Initialize device flow handler
	deviceCodeHandler = handlers.NewDeviceCodeHandler(oauth2Provider, dataStore, secretManager, templates, configuration, log, &deviceCodeToUpstreamMap, &UpstreamSessionMap)

	log.Printf("✅ OAuth2 handlers initialized")
}

func loadTemplates() error {
	// Get templates directory relative to config file
	configPath := os.Getenv("CONFIG_FILE")
	if configPath == "" {
		configPath = "config.yaml"
	}
	configDir := filepath.Dir(configPath)
	templatesDir := filepath.Join(configDir, "templates")

	if _, err := os.Stat(templatesDir); os.IsNotExist(err) {
		return fmt.Errorf("templates directory not found: %s", templatesDir)
	}

	funcMap := template.FuncMap{
		"split": strings.Split,
	}

	var err error
	templates = template.New("").Funcs(funcMap)
	templates, err = templates.ParseGlob(filepath.Join(templatesDir, "*.html"))
	if err != nil {
		return fmt.Errorf("failed to parse templates: %w", err)
	}

	log.Printf("✅ Templates loaded")

	return nil
}

func setupRoutes() {
	// Metrics endpoint - register first
	http.Handle("/metrics", proxyAwareMiddleware(promhttp.Handler()))

	// OAuth2 callback endpoint - mode-aware (handles both proxy and local callbacks)
	http.Handle("/callback", proxyAwareMiddleware(metricsCollector.Middleware(http.HandlerFunc(callbackHandler.ServeHTTP))))

	// OAuth2 endpoints - use mode-aware handlers
	http.Handle("/authorize", corsAndProxyMiddleware(metricsCollector.Middleware(http.HandlerFunc(authorizeHandler.ServeHTTP))))
	http.Handle("/par", corsAndProxyMiddleware(metricsCollector.Middleware(http.HandlerFunc(authorizeHandler.ServePAR))))
	http.Handle("/token", corsAndProxyMiddleware(metricsCollector.Middleware(http.HandlerFunc(tokenHandler.ServeHTTP))))
	http.Handle("/introspect", corsAndProxyMiddleware(metricsCollector.Middleware(http.HandlerFunc(introspectionHandler.ServeHTTP))))
	http.Handle("/authorization-introspection", corsAndProxyMiddleware(metricsCollector.Middleware(http.HandlerFunc(authorizationIntrospectionHandler.ServeHTTP))))
	http.Handle("/revoke", corsAndProxyMiddleware(metricsCollector.Middleware(http.HandlerFunc(revokeHandler.ServeHTTP))))
	http.Handle("/userinfo", corsAndProxyMiddleware(metricsCollector.Middleware(http.HandlerFunc(userinfoHandler.ServeHTTP))))

	// Consent endpoint for proxy mode forced consent
	http.Handle("/auth/consent", corsAndProxyMiddleware(metricsCollector.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		callbackHandler.HandleProxyConsent(w, r)
	}))))

	// Device flow endpoints - use our custom device authorization but store in fosite-compatible format
	http.Handle("/device/authorize", proxyAwareMiddleware(metricsCollector.Middleware(http.HandlerFunc(deviceCodeHandler.HandleDeviceAuthorization))))
	http.Handle("/device", proxyAwareMiddleware(metricsCollector.Middleware(http.HandlerFunc(deviceCodeHandler.ShowVerificationPage))))
	http.Handle("/device/verify", proxyAwareMiddleware(metricsCollector.Middleware(http.HandlerFunc(deviceCodeHandler.HandleVerification))))
	http.Handle("/device/consent", proxyAwareMiddleware(metricsCollector.Middleware(http.HandlerFunc(deviceCodeHandler.HandleConsent))))

	// Registration endpoints
	http.Handle("/register", protectedMiddleware(log, configuration.Security.APIKey, configuration.Security.EnableRegistrationAPI)(metricsCollector.Middleware(http.HandlerFunc(registrationHandler.HandleRegistration))))
	http.Handle("/clients/", protectedMiddleware(log, configuration.Security.APIKey, configuration.Security.EnableRegistrationAPI)(metricsCollector.Middleware(http.HandlerFunc(registrationHandler.HandleClients))))

	// Trust anchor management endpoints
	http.Handle("/trust-anchor/", protectedMiddleware(log, configuration.Security.APIKey, configuration.Security.EnableTrustAnchorAPI)(metricsCollector.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Extract the name from the path
		path := strings.TrimPrefix(r.URL.Path, "/trust-anchor/")
		if path == "" {
			// List all trust anchors
			trustAnchorHandler.HandleList(w, r)
			return
		}

		// Handle specific trust anchor by name
		switch r.Method {
		case "POST":
			trustAnchorHandler.HandleUpload(w, r, path)
		case "DELETE":
			trustAnchorHandler.HandleDelete(w, r, path)
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	}))))

	// Discovery endpoints with CORS support
	http.Handle("/.well-known/oauth-authorization-server", corsAndProxyMiddleware(metricsCollector.Middleware(http.HandlerFunc(oauth2DiscoveryHandler.ServeHTTP))))
	http.Handle("/.well-known/openid-configuration", corsAndProxyMiddleware(metricsCollector.Middleware(http.HandlerFunc(discoveryHandler.ServeHTTP))))
	http.Handle("/.well-known/jwks.json", corsAndProxyMiddleware(metricsCollector.Middleware(http.HandlerFunc(jwksHandler.ServeHTTP))))

	// Stats endpoint
	http.Handle("/stats", proxyAwareMiddleware(metricsCollector.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		statisticsHandler := handlers.StatisticsHandler{
			Storage: customStorage,
			Metrics: metricsCollector,
		}
		statisticsHandler.ServeHTTP(w, r)
	}))))

	// Health endpoint
	http.Handle("/health", proxyAwareMiddleware(metricsCollector.Middleware(http.HandlerFunc(healthHandler.ServeHTTP))))

	// Version endpoint
	http.Handle("/version", proxyAwareMiddleware(metricsCollector.Middleware(http.HandlerFunc(versionHandler.ServeHTTP))))

	// Claims display endpoints
	http.Handle("/claims", proxyAwareMiddleware(metricsCollector.Middleware(http.HandlerFunc(claimsHandler.ServeHTTP))))

	// Root status page
	http.Handle("/", proxyAwareMiddleware(metricsCollector.Middleware(http.HandlerFunc(statusHandler.ServeHTTP))))

	http.Handle("/status", proxyAwareMiddleware(metricsCollector.Middleware(http.HandlerFunc(statusHandler.ServeHTTP))))

	log.Printf("✅ Routes set up successfully")
}

// Combined middleware for all HTTP endpoints
func corsAndProxyMiddleware(handler http.Handler) http.Handler {
	log.Printf("🔧 [MIDDLEWARE] Setting up corsAndProxyMiddleware for handler")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("🔄 [CORS+PROXY] Processing request: %s %s", r.Method, r.URL.Path)
		origin := r.Header.Get("Origin")
		allowedOrigins := []string{
			"https://demo-app.oauth2-server.orb.local",
			"http://localhost:8001",
			"https://localhost:8001",
		}
		allowOrigin := ""
		for _, allowed := range allowedOrigins {
			if allowed == origin {
				allowOrigin = allowed
				break
			}
		}
		if allowOrigin == "" {
			allowOrigin = "*"
		}
		w.Header().Set("Access-Control-Allow-Origin", allowOrigin)
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, DPoP")
		if allowOrigin != "*" {
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		// Call proxy-aware middleware
		proxyAwareMiddleware(handler).ServeHTTP(w, r)
	})
}

// Middleware for proxy awareness
func proxyAwareMiddleware(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		normalizedQuery := middleware.NormalizeEscapedQuerySeparators(r)

		// Store original values (with defaults for logging)
		originalHost := r.Host
		originalScheme := r.URL.Scheme
		if originalScheme == "" {
			originalScheme = "http" // Default assumption
		}

		// Handle X-Forwarded-Proto (HTTP/HTTPS)
		if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
			r.URL.Scheme = proto
			if proto == "https" {
				r.TLS = &tls.ConnectionState{} // Indicate HTTPS to the application
			}
		}

		// Handle X-Forwarded-Host (hostname and port)
		if host := r.Header.Get("X-Forwarded-Host"); host != "" {
			r.Host = host
			r.URL.Host = host
		}

		// Handle X-Forwarded-For (original client IP)
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			// Take the first IP in the chain (original client)
			if ips := strings.Split(xff, ","); len(ips) > 0 {
				r.RemoteAddr = strings.TrimSpace(ips[0])
			}
		}

		// Handle X-Real-IP (alternative to X-Forwarded-For)
		if realIP := r.Header.Get("X-Real-IP"); realIP != "" {
			r.RemoteAddr = realIP
		}

		// Handle X-Forwarded-Port
		if port := r.Header.Get("X-Forwarded-Port"); port != "" {
			// Update host to include the forwarded port if not already present
			if !strings.Contains(r.Host, ":") {
				r.Host = r.Host + ":" + port
				r.URL.Host = r.Host
			}
		}

		// Log proxy information for debugging
		log.Printf("🔄 Proxy-aware request: %s %s (Original: %s://%s, Forwarded: %s://%s)",
			r.Method, r.RequestURI,
			originalScheme, originalHost,
			r.URL.Scheme, r.Host)
		if normalizedQuery {
			log.Printf("⚠️ Normalized escaped query separators for request path %s", r.URL.Path)
		}

		handler.ServeHTTP(w, r)
	})
}

// Combined middleware for protected HTTP endpoints (with API key auth)
func protectedMiddleware(log *logrus.Logger, apiKey string, enableAPI bool) func(http.Handler) http.Handler {
	return func(handler http.Handler) http.Handler {
		return middleware.APIKeyAuth(log, apiKey)(func(w http.ResponseWriter, r *http.Request) {
			if !enableAPI {
				log.Printf("❌ API endpoint disabled: %s", r.URL.Path)
				http.Error(w, "API endpoint disabled", http.StatusForbidden)
				return
			}
			corsAndProxyMiddleware(handler).ServeHTTP(w, r)
		})
	}
}
