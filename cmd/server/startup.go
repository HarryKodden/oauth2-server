package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/joho/godotenv"
	"github.com/ory/fosite/storage"
	"github.com/sirupsen/logrus"

	"oauth2-server/internal/attestation"
	"oauth2-server/internal/handlers"
	"oauth2-server/internal/metrics"
	"oauth2-server/internal/store"
	"oauth2-server/internal/store/storages"
	"oauth2-server/pkg/config"
)

type serverCLI struct {
	showVersion      *bool
	versionShort     *bool
	showHelp         *bool
	helpShort        *bool
	configFile       *string
	configShort      *string
	dumpConfig       *bool
	dumpConfigOutput *string
}

func parseServerFlags() *serverCLI {
	cli := &serverCLI{
		showVersion:      flag.Bool("version", false, "Show version information"),
		versionShort:     flag.Bool("v", false, "Show version information (short)"),
		showHelp:         flag.Bool("help", false, "Show help information"),
		helpShort:        flag.Bool("h", false, "Show help information (short)"),
		configFile:       flag.String("config", "config.yaml", "Path to configuration file"),
		configShort:      flag.String("c", "config.yaml", "Path to configuration file (short)"),
		dumpConfig:       flag.Bool("dump-config", false, "Write effective configuration (file+env) as YAML and exit"),
		dumpConfigOutput: flag.String("dump-config-output", "-", "Destination for --dump-config (- for stdout)"),
	}
	flag.Usage = printServerUsage
	flag.Parse()
	return cli
}

func printServerUsage() {
	fmt.Fprintf(flag.CommandLine.Output(), "OAuth2 Server\n\n")
	fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s [options]\n\n", os.Args[0])
	fmt.Fprintf(flag.CommandLine.Output(), "Options:\n")
	flag.PrintDefaults()
	fmt.Fprintf(flag.CommandLine.Output(), "\nEnvironment Variables:\n")
	fmt.Fprintf(flag.CommandLine.Output(), "  CONFIG_FILE    Path to configuration file (overrides --config/-c)\n")
	fmt.Fprintf(flag.CommandLine.Output(), "\nExamples:\n")
	fmt.Fprintf(flag.CommandLine.Output(), "  %s                           # Start server with default config.yaml\n", os.Args[0])
	fmt.Fprintf(flag.CommandLine.Output(), "  %s --config custom.yaml     # Use custom configuration file\n", os.Args[0])
	fmt.Fprintf(flag.CommandLine.Output(), "  %s -c custom.yaml           # Same as above (short form)\n", os.Args[0])
	fmt.Fprintf(flag.CommandLine.Output(), "  %s --version                # Show version information\n", os.Args[0])
	fmt.Fprintf(flag.CommandLine.Output(), "  %s -v                       # Same as above (short form)\n", os.Args[0])
	fmt.Fprintf(flag.CommandLine.Output(), "  %s --dump-config            # Print effective config (file+env) as YAML\n", os.Args[0])
	fmt.Fprintf(flag.CommandLine.Output(), "  %s --dump-config --dump-config-output preserved.yaml\n", os.Args[0])
}

func printVersion() {
	fmt.Printf("OAuth2 Server\n")
	fmt.Printf("Version: %s\n", Version)
	fmt.Printf("Git Commit: %s\n", GitCommit)
	fmt.Printf("Build Time: %s\n", BuildTime)
}

func loadDotEnv() {
	if err := godotenv.Load(); err != nil {
		log.Printf("DEBUG: No .env file found or error loading: %v", err)
	}
}

func resolveConfigPath(cli *serverCLI) string {
	configPath := *cli.configFile
	if *cli.configShort != "config.yaml" {
		configPath = *cli.configShort
	}
	if envConfig := os.Getenv("CONFIG_FILE"); envConfig != "" {
		configPath = envConfig
	}
	return configPath
}

func mustLoadConfiguration(configPath string) {
	var err error
	configuration, err = config.LoadFromPath(configPath)
	if err != nil {
		log.Fatalf("❌ Failed to load configuration: %v", err)
	}
	if err := configuration.Validate(); err != nil {
		log.Fatalf("❌ Invalid configuration: %v", err)
	}
}

func dumpConfigAndExit(output string) {
	fmt.Fprintf(os.Stderr, "Writing effective configuration (includes secrets) to %s\n", output)
	if err := configuration.DumpYAMLToFile(output); err != nil {
		log.Fatalf("❌ Failed to dump configuration: %v", err)
	}
}

func configureLogger() {
	logLevel := configuration.Logging.Level
	logFormat := configuration.Logging.Format
	enableAudit := configuration.Logging.EnableAudit

	switch logLevel {
	case "debug":
		log.SetLevel(logrus.DebugLevel)
	case "info":
		log.SetLevel(logrus.InfoLevel)
	case "warn":
		log.SetLevel(logrus.WarnLevel)
	case "error":
		log.SetLevel(logrus.ErrorLevel)
	default:
		log.SetLevel(logrus.InfoLevel)
	}

	log.Infof("🔧 Log Level set to: %s (current level: %v)", logLevel, log.GetLevel())

	if logFormat == "json" {
		log.SetFormatter(&logrus.JSONFormatter{})
	} else {
		log.SetFormatter(&logrus.TextFormatter{
			FullTimestamp: true,
		})
	}

	log.Info("✅ Configuration loaded successfully")
	log.Infof("🔧 Log Level: %s, Format: %s, Audit: %t", logLevel, logFormat, enableAudit)
	log.Infof("🔧 Privileged Client ID: %s", configuration.Security.PrivilegedClientID)
}

func initSecretManager() {
	secretManager = store.NewSecretManager([]byte(configuration.Security.EncryptionKey))
	log.Info("✅ Secret manager initialized")
}

func logIdentityMode() {
	if configuration.IsProxyMode() {
		log.Info("🔄 Identity Provider Mode: PROXY (upstream provider)")
		if configuration.UpstreamProvider.ProviderURL != "" {
			log.Infof("🔗 Upstream OAuth2 Provider configured: %s", configuration.UpstreamProvider.ProviderURL)
		}
		return
	}
	log.Info("🏠 Identity Provider Mode: LOCAL (local users)")
}

func maybeFetchUpstreamOIDC() {
	providerURL := configuration.UpstreamProvider.ProviderURL
	if configuration.IsProxyMode() && providerURL != "" && providerURL != "https://example.com" {
		fetchUpstreamOIDCDiscovery(providerURL)
		return
	}
	if providerURL == "https://example.com" {
		log.Printf("⚠️  Upstream provider URL is example placeholder - skipping OIDC discovery fetch")
	}
}

func fetchUpstreamOIDCDiscovery(providerURL string) {
	log.Infof("📡 Fetching upstream OIDC discovery from: %s", providerURL+"/.well-known/openid-configuration")

	resp, err := http.Get(providerURL + "/.well-known/openid-configuration")
	if err != nil {
		log.Fatalf("❌ Failed to fetch upstream OIDC discovery: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.Fatalf("❌ Upstream OIDC discovery returned status: %d", resp.StatusCode)
	}

	var upstreamMetadata map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&upstreamMetadata); err != nil {
		log.Fatalf("❌ Failed to decode upstream OIDC discovery: %v", err)
	}

	configuration.UpstreamProvider.Metadata = upstreamMetadata
	log.Debugf("✅ Fetched upstream OIDC discovery with %d metadata fields", len(upstreamMetadata))
	maybeAutoRegisterUpstreamClient(upstreamMetadata)
}

func maybeAutoRegisterUpstreamClient(upstreamMetadata map[string]interface{}) {
	if configuration.UpstreamProvider.ClientID != "" || configuration.UpstreamProvider.ClientSecret != "" {
		log.Printf("✅ Using provided upstream client credentials")
		return
	}
	registrationEndpoint, ok := upstreamMetadata["registration_endpoint"].(string)
	if !ok || registrationEndpoint == "" {
		log.Printf("⚠️  No upstream client credentials provided and no registration_endpoint found in upstream discovery")
		return
	}
	autoRegisterUpstreamClient(registrationEndpoint, upstreamMetadata)
}

func autoRegisterUpstreamClient(registrationEndpoint string, upstreamMetadata map[string]interface{}) {
	log.Info("🔧 No upstream client credentials provided, attempting auto-registration with upstream provider")

	registrationRequest := map[string]interface{}{
		"redirect_uris":              []string{configuration.PublicBaseURL + "/callback"},
		"client_name":                "OAuth2 Federation OP",
		"grant_types":                []string{"authorization_code"},
		"scope":                      strings.Join(upstreamScopesFromMetadata(upstreamMetadata), " "),
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "client_secret_basic",
	}

	requestBody, err := json.Marshal(registrationRequest)
	if err != nil {
		log.Fatalf("❌ Failed to marshal client registration request: %v", err)
	}

	regReq, err := http.NewRequest("POST", registrationEndpoint, bytes.NewReader(requestBody))
	if err != nil {
		log.Fatalf("❌ Failed to create client registration request: %v", err)
	}
	regReq.Header.Set("Content-Type", "application/json")

	regResp, err := (&http.Client{}).Do(regReq)
	if err != nil {
		log.Fatalf("❌ Failed to register client with upstream provider: %v", err)
	}
	defer regResp.Body.Close()

	if regResp.StatusCode != http.StatusCreated && regResp.StatusCode != http.StatusOK {
		log.Fatalf("❌ Upstream client registration failed with status: %d", regResp.StatusCode)
	}

	applyUpstreamRegistrationResponse(regResp)
	log.Printf("✅ Successfully auto-registered as client with upstream provider")
}

func upstreamScopesFromMetadata(upstreamMetadata map[string]interface{}) []string {
	upstreamScopes := []string{"openid"}
	scopesSupported, ok := upstreamMetadata["scopes_supported"].([]interface{})
	if !ok {
		return upstreamScopes
	}
	upstreamScopes = make([]string, len(scopesSupported))
	for i, scope := range scopesSupported {
		if scopeStr, ok := scope.(string); ok {
			upstreamScopes[i] = scopeStr
		}
	}
	return upstreamScopes
}

func applyUpstreamRegistrationResponse(regResp *http.Response) {
	var registrationResponse map[string]interface{}
	if err := json.NewDecoder(regResp.Body).Decode(&registrationResponse); err != nil {
		log.Fatalf("❌ Failed to decode client registration response: %v", err)
	}

	clientID, ok := registrationResponse["client_id"].(string)
	if !ok || clientID == "" {
		log.Fatalf("❌ Client registration response missing client_id")
	}
	configuration.UpstreamProvider.ClientID = clientID
	log.Printf("✅ Auto-registered client ID: %s", clientID)

	clientSecret, ok := registrationResponse["client_secret"].(string)
	if !ok || clientSecret == "" {
		log.Fatalf("❌ Client registration response missing client_secret")
	}
	configuration.UpstreamProvider.ClientSecret = clientSecret
	log.Printf("✅ Auto-registered client secret")
}

func initMetricsAndStores() {
	metricsCollector = metrics.NewMetricsCollector()
	log.Printf("✅ Metrics collector initialized")

	switch configuration.Database.Type {
	case "sqlite":
		sqliteStore, err := storages.NewSQLiteStore(configuration.Database.Path, log)
		if err != nil {
			log.Fatalf("❌ Failed to initialize SQLite store: %v", err)
		}
		dataStore = sqliteStore
		log.Printf("✅ SQLite store initialized at: %s", configuration.Database.Path)
	case "postgres":
		postgresStore, err := storages.NewPostgresStore(configuration.Database.Path, log)
		if err != nil {
			log.Fatalf("❌ Failed to initialize PostgreSQL store: %v", err)
		}
		dataStore = postgresStore
		log.Printf("✅ PostgreSQL store initialized")
	default:
		memoryStore := storage.NewMemoryStore()
		dataStore = storages.NewMemoryStoreWrapper(memoryStore, log)
		log.Printf("✅ Memory store initialized")
	}

	customStorage = store.NewCustomStorage(dataStore, log)
	log.Printf("✅ Custom storage wrapper initialized")
	trustAnchorHandler = handlers.NewTrustAnchorHandler(customStorage, log)
}

func mustInitClientsAndUsers() {
	if err := initializeClients(); err != nil {
		log.Fatalf("❌ Failed to initialize clients: %v", err)
	}
	if configuration.IsLocalMode() {
		if err := initializeUsers(); err != nil {
			log.Fatalf("❌ Failed to initialize users: %v", err)
		}
		return
	}
	log.Printf("🔄 Proxy mode: skipping local user initialization")
}

func maybeInitAttestation(configPath string) {
	if configuration.Attestation == nil || !configuration.Attestation.Enabled {
		return
	}

	trustAnchors, err := attestation.LoadTrustAnchorsFromConfig(configPath)
	if err != nil {
		log.Fatalf("❌ Failed to load trust anchors: %v", err)
	}
	log.Printf("✅ Loaded %d trust anchors", len(trustAnchors))
	storeTrustAnchors(trustAnchors)

	dynamicConfigChecker := func(clientID string) (*config.ClientAttestationConfig, bool) {
		return handlers.GetClientAttestationConfig(context.Background(), clientID, dataStore)
	}
	resolvePathFunc := func(name string) ([]byte, error) {
		return trustAnchorHandler.ResolvePath(context.Background(), name)
	}

	attestationManager = attestation.NewVerifierManager(configuration.Attestation, trustAnchors, log, dynamicConfigChecker, resolvePathFunc)
	if err := attestationManager.PreloadVerifiers(); err != nil {
		log.Fatalf("❌ Failed to preload attestation verifiers: %v", err)
	}
	log.Printf("✅ Attestation manager initialized with %d clients", len(configuration.Attestation.Clients))
}

func storeTrustAnchors(trustAnchors map[string]string) {
	for name, certPEM := range trustAnchors {
		if err := customStorage.StoreTrustAnchor(context.Background(), name, []byte(certPEM)); err != nil {
			log.Printf("⚠️ Failed to store trust anchor %s in storage: %v", name, err)
			continue
		}
		log.Printf("✅ Stored trust anchor %s in storage", name)
	}
}

func mustInitOAuth2AndHandlers() {
	if err := initializeOAuth2Provider(); err != nil {
		log.Fatalf("❌ Failed to initialize OAuth2 provider: %v", err)
	}
	if configuration.IsLocalMode() {
		if err := loadTemplates(); err != nil {
			log.Fatalf("❌ Failed to load templates: %v", err)
		}
	}
	initializeHandlers()
	setupRoutes()
}

func startHTTPServer() {
	log.Printf("🏥 Health check: %s/health", configuration.PublicBaseURL)
	log.Printf("📊 Metrics endpoint: %s/metrics", configuration.PublicBaseURL)
	log.Printf("📈 Status endpoint: %s/stats", configuration.PublicBaseURL)
	log.Printf("✅ Server is ready to accept requests")

	if err := http.ListenAndServe(fmt.Sprintf(":%d", configuration.Server.Port), nil); err != nil {
		log.Fatalf("❌ Server failed to start: %v", err)
	}
}
