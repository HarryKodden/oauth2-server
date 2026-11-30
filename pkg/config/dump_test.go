package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteYAMLRoundTripIncludesEffectiveValues(t *testing.T) {
	t.Setenv("PUBLIC_BASE_URL", "https://as.example.com")
	t.Setenv("PORT", "9090")
	t.Setenv("API_KEY", "dump-test-api-key")
	t.Setenv("JWT_SIGNING_KEY", "dump-test-jwt-secret-at-least-32-chars!!")
	t.Setenv("ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef")
	t.Setenv("UPSTREAM_PROVIDER_URL", "https://idp.example.com")
	t.Setenv("UPSTREAM_CLIENT_ID", "up-client")
	t.Setenv("UPSTREAM_CLIENT_SECRET", "up-secret")

	cfg, err := LoadFromPath(filepath.Join(t.TempDir(), "missing.yaml"))
	if err != nil {
		t.Fatalf("LoadFromPath: %v", err)
	}

	var buf bytes.Buffer
	if err := cfg.WriteYAML(&buf); err != nil {
		t.Fatalf("WriteYAML: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"public_base_url: https://as.example.com",
		"port: 9090",
		"api_key: dump-test-api-key",
		"provider_url: https://idp.example.com",
		"client_secret: up-secret",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("dump missing %q\n%s", want, out)
		}
	}

	path := filepath.Join(t.TempDir(), "effective.yaml")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// Clear env so reload comes from the dumped YAML only.
	for _, k := range []string{
		"PUBLIC_BASE_URL", "PORT", "API_KEY", "JWT_SIGNING_KEY", "ENCRYPTION_KEY",
		"UPSTREAM_PROVIDER_URL", "UPSTREAM_CLIENT_ID", "UPSTREAM_CLIENT_SECRET",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	reloaded, err := LoadFromPath(path)
	if err != nil {
		t.Fatalf("reload dumped yaml: %v", err)
	}
	if reloaded.PublicBaseURL != "https://as.example.com" {
		t.Fatalf("PublicBaseURL=%q", reloaded.PublicBaseURL)
	}
	if reloaded.Server.Port != 9090 {
		t.Fatalf("Port=%d", reloaded.Server.Port)
	}
	if reloaded.UpstreamProvider.ProviderURL != "https://idp.example.com" {
		t.Fatalf("UpstreamProvider.ProviderURL=%q", reloaded.UpstreamProvider.ProviderURL)
	}
	if reloaded.UpstreamProvider.ClientSecret != "up-secret" {
		t.Fatalf("UpstreamProvider.ClientSecret not preserved")
	}
}
