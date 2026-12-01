package config

import "testing"

func TestFindRemoteIssuerNormalizesSlash(t *testing.T) {
	cfg := &Config{
		RemoteIssuers: []RemoteIssuerConfig{
			{IssuerURL: "https://as2.example.org/", ClientID: "c"},
		},
	}
	ri := cfg.FindRemoteIssuer("https://as2.example.org")
	if ri == nil {
		t.Fatal("expected match")
	}
	if cfg.FindRemoteIssuer("https://other.example") != nil {
		t.Fatal("unexpected match")
	}
}

func TestValidateRemoteIssuers(t *testing.T) {
	cfg := &Config{
		RemoteIssuers: []RemoteIssuerConfig{
			{IssuerURL: "https://as2.example.org"},
			{IssuerURL: "https://as2.example.org/"},
		},
	}
	if err := cfg.validateRemoteIssuers(); err == nil {
		t.Fatal("expected duplicate error")
	}
	cfg.RemoteIssuers = []RemoteIssuerConfig{{IssuerURL: "https://as2.example.org"}}
	cfg.G052 = &G052Config{FallbackIssuerUnknownTokenIssuer: "https://missing.example"}
	if err := cfg.validateRemoteIssuers(); err == nil {
		t.Fatal("expected fallback validation error")
	}
}
