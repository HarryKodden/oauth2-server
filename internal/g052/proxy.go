package g052

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"oauth2-server/pkg/config"
	"strings"
	"time"
)

// Protected introspection claim names that MUST NOT be altered when applying
// claim_renaming / claim_mapping / drop_claims (AARC-G052 §3).
var ProtectedClaims = map[string]struct{}{
	"iss":        {},
	"exp":        {},
	"iat":        {},
	"nbf":        {},
	"token_type": {},
	"client_id":  {},
	"jti":        {},
}

// HTTPClient is the subset of *http.Client used for remote introspection.
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// Proxy performs RFC 7662 introspection against a remote issuer and applies claim transforms.
type Proxy struct {
	HTTP    HTTPClient
	Timeout time.Duration
}

func (p *Proxy) client() HTTPClient {
	if p != nil && p.HTTP != nil {
		return p.HTTP
	}
	timeout := 30 * time.Second
	if p != nil && p.Timeout > 0 {
		timeout = p.Timeout
	}
	return &http.Client{Timeout: timeout}
}

// ResolveIntrospectionEndpoint returns a configured endpoint or discovers it from AS metadata.
func ResolveIntrospectionEndpoint(ctx context.Context, httpClient HTTPClient, ri *config.RemoteIssuerConfig) (string, error) {
	if ri == nil {
		return "", fmt.Errorf("remote issuer is nil")
	}
	if ep := strings.TrimSpace(ri.IntrospectionEndpoint); ep != "" {
		return ep, nil
	}
	issuer := strings.TrimRight(strings.TrimSpace(ri.IssuerURL), "/")
	if issuer == "" {
		return "", fmt.Errorf("issuer_url is empty")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	candidates := []string{
		issuer + "/.well-known/oauth-authorization-server",
		issuer + "/.well-known/openid-configuration",
	}
	for _, metaURL := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
		if err != nil {
			continue
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		var meta map[string]interface{}
		if err := json.Unmarshal(body, &meta); err != nil {
			continue
		}
		if ep, ok := meta["introspection_endpoint"].(string); ok && strings.TrimSpace(ep) != "" {
			return ep, nil
		}
	}
	return "", fmt.Errorf("could not discover introspection_endpoint for issuer %s", ri.IssuerURL)
}

// IntrospectRemote calls the remote AS introspection endpoint with Basic auth (when configured).
func (p *Proxy) IntrospectRemote(ctx context.Context, ri *config.RemoteIssuerConfig, token, tokenTypeHint string) (map[string]interface{}, error) {
	if ri == nil {
		return nil, fmt.Errorf("remote issuer is nil")
	}
	endpoint, err := ResolveIntrospectionEndpoint(ctx, p.client(), ri)
	if err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("token", token)
	if tokenTypeHint != "" {
		form.Set("token_type_hint", tokenTypeHint)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if ri.ClientID != "" {
		req.SetBasicAuth(ri.ClientID, ri.ClientSecret)
	}

	resp, err := p.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("remote introspection request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read remote introspection response: %w", err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("remote introspection unauthorized: status %d", resp.StatusCode)
	}
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("remote introspection server error: status %d", resp.StatusCode)
	}

	var out map[string]interface{}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("parse remote introspection JSON: %w", err)
	}
	return ApplyClaimTransforms(out, ri), nil
}

// ApplyClaimTransforms applies rename/map/drop while preserving protected claims.
func ApplyClaimTransforms(in map[string]interface{}, ri *config.RemoteIssuerConfig) map[string]interface{} {
	if in == nil {
		return map[string]interface{}{"active": false}
	}
	out := make(map[string]interface{}, len(in))
	for k, v := range in {
		out[k] = v
	}
	if ri == nil {
		return out
	}

	// Renames
	for from, to := range ri.ClaimRenaming {
		if from == "" || to == "" || from == to {
			continue
		}
		if _, protected := ProtectedClaims[from]; protected {
			continue
		}
		if _, protected := ProtectedClaims[to]; protected {
			continue
		}
		if v, ok := out[from]; ok {
			out[to] = v
			delete(out, from)
		}
	}

	// Mappings (copy)
	for from, to := range ri.ClaimMapping {
		if from == "" || to == "" || from == to {
			continue
		}
		if _, protected := ProtectedClaims[to]; protected {
			continue
		}
		if v, ok := out[from]; ok {
			out[to] = v
		}
	}

	// Drops
	for _, key := range ri.DropClaims {
		if _, protected := ProtectedClaims[key]; protected {
			continue
		}
		delete(out, key)
	}

	return out
}
