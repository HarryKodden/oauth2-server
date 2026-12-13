package cimd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"oauth2-server/internal/auth"
	"oauth2-server/internal/store"
	"oauth2-server/internal/store/types"
	"oauth2-server/pkg/config"

	"github.com/ory/fosite"
)

var (
	fetchHistory   = make(map[string][]time.Time)
	fetchHistoryMu sync.Mutex
	// Default fetch limits when not configured: 60 requests per minute
	defaultFetchLimit  = 60
	defaultFetchWindow = time.Minute

	defaultCIMDConfig = &config.CIMDConfig{}
)

func getCIMDConfig(cfg *config.Config) *config.CIMDConfig {
	if cfg != nil && cfg.CIMD != nil {
		return cfg.CIMD
	}
	return defaultCIMDConfig
}

// IsCIMDClientID returns true if the provided client_id looks like a CIMD URL
func IsCIMDClientID(id string, cfg *config.Config) bool {
	cimdCfg := getCIMDConfig(cfg)
	u, err := url.Parse(id)
	if err != nil {
		return false
	}
	// Scheme must be https unless HttpPermitted is true
	if u.Scheme != "https" && !(cimdCfg.HttpPermitted && u.Scheme == "http") {
		return false
	}
	if u.Path == "" || u.Path == "/" {
		return false
	}
	if u.User != nil || u.Fragment != "" {
		return false
	}
	if u.RawQuery != "" && !cimdCfg.QueryPermitted {
		return false
	}
	// no . or .. segments
	parts := strings.Split(u.Path, "/")
	for _, p := range parts {
		if p == "." || p == ".." {
			return false
		}
	}
	return true
}

// FetchMetadata fetches JSON metadata from the given location and returns a map
func FetchMetadata(ctx context.Context, location string) (map[string]interface{}, time.Time, time.Time, error) {
	meta, header, err := fetchMetadataJSON(ctx, location)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	expires := metadataExpiryFromHeader(header)
	updatedAt := time.Now()
	expires = capMetadataExpiry(expires)
	return meta, expires, updatedAt, nil
}

func fetchMetadataJSON(ctx context.Context, location string) (map[string]interface{}, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return nil, nil, err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("failed to fetch metadata: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	var meta map[string]interface{}
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, nil, err
	}
	return meta, resp.Header, nil
}

func metadataExpiryFromHeader(header http.Header) time.Time {
	if expires, ok := maxAgeExpiry(header.Get("Cache-Control")); ok {
		return expires
	}
	if ex := header.Get("Expires"); ex != "" {
		if t, err := http.ParseTime(ex); err == nil {
			return t
		}
	}
	return time.Time{}
}

func maxAgeExpiry(cacheControl string) (time.Time, bool) {
	if cacheControl == "" || !strings.Contains(cacheControl, "max-age=") {
		return time.Time{}, false
	}
	parts := strings.Split(cacheControl, "max-age=")
	if len(parts) <= 1 {
		return time.Time{}, false
	}
	s := parts[1]
	if i := strings.IndexAny(s, ", "); i != -1 {
		s = s[:i]
	}
	sec, err := time.ParseDuration(s + "s")
	if err != nil {
		return time.Time{}, false
	}
	return time.Now().Add(sec), true
}

func capMetadataExpiry(expires time.Time) time.Time {
	if expires.IsZero() {
		return time.Now().Add(24 * time.Hour)
	}
	max := time.Now().Add(24 * time.Hour)
	if expires.After(max) {
		return max
	}
	return expires
}

// isHostAllowlisted checks if the host is allowed by allowlist when enabled
func isHostAllowlisted(u *url.URL, cfg *config.Config) bool {
	cimdCfg := getCIMDConfig(cfg)
	if !cimdCfg.AllowlistEnabled || len(cimdCfg.Allowlist) == 0 {
		return true
	}
	host := u.Hostname()
	for _, a := range cimdCfg.Allowlist {
		a = strings.TrimSpace(a)
		if a == "*" || a == host {
			return true
		}
		// support dot-prefix for suffix match (.example.com)
		if strings.HasPrefix(a, ".") && strings.HasSuffix(host, a) {
			return true
		}
		// support wildcard prefix *.example.com
		if strings.HasPrefix(a, "*.") && strings.HasSuffix(host, strings.TrimPrefix(a, "*.")) {
			return true
		}
	}
	return false
}

// enforceFetchRateLimit enforces a simple per-host rate limit
func enforceFetchRateLimit(u *url.URL, cfg *config.Config) error {
	host := u.Hostname()
	fetchHistoryMu.Lock()
	defer fetchHistoryMu.Unlock()

	now := time.Now()
	window := defaultFetchWindow
	limit := defaultFetchLimit
	// Use configured values if present
	cimdCfg := getCIMDConfig(cfg)
	if cimdCfg.FetchWindowSeconds > 0 {
		window = time.Duration(cimdCfg.FetchWindowSeconds) * time.Second
	}
	if cimdCfg.FetchLimit > 0 {
		limit = cimdCfg.FetchLimit
	}

	// prune old
	times := fetchHistory[host]
	var pruned []time.Time
	for _, t := range times {
		if now.Sub(t) <= window {
			pruned = append(pruned, t)
		}
	}
	if len(pruned) >= limit {
		return fmt.Errorf("rate limit exceeded for host %s", host)
	}
	pruned = append(pruned, now)
	fetchHistory[host] = pruned
	return nil
}

// ValidateMetadataPolicy applies any configured metadata policy checks (very small policy language)
func ValidateMetadataPolicy(meta map[string]interface{}, cfg *config.Config) error {
	cimdCfg := getCIMDConfig(cfg)
	if !cimdCfg.MetadataPolicyEnabled || strings.TrimSpace(cimdCfg.MetadataPolicy) == "" {
		return nil
	}
	parts := strings.Split(cimdCfg.MetadataPolicy, ";")
	for _, p := range parts {
		if err := applyMetadataPolicyPart(meta, p); err != nil {
			return err
		}
	}
	return nil
}

func applyMetadataPolicyPart(meta map[string]interface{}, part string) error {
	part = strings.TrimSpace(part)
	if part == "" {
		return nil
	}
	kv := strings.SplitN(part, ":", 2)
	if len(kv) != 2 {
		return nil
	}
	key := strings.TrimSpace(kv[0])
	vals := splitPolicyValues(kv[1])
	return applyMetadataPolicyRule(meta, key, vals)
}

func splitPolicyValues(raw string) []string {
	vals := strings.Split(raw, ",")
	for i := range vals {
		vals[i] = strings.TrimSpace(vals[i])
	}
	return vals
}

func applyMetadataPolicyRule(meta map[string]interface{}, key string, vals []string) error {
	switch key {
	case "required_fields":
		return requireMetadataFields(meta, vals)
	case "forbidden_fields":
		return forbidMetadataFields(meta, vals)
	case "required_grant_types":
		return requireGrantTypes(meta, vals)
	default:
		return nil
	}
}

func requireMetadataFields(meta map[string]interface{}, fields []string) error {
	for _, f := range fields {
		if f == "" {
			continue
		}
		if _, ok := meta[f]; !ok {
			return fmt.Errorf("metadata policy violation: required field '%s' missing", f)
		}
	}
	return nil
}

func forbidMetadataFields(meta map[string]interface{}, fields []string) error {
	for _, f := range fields {
		if f == "" {
			continue
		}
		if _, ok := meta[f]; ok {
			return fmt.Errorf("metadata policy violation: forbidden field '%s' present", f)
		}
	}
	return nil
}

func requireGrantTypes(meta map[string]interface{}, required []string) error {
	arr, _ := meta["grant_types"].([]interface{})
	gm := make(map[string]bool)
	for _, v := range arr {
		if s, ok := v.(string); ok {
			gm[s] = true
		}
	}
	for _, req := range required {
		if req == "" {
			continue
		}
		if !gm[req] {
			return fmt.Errorf("metadata policy violation: required grant type '%s' missing", req)
		}
	}
	return nil
}

// ValidateMetadata performs basic CIMD restrictions
func ValidateMetadata(meta map[string]interface{}, location string) error {
	cid, ok := meta["client_id"].(string)
	if !ok || cid == "" {
		return errors.New("metadata missing client_id")
	}
	if cid != location {
		return errors.New("metadata client_id does not match location")
	}
	if t, ok := meta["token_endpoint_auth_method"].(string); ok {
		// disallow symmetric secret methods
		if t == "client_secret_basic" || t == "client_secret_post" || t == "client_secret_jwt" {
			return errors.New("symmetric token endpoint auth methods are not allowed in CIMD metadata")
		}
	}
	// client_secret must not be present
	if _, ok := meta["client_secret"]; ok {
		return errors.New("client_secret MUST not be present in CIMD metadata")
	}
	return nil
}

// CreateClientFromMetadata builds a fosite client from metadata map
func CreateClientFromMetadata(meta map[string]interface{}, location string, expires time.Time, updatedAt time.Time) (*types.CustomClient, error) {
	cid, _ := meta["client_id"].(string)
	if cid == "" {
		return nil, errors.New("client_id missing")
	}

	dc := &fosite.DefaultClient{ID: cid}
	dc.RedirectURIs = stringSliceFromMeta(meta, "redirect_uris")
	dc.GrantTypes = stringSliceFromMeta(meta, "grant_types")
	dc.ResponseTypes = stringSliceFromMeta(meta, "response_types")
	authMethod := applyTokenEndpointAuth(meta, dc)
	if s, ok := meta["scope"].(string); ok {
		dc.Scopes = strings.Split(s, " ")
	}
	dc.Audience = stringSliceFromMeta(meta, "audience")

	cc := &types.CustomClient{
		DefaultClient:           dc,
		TokenEndpointAuthMethod: authMethod,
	}
	applyClientKeysFromMeta(cc, meta)
	cc.MetadataDocumentLocation = location
	cc.MetadataDocumentExpiresAt = expires.Unix()
	cc.MetadataDocumentUpdatedAt = updatedAt.Unix()
	cc.DiscoveredByMetadataDocument = true
	return cc, nil
}

func stringSliceFromMeta(meta map[string]interface{}, key string) []string {
	arr, ok := meta[key].([]interface{})
	if !ok {
		return nil
	}
	var out []string
	for _, v := range arr {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func applyTokenEndpointAuth(meta map[string]interface{}, dc *fosite.DefaultClient) string {
	s, ok := meta["token_endpoint_auth_method"].(string)
	if !ok {
		return ""
	}
	if s == "none" {
		dc.Public = true
	}
	return s
}

func applyClientKeysFromMeta(cc *types.CustomClient, meta map[string]interface{}) {
	if s, ok := meta["jwks_uri"].(string); ok {
		cc.JSONWebKeysURI = s
	}
	if s, ok := meta["token_endpoint_auth_signing_alg"].(string); ok {
		cc.TokenEndpointAuthSigningAlgorithm = s
	}
	jwksRaw, ok := meta["jwks"]
	if !ok || jwksRaw == nil {
		return
	}
	raw, err := json.Marshal(jwksRaw)
	if err != nil {
		return
	}
	set, err := auth.ParseClientJWKS(raw)
	if err == nil {
		cc.JSONWebKeys = set
	}
}

// RegisterClientFromMetadata fetches metadata and registers the client using provided storage
func RegisterClientFromMetadata(ctx context.Context, cfg *config.Config, storage store.Storage, location string) (*types.CustomClient, error) {
	u, err := url.Parse(location)
	if err != nil {
		return nil, err
	}
	if !isHostAllowlisted(u, cfg) {
		return nil, fmt.Errorf("client metadata host %s not allowlisted", u.Hostname())
	}
	if err := enforceFetchRateLimit(u, cfg); err != nil {
		return nil, err
	}
	if cc, ok := cachedCIMDClient(ctx, cfg, storage, location); ok {
		return cc, nil
	}

	meta, expires, updatedAt, err := FetchMetadata(ctx, location)
	if err != nil {
		return nil, err
	}
	expires = capCIMDCacheExpiry(expires, cfg)
	if err := ValidateMetadata(meta, location); err != nil {
		return nil, err
	}
	if err := ValidateMetadataPolicy(meta, cfg); err != nil {
		return nil, err
	}
	client, err := CreateClientFromMetadata(meta, location, expires, updatedAt)
	if err != nil {
		return nil, err
	}
	if err := upsertCIMDClient(ctx, storage, client); err != nil {
		return nil, err
	}
	return client, nil
}

func cachedCIMDClient(ctx context.Context, cfg *config.Config, storage store.Storage, location string) (*types.CustomClient, bool) {
	existing, err := storage.GetClient(ctx, location)
	if err != nil {
		return nil, false
	}
	cc, ok := existing.(*types.CustomClient)
	if !ok || !cc.DiscoveredByMetadataDocument {
		return nil, false
	}
	if cc.MetadataDocumentExpiresAt > time.Now().Unix() && !getCIMDConfig(cfg).AlwaysRetrieved {
		return cc, true
	}
	return nil, false
}

func capCIMDCacheExpiry(expires time.Time, cfg *config.Config) time.Time {
	cimdCfg := getCIMDConfig(cfg)
	if cimdCfg.CacheMaxSeconds <= 0 {
		return expires
	}
	capT := time.Now().Add(time.Duration(cimdCfg.CacheMaxSeconds) * time.Second)
	if expires.After(capT) {
		return capT
	}
	return expires
}

func upsertCIMDClient(ctx context.Context, storage store.Storage, client *types.CustomClient) error {
	if err := storage.CreateClient(ctx, client); err != nil {
		if err2 := storage.UpdateClient(ctx, client.ID, client); err2 != nil {
			return err
		}
	}
	return nil
}
