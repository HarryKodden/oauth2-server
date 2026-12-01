# Configuration Guide

## Environment Variables

The server supports configuration via environment variables for security-sensitive settings:

### Upstream Provider Configuration (Proxy Mode)

When these environment variables are set, the server runs in proxy mode and ignores user details from `config.yaml`:

```bash
# Required for proxy mode
UPSTREAM_PROVIDER_URL=https://accounts.google.com
UPSTREAM_CLIENT_ID=your-client-id
UPSTREAM_CLIENT_SECRET=your-client-secret
UPSTREAM_CALLBACK_URL=${OAUTH2_SERVER_URL:-http://localhost:8080}/callback
```

**Security Note**: Upstream provider configuration has been moved from `config.yaml` to environment variables only to prevent storing sensitive credentials in configuration files.

### Other Environment Variables

```bash
# Server configuration
PUBLIC_BASE_URL=https://your-domain.com
PORT=8080
HOST=localhost

# Security
JWT_SIGNING_KEY=your-jwt-secret

# Logging
LOG_LEVEL=debug
LOG_FORMAT=json
ENABLE_AUDIT=true

# Proxy settings
TRUST_PROXY_HEADERS=true
FORCE_HTTPS=false
```

## AARC-G052 remote issuers

Trusted remote Authorization Servers for [proxied token introspection](AARC-G052.md):

```yaml
remote_issuers:
  - issuer_url: https://as2.example.org
    introspection_endpoint: https://as2.example.org/introspect  # optional
    client_id: oauth2-server-as-rs
    client_secret: secret
    claim_renaming: {}   # original_name → new_name
    claim_mapping:       # value translation (not key→key copy)
      strings: {}        # claim → { old_value: new_value }
      string_arrays: {}  # claim → { old_value: [new, values] }
    drop_claims: []

g052:
  fallback_issuer_unknown_token_issuer: ""
  fallback_issuer_unsupported_token_issuer: ""
```

This is independent of `upstream_provider` / `UPSTREAM_*` (login proxy IdP).

## Dump effective configuration

To capture the resolved **startup** config (YAML file + environment overrides) into a preservable file:

```bash
# Same CONFIG_FILE / env as the running instance
./bin/oauth2-server --dump-config --dump-config-output preserved.yaml
```

This exits after writing YAML (including secrets). It reconstructs config by loading file+env again; it does not introspect a live process. Upstream provider settings are included under `upstream_provider:` so a dump can round-trip without those env vars. In proxy/upstream mode, `users` are irrelevant; prefer exporting **runtime store clients** (below).

## Export registered clients from a running instance

Dynamically registered clients live in the configured store (memory/sqlite/postgres). With the registration API enabled, export them via:

```bash
# Full JSON details (includes recoverable secrets)
curl -sS -H "X-API-Key: $API_KEY" \
  "$OAUTH2_SERVER_URL/clients/?full=1"

# config.yaml-shaped clients as YAML (paste under clients:)
curl -sS -H "X-API-Key: $API_KEY" -H "Accept: application/yaml" \
  "$OAUTH2_SERVER_URL/clients/?format=config" -o clients.yaml
```

Requires `ENABLE_REGISTRATION_API=true` and a valid `API_KEY`. Secrets are returned when stored encrypted at registration time, or when the client was seeded from startup config.

## Configuration Files

See `values.yaml` and `docker-compose.yml` for additional configuration options.

**Trust Anchor Storage**: Trust anchor certificates are stored in `/tmp/trust-anchors/` directory with `.pem` file extensions. Ensure this directory is writable by the server process and consider mounting it as a persistent volume in production deployments.

## Proxy Mode

When upstream provider environment variables are configured, the server operates in proxy mode:

1. **Client Authentication**: Accepts requests from downstream clients
2. **Token Issuance**: Issues proxy-controlled access tokens instead of passing through upstream tokens
3. **UserInfo Proxying**: Maps proxy tokens back to upstream tokens for userinfo requests
4. **Security**: Upstream tokens are never exposed to downstream clients

**Token Flow in Proxy Mode:**
- Downstream client requests token → Server validates with upstream → Server issues proxy token
- Downstream client calls userinfo with proxy token → Server maps to upstream token → Server proxies userinfo call

This provides an additional security layer where upstream access tokens are never exposed to client applications.