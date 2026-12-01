# OAuth2 Server

[![CI/CD](https://github.com/eduwallet/oauth2-server/actions/workflows/ci.yml/badge.svg)](https://github.com/eduwallet/oauth2-server/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/eduwallet/oauth2-server)](https://goreportcard.com/report/github.com/eduwallet/oauth2-server)
[![Go Reference](https://pkg.go.dev/badge/github.com/eduwallet/oauth2-server.svg)](https://pkg.go.dev/github.com/eduwallet/oauth2-server)
[![Go Version](https://img.shields.io/badge/go-1.23-blue.svg)](https://golang.org/dl/)
[![Docker image](https://img.shields.io/ghcr/v/eduwallet/oauth2-server?sort=semver)](https://github.com/eduwallet/oauth2-server/pkgs/container/oauth2-server)
[![GitHub release](https://img.shields.io/github/release/eduwallet/oauth2-server.svg)](https://github.com/eduwallet/oauth2-server/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A feature-rich OAuth2 and OpenID Connect server focused on API capabilities, supporting multiple flows, dynamic client registration, token exchange, audience management, introspection, and AARC-G052 proxied token introspection.

## Key Features

### 📱 Device Code Flow (RFC 8628)
- User initiates flow on device
- Device displays user code and verification URL
- User visits URL on another device to authorize
- Device polls for token completion
- **Proxy Mode Support**: Forwards device authorization requests to upstream providers with proper code mapping and token exchange

### 🔄 Token Exchange (RFC 8693)
- Secure service-to-service token delegation
- Supports audience-specific tokens
- **Supports `requested_token_type`**: Request a `refresh_token` or `access_token` as the result of a token exchange

### 🔐 Pushed Authorization Requests (PAR) (RFC 9126)
- **Secure Request Pushing**: Clients can push authorization requests securely before redirecting users
- **Request URI Support**: Generated request URIs for secure parameter transmission
- **Proxy Mode Support**: PAR requests are properly forwarded to upstream providers in proxy mode
- **Standards Compliance**: Full RFC 9126 implementation with proper expiration and validation

### 🔧 Dynamic Client Registration (RFC 7591)
- Programmatic client registration at runtime via API
- Specify `audience` during registration
- Control login UX with `force_authentication` and `force_consent` flags per client
- **force_consent**: In proxy mode, displays a consent screen after upstream authentication allowing users to approve/deny client access requests

### ♻️ Refresh Tokens
- Configurable token lifespans per token type
- Secure token rotation

### 🎯 Audience Support
- Specify `audience` during client registration and token requests (own `client_id` is not auto-added)
- Tokens include an `aud` claim (array of strings) in both the token and introspection response
- Audience is validated on token issuance and refresh

### 🆔 OpenID 4 Verifiable Credentials
- **issuer_state Support**: Full implementation of `issuer_state` parameter for verifiable credential issuance flows
- **State Persistence**: Maintains authorization state through OAuth2 proxy flows
- **UserInfo Integration**: Returns `issuer_state` in userinfo responses when present in original authorization request

### 🔏 JWT Client Authentication (RFC 7523)
- **`private_key_jwt`**: Clients authenticate at the token and introspection endpoints with a signed JWT (`client_assertion` / `client_assertion_type`)
- **`client_secret_jwt`**: Same wire format, HMAC-signed with the client secret
- **Claim validation**: Requires `iss`, `sub`, `aud`, `exp` (optional `nbf` / `iat`); `sub` must equal `client_id`
- **Audience binding**: Assertion `aud` must identify this authorization server (token URL, issuer, or introspection URL)
- **Replay protection**: One-time `jti` storage plus max assertion lifetime
- **Registration**: Clients register with `jwks` / `jwks_uri` and `token_endpoint_auth_method`
- **Not yet**: JWT authorization grant (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`) — see `TODO.md`

### 🔒 OAuth 2.0 Attestation-Based Client Authentication
- **Enterprise Security**: Hardware-backed client authentication for mobile and IoT devices
- **Trust Levels**: Configurable trust requirements based on attestation strength
- **Multiple Methods**: Support for JWT-based and TLS certificate-based attestation
- **Proxy Mode Support**: Attestation verification in proxy flows before upstream communication
- **Comprehensive Debugging**: Detailed logging for attestation verification steps
- **Privileged Client Audience Inclusion**: Attestation-enabled clients automatically get privileged clients added to their audience for token introspection access
- **Standards Compliance**: Follows draft-ietf-oauth-attestation-based-client-auth-07
- **Separate from RFC 7523**: Attestation JWT auth is a related extension; vanilla `private_key_jwt` / `client_secret_jwt` use the RFC 7523 path above

### 🔑 DPoP — Demonstrating Proof of Possession (RFC 9449)
- **Sender-constrained tokens**: Bind access tokens to a client-held key via DPoP proofs
- **Opt-in**: Enable with `DPOP_ENABLED=true` (existing Bearer clients keep working)
- **Optional require mode**: `DPOP_REQUIRED=true` rejects token requests without a DPoP proof
- **Optional nonce mode**: `DPOP_NONCE_REQUIRED=true` challenges proofs with `use_dpop_nonce` / `DPoP-Nonce` (RFC 9449 §8)
- **Auth-code / PAR binding**: `dpop_jkt` or a DPoP proof at `/authorize` or PAR binds the code to a key (RFC 9449 §10)
- **Proxy mint paths**: Authorization-code, refresh, device-code, and token-exchange proxy issuance honor DPoP the same way as local `/token`
- **Token response**: `token_type=DPoP` and `cnf.jkt` (JWK thumbprint)
- **Introspection**: Returns `cnf.jkt` for DPoP-bound tokens
- **Protected resources**: `/userinfo` requires `Authorization: DPoP` + matching proof (`ath`) for bound tokens
- **Discovery**: Advertises `dpop_signing_alg_values_supported` (and `dpop_nonce_required` when nonce mode is on)

### 🔁 AARC-G052 Proxied Token Introspection
- **AS1 for Resource Servers**: RSes trust this authorization server; it remains the issuer for downstream clients
- **Remote issuers**: Configure trusted AS2s via `remote_issuers` (YAML); foreign JWTs are routed by `iss` and introspected remotely (RFC 7662)
- **Local / proxy tokens**: Tokens issued by this AS always report `iss` as `PUBLIC_BASE_URL` (never the upstream IdP)
- **Claim transforms**: Optional `claim_renaming`, value `claim_mapping` (`strings` / `string_arrays`), and `drop_claims`
- **Safe defaults**: Unknown or opaque tokens → `200` with `active: false`; missing client auth → `401`
- **Docs & tests**: See [docs/AARC-G052.md](docs/AARC-G052.md) and `tests/test_g052_proxied_introspection.sh`

### 🛡️ Trust Anchor Management
- **Dynamic Certificate Upload**: Upload X.509 trust anchor certificates via API
- **Certificate Validation**: Automatic PEM format and X.509 validation
- **Name-Based Resolution**: Reference trust anchors by name in client configurations
- **Secure Storage**: Isolated certificate storage with access controls
- **CRUD Operations**: Create, read, update, delete trust anchor certificates

### OAuth2 Grant Types
- ✅ Authorization Code
- ✅ Client Credentials
- ✅ Device Code
- ✅ Token Exchange
- ✅ Refresh Token
- ✅ Pushed Authorization Requests (PAR)

### RFC Compliance
- ✅ **RFC 6749** - OAuth 2.0 Authorization Framework
- ✅ **RFC 7523** - JWT Profile for OAuth 2.0 Client Authentication (authorization grant deferred; see `TODO.md`)
- ✅ **RFC 8628** - Device Authorization Grant
- ✅ **RFC 8693** - Token Exchange
- ✅ **RFC 9126** - OAuth 2.0 Pushed Authorization Requests
- ✅ **RFC 7591** - Dynamic Client Registration
- ✅ **RFC 8414** - Authorization Server Metadata
- ✅ **RFC 9449** - OAuth 2.0 Demonstrating Proof of Possession (DPoP)
- ✅ **OpenID Connect Core 1.0**
- ✅ **RFC 7662** - OAuth 2.0 Token Introspection
- ✅ **AARC-G052** - OAuth 2.0 Proxied Token Introspection
- ✅ **draft-ietf-oauth-attestation-based-client-auth-07** - OAuth 2.0 Attestation-Based Client Authentication
- ✅ **OpenID 4 Verifiable Credential Issuance 1.0** - `issuer_state` parameter support

### Extensions
- 🛡️ **Trust Anchor Management API** - Dynamic certificate management for attestation validation
- 🔐 **Privileged Client Audience Inclusion** - Automatic audience management for attestation-enabled clients enabling privileged client token introspection
- 🔑 **DPoP** - Opt-in sender-constrained access tokens (`DPOP_ENABLED`)
- 🔁 **AARC-G052** - Proxied introspection to configured remote issuers (`remote_issuers`)

### Production Features
- ✅ Kubernetes native
- ✅ Security hardening
- ✅ Horizontal scaling
- ✅ Health checks
- ✅ Monitoring ready
- ✅ Ingress support

## Project Structure

- **cmd/server/main.go**: Entry point of the application. Initializes the server and sets up routes and middleware.
- **internal/auth/**: Client authentication strategies, including RFC 7523 JWT client assertion verification (`private_key_jwt` / `client_secret_jwt`).
- **internal/attestation/**: OAuth 2.0 Attestation-Based Client Authentication implementation with JWT and TLS certificate verification, comprehensive debugging, and proxy mode support.
- **internal/flows/**: Implements various OAuth2 flows.
- **internal/handlers/**: Defines HTTP handlers for API endpoints including trust anchor management, dynamic client registration, and pushed authorization requests (removed unused secret_manager.go file).
- **internal/models/**: Data models used in the application.
- **internal/store/**: Storage and retrieval of data.
- **internal/utils/**: Core utility functions for JWT operations, token handling, and string manipulation (cleaned of unused functions during deadcode removal).
- **pkg/config/**: Configuration management.
- **helm/oauth2-server/**: Kubernetes Helm chart for deployment.
- **.env.example**: Environment variables template for proxy mode and server configuration.
- **tests/**: Comprehensive test suite for OAuth2 flows, attestation features, and privileged client functionality
  - `test_dpop.sh`: RFC 9449 DPoP binding, nonce challenge, discovery, introspection, and Bearer rejection for bound tokens
  - `test_proxy_dpop_authorization_code.sh`: Proxy authorization_code flow with `DPOP_REQUIRED=true` (reject without proof, bind via `dpop_jkt`, UserInfo with DPoP)
  - `test_proxy_dpop_refresh.sh`: Proxy refresh_token preserves DPoP binding (`DPOP_REQUIRED=true`)
  - `test_proxy_dpop_par.sh`: Proxy PAR carries `dpop_jkt` through `request_uri` to token binding
  - `test_attestation_privileged_audience.sh`: Validates privileged client audience inclusion for attestation-enabled clients
  - `test_rfc7523_private_key_jwt.sh`: RFC 7523 `private_key_jwt` token request, signature/claims checks, and `jti` replay rejection
  - `test_g052_proxied_introspection.sh`: AARC-G052 local/remote introspection, claim preservation, 401, and `active: false` paths
  - `test_introspection_jwt_client_assertion.sh`: Validates JWT client assertion authentication for token introspection
  - `test_refresh_token_basic.sh`: Basic refresh token functionality testing
  - `test_refresh_token_exchange.sh`: Advanced refresh token exchange testing

## Features

- **OAuth2 Authorization Flows**: Authorization Code, Client Credentials, Device Authorization, Refresh Token, Token Exchange, Pushed Authorization Requests (PAR)
- **RFC 7523 JWT Client Authentication**: `private_key_jwt` and `client_secret_jwt` at token and introspection endpoints (JWT authorization grant not yet implemented)
- **Attestation-Based Authentication**: Hardware-backed client authentication with JWT and TLS certificate support, proxy mode verification, and comprehensive debugging
- **Trust Anchor Management**: Dynamic upload and management of X.509 trust anchor certificates for attestation validation
- **OpenID 4 Verifiable Credentials**: Full `issuer_state` parameter support for verifiable credential issuance flows
- **Security**: JWT-based tokens, PKCE, HTTPS, proxy-aware, rate limiting, CORS
- **Management**: Dynamic client registration via API (with audience support, force authentication/consent flags, and attestation configuration); PUT/PATCH updates on `/clients/{id}`
- **Token Introspection**: `/introspect` endpoint returns all standard fields, including `aud` as a JSON array and attestation metadata for attested clients
- **AARC-G052 Proxied Introspection**: Trusted `remote_issuers` for foreign JWT introspection; local/proxy tokens always report this AS as `iss` (see [docs/AARC-G052.md](docs/AARC-G052.md))
- **Token Statistics**: `/token/stats` endpoint provides statistics about issued, active, revoked, and expired tokens

## Setup Instructions

### Local Development

```bash
git clone <repository-url>
cd oauth2-server

# Copy environment configuration
cp .env.example .env
# Edit .env with your configuration

go mod tidy
docker-compose up
# or
make run
# or
go run cmd/server/main.go
```

## Command Line Options

The OAuth2 server supports several command line options for configuration and information:

### Options

- `--config`, `-c` (string): Path to configuration file (default: "config.yaml")
- `--dump-config`: Write the effective configuration (YAML file + env overrides) as YAML and exit
- `--dump-config-output` (string): Destination for `--dump-config` (`-` for stdout, default)
- `--version`, `-v`: Show version information
- `--help`, `-h`: Show help information

### Environment Variables

See the [Environment Variables](#environment-variables-reference) section below for a complete list of supported environment variables.

- `CONFIG_FILE`: Path to configuration file (overrides `--config`/`-c`)

### Examples

```bash
# Start server with default configuration
./bin/oauth2-server

# Use custom configuration file
./bin/oauth2-server --config custom.yaml
./bin/oauth2-server -c custom.yaml

# Show version information
./bin/oauth2-server --version
./bin/oauth2-server -v

# Show help
./bin/oauth2-server --help
./bin/oauth2-server -h

# Preserve effective config (same file/env as the running instance)
./bin/oauth2-server --dump-config --dump-config-output preserved.yaml
# or: CONFIG_FILE=... ./bin/oauth2-server --dump-config > preserved.yaml

# Using environment variable
CONFIG_FILE=/path/to/config.yaml ./bin/oauth2-server
```

`--dump-config` does **not** read memory from an already-running process. Re-run the binary with the **same** `CONFIG_FILE` / env (e.g. `kubectl exec` into the pod) so the dump matches that instance. Output includes secrets.

To export **runtime registered clients** from a live instance (store), use the registration API:

```bash
curl -sS -H "X-API-Key: $API_KEY" "$OAUTH2_SERVER_URL/clients/?full=1"
curl -sS -H "X-API-Key: $API_KEY" -H "Accept: application/yaml" \
  "$OAUTH2_SERVER_URL/clients/?format=config" -o clients.yaml
```

CIMD (Client-Initiated Metadata Discovery): see [docs/CIMD.md](docs/CIMD.md) for details and a runnable example in `examples/cimd` (run `examples/cimd/serve.sh` and enable `CIMD_ENABLED=true` to test local registration).

## Deployment

For detailed deployment instructions including Kubernetes Helm charts and configuration options, see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Code Quality & Deadcode Management

This project maintains high code quality standards and actively removes unused (dead) code to improve maintainability and reduce complexity.

### Deadcode Checking

Use the `check-deadcode` Makefile target to identify and remove unused functions:

```bash
# Check for dead code in the entire codebase
make check-deadcode

# This will install and run the deadcode tool from golang.org/x/tools/cmd/deadcode
```

**Note**: Some functions may appear as "unreachable" in the deadcode output but are actually used through interfaces, reflection, or conditional logic that static analysis cannot detect. Always verify before removing functions.

## Version Management

For detailed information about version management processes, release procedures, and versioning guidelines, see [docs/VERSION_MANAGEMENT.md](docs/VERSION_MANAGEMENT.md).

## Testing

For comprehensive testing documentation including test scripts, validation procedures, and expected results, see [docs/TESTING.md](docs/TESTING.md).

You can test all test cases with command **make test**

```
$ make test
🔨 Building OAuth2 server...
go build -ldflags "-s -w" -o bin/oauth2-server cmd/server/main.go
✅ Build completed: bin/oauth2-server
🔍 Checking if port 8080 is available...
✅ Port 8080 is available.
🧪 Starting automated test suite with test isolation...
Testing test_attestation_auth.sh                 ... ✅ PASSED
Testing test_attestation_integration.sh          ... ✅ PASSED
Testing test_attestation_privileged_audience.sh  ... ✅ PASSED
Testing test_auth_code_pkce.sh                   ... ✅ PASSED
Testing test_authorization_introspection.sh      ... ✅ PASSED
Testing test_cimd_example.sh                     ... ✅ PASSED
Testing test_cimd_registration.sh                ... ✅ PASSED
Testing test_client_put_patch.sh                 ... ✅ PASSED
Testing test_client_registration.sh              ... ✅ PASSED
Testing test_complete_flow.sh                    ... ✅ PASSED
Testing test_device_flow.sh                      ... ✅ PASSED
Testing test_dpop.sh                             ... ✅ PASSED
Testing test_g052_proxied_introspection.sh       ... ✅ PASSED
Testing test_introspection.sh                    ... ✅ PASSED
Testing test_introspection_jwt_client_assertion.sh ... ✅ PASSED
Testing test_oauth2_flow.sh                      ... ✅ PASSED
Testing test_privileged_introspection.sh         ... ✅ PASSED
Testing test_proxy_attestation_client.sh         ... ✅ PASSED
Testing test_proxy_authorization_introspection.sh ... ✅ PASSED
Testing test_proxy_device_flow.sh                ... ✅ PASSED
Testing test_proxy_dpop_authorization_code.sh    ... ✅ PASSED
Testing test_proxy_dpop_par.sh                   ... ✅ PASSED
Testing test_proxy_dpop_refresh.sh               ... ✅ PASSED
Testing test_proxy_force_consent.sh              ... ✅ PASSED
Testing test_proxy_full_authentication_flow.sh   ... ✅ PASSED
Testing test_proxy_public_client_flow.sh         ... ✅ PASSED
Testing test_proxy_pushed_authorize_request.sh   ... ✅ PASSED
Testing test_proxy_token_exchange.sh             ... ✅ PASSED
Testing test_proxy_upstream_prompt_policies.sh   ... ✅ PASSED
Testing test_proxy_userinfo.sh                   ... ✅ PASSED
Testing test_public_client_flow.sh               ... ✅ PASSED
Testing test_pushed_authorize_request.sh         ... ✅ PASSED
Testing test_refresh_token_basic.sh              ... ✅ PASSED
Testing test_refresh_token_exchange.sh           ... ✅ PASSED
Testing test_rfc7523_private_key_jwt.sh          ... ✅ PASSED
Testing test_scope_handling.sh                   ... ✅ PASSED
Testing test_storage_consistency.sh              ... ✅ PASSED
Testing test_token_exchange.sh                   ... ✅ PASSED
Testing test_userinfo.sh                         ... ✅ PASSED
Testing test_validation.sh                       ... ✅ PASSED

════════════════════════════════════════════════════════════════
📊 Test Summary: 40 passed, 0 failed
════════════════════════════════════════════════════════════════
✅ All tests passed!
```

## Configuration

For detailed configuration options including environment variables, configuration files, and proxy mode setup, see [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Environment Variables Reference

The OAuth2 server supports comprehensive configuration through environment variables. These override values from `config.yaml`.

### Server Configuration

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `PUBLIC_BASE_URL` | string | - | Public base URL for the OAuth2 server (used in tokens and discovery endpoints) |
| `PORT` | int | 8080 | Server port |

### Logging Configuration

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `LOG_LEVEL` | string | info | Logging level (`debug`, `info`, `warn`, `error`) |
| `LOG_FORMAT` | string | json | Log format (`json` or `text`) |
| `ENABLE_AUDIT_LOGGING` | bool | false | Enable audit logging for security events |

### Database Configuration

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `DATABASE_TYPE` | string | sqlite | Database type (`sqlite`, `memory`, `postgres`) |
| `DATABASE_PATH` | string | ./oauth2.db | Database file path (for sqlite) or connection string (for postgres) |

### Proxy/Network Configuration

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `TRUST_PROXY_HEADERS` | bool | true | Trust proxy headers (X-Forwarded-*, etc.) when behind reverse proxy |
| `FORCE_HTTPS` | bool | false | Force HTTPS redirects |
| `TRUSTED_PROXIES` | string | - | Comma-separated list of trusted proxy IP addresses or CIDR ranges |

### Upstream Provider Configuration (Proxy Mode)

**Security Note**: When these are set, the server runs in proxy mode. Store these securely (e.g., Kubernetes secrets).

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `UPSTREAM_PROVIDER_URL` | string | - | Upstream OAuth2 provider URL (e.g., `https://accounts.google.com`) |
| `UPSTREAM_CLIENT_ID` | string | - | Client ID for the upstream provider |
| `UPSTREAM_CLIENT_SECRET` | string | - | Client secret for the upstream provider |
| `UPSTREAM_CALLBACK_URL` | string | - | Callback URL for the upstream provider (should point to this server) |

### Upstream Prompt Policy (Proxy Mode)

When running in proxy mode, you can optionally control which OIDC `prompt` value is sent to the upstream provider based on request content. This is useful for business-specific logic (e.g. selecting `prompt=login` for an eduID issuance flow, and `prompt=consent` otherwise).

**How the "custom" flow is detected**

The request is considered a **custom flow** if either of the following matches:

- **Scope match**: the (effective) `scope` contains `eduID`
- **Authorization Details match**: `authorization_details` contains an item with:
  - `type == "openid_credential"` **and**
  - `credential_configuration_id == "eduID"`

If the request is a custom flow, the server uses `UPSTREAM_PROMPT_CUSTOM` (e.g. `login`). Otherwise it uses `UPSTREAM_PROMPT_DEFAULT` (e.g. `consent`).

**Configuration (eduID use case)**

```bash
# Enable policy
UPSTREAM_PROMPT_POLICY_ENABLED=true

# Only set prompt if the caller didn't provide one (recommended default)
UPSTREAM_PROMPT_POLICY_MODE=set_if_missing

# Non-custom flow prompt
UPSTREAM_PROMPT_DEFAULT=consent

# Custom flow prompt
UPSTREAM_PROMPT_CUSTOM=login

# eduID detection knobs (these are just "custom" matchers)
UPSTREAM_PROMPT_CUSTOM_SCOPE=eduID
UPSTREAM_PROMPT_CUSTOM_AUTHZ_DETAILS_TYPE=openid_credential
UPSTREAM_PROMPT_CUSTOM_CREDENTIAL_CONFIGURATION_ID=eduID
```

**Policy modes**

- **`set_if_missing`**: only sets `prompt` when none is provided
- **`override`**: always replaces any provided `prompt` with the policy decision
- **`append`**: always adds the policy decision alongside any provided `prompt`

### Upstream Prompt Policies (Multiple Rules, Proxy Mode)

If you have **multiple custom flows**, you can configure multiple named prompt policies and evaluate them in order. The server checks policies in the order listed in `UPSTREAM_PROMPT_POLICIES` and applies the **first policy that matches**.

**Matching semantics (AND logic)**

Each policy can define one or more matchers. Matching uses **AND** logic across all configured matchers:

- If a matcher is configured (non-empty), it **must** match.
- If a matcher is not configured (empty), it is ignored.

Supported matchers:

- `MATCH_SCOPE`: matches if scope contains that value
- `MATCH_AUTHZ_DETAILS_TYPE` and/or `MATCH_CREDENTIAL_CONFIGURATION_ID`: matches if `authorization_details` contains an item satisfying the configured fields (both fields, if configured, must match the same item)

**Example (eduID => prompt=login; ANOTHER => remove prompt)**

```bash
UPSTREAM_PROMPT_POLICIES=EDUID,ANOTHER

# eduID policy
UPSTREAM_PROMPT_POLICY_EDUID_MODE=set_if_missing
UPSTREAM_PROMPT_POLICY_EDUID_ACTION=set
UPSTREAM_PROMPT_POLICY_EDUID_PROMPT=login
UPSTREAM_PROMPT_POLICY_EDUID_MATCH_SCOPE=eduID
UPSTREAM_PROMPT_POLICY_EDUID_MATCH_AUTHZ_DETAILS_TYPE=openid_credential
UPSTREAM_PROMPT_POLICY_EDUID_MATCH_CREDENTIAL_CONFIGURATION_ID=eduID

# another policy: remove prompt entirely
UPSTREAM_PROMPT_POLICY_ANOTHER_MODE=override
UPSTREAM_PROMPT_POLICY_ANOTHER_ACTION=remove
UPSTREAM_PROMPT_POLICY_ANOTHER_MATCH_SCOPE=anotherScope
```

**Important: expressing OR logic**

Because each policy uses **AND** logic across the matchers you configure, an eduID rule like:

- `scope` contains `eduID` **OR**
- `authorization_details` contains `{type:"openid_credential", credential_configuration_id:"eduID"}`

should be expressed as **two policies**, both setting the same prompt. Example:

```bash
UPSTREAM_PROMPT_POLICIES=EDUID_SCOPE,EDUID_AUTHZ_DETAILS

# Matches if scope contains eduID
UPSTREAM_PROMPT_POLICY_EDUID_SCOPE_ACTION=set
UPSTREAM_PROMPT_POLICY_EDUID_SCOPE_PROMPT=login
UPSTREAM_PROMPT_POLICY_EDUID_SCOPE_MATCH_SCOPE=eduID

# Matches if authorization_details contains the eduID credential configuration
UPSTREAM_PROMPT_POLICY_EDUID_AUTHZ_DETAILS_ACTION=set
UPSTREAM_PROMPT_POLICY_EDUID_AUTHZ_DETAILS_PROMPT=login
UPSTREAM_PROMPT_POLICY_EDUID_AUTHZ_DETAILS_MATCH_AUTHZ_DETAILS_TYPE=openid_credential
UPSTREAM_PROMPT_POLICY_EDUID_AUTHZ_DETAILS_MATCH_CREDENTIAL_CONFIGURATION_ID=eduID
```

### Security Configuration

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `JWT_SIGNING_KEY` | string | - | JWT signing key (use a strong, random key in production) |
| `ENCRYPTION_KEY` | string | - | 32-byte key for encrypting sensitive data (required; must be 32 chars) |
| `TOKEN_EXPIRY_SECONDS` | int | 3600 | Access token expiry time in seconds (default: 1 hour) |
| `REFRESH_TOKEN_EXPIRY_SECONDS` | int | 86400 | Refresh token expiry time in seconds (default: 24 hours) |
| `DEVICE_CODE_EXPIRY_SECONDS` | int | 600 | Device code lifetime in seconds |
| `AUTHORIZATION_CODE_EXPIRY_SECONDS` | int | 600 | Authorization code lifetime in seconds |
| `REQUIRE_HTTPS` | bool | false | Require HTTPS for all OAuth2 endpoints |
| `ENABLE_PKCE` | bool | true | Enable PKCE (Proof Key for Code Exchange) support |
| `DPOP_ENABLED` | bool | false | Enable RFC 9449 DPoP (clients may request sender-constrained tokens) |
| `DPOP_REQUIRED` | bool | false | Require a DPoP proof on all token requests when DPoP is enabled |
| `DPOP_NONCE_REQUIRED` | bool | false | Require server-issued nonce in DPoP proofs (`use_dpop_nonce`) |
| `DPOP_MAX_CLOCK_SKEW_SECONDS` | int | 120 | Allowed clock skew for DPoP proof `iat` validation |
| `ALLOW_SYNTHETIC_ID_TOKEN` | bool | false | If upstream omits `id_token`, allow proxy to mint one (use with caution) |
| `REQUIRE_PROXY_CONSENT` | bool | false | In proxy mode, always show a local consent screen after upstream callback and before redirecting downstream |
| `API_KEY` | string | - | API key for protected endpoints (registration, trust anchor management) |
| `ENABLE_REGISTRATION_API` | bool | false | Enable dynamic client registration API |
| `ENABLE_TRUST_ANCHOR_API` | bool | false | Enable trust anchor management API for attestation |
| `PRIVILEGED_CLIENT_ID` | string | - | Client ID used for privileged server operations |

### Dynamic Client Configuration

Clients can be configured via environment variables using either multiline JSON (`INITIAL_CLIENTS`) or the per-field `CLIENT_<ID>_*` pattern.

#### `INITIAL_CLIENTS` (multiline JSON)

Set a JSON **array** of clients, a JSON **object map** keyed by client id, or a single client object. Same IDs override clients from `config.yaml` / `CLIENT_*`. Useful in Kubernetes/Compose with a `|` block:

```yaml
env:
  - name: INITIAL_CLIENTS
    value: |
      [
        {
          "id": "webapp",
          "secret": "super-secret-key",
          "name": "My Web Application",
          "redirect_uris": ["https://app.example.com/callback"],
          "grant_types": ["authorization_code", "refresh_token"],
          "response_types": ["code"],
          "scopes": ["openid", "profile", "email"],
          "token_endpoint_auth_method": "client_secret_basic"
        },
        {
          "id": "pkjwt-service",
          "grant_types": ["client_credentials"],
          "scopes": ["openid"],
          "token_endpoint_auth_method": "private_key_jwt",
          "token_endpoint_auth_signing_alg": "ES256",
          "jwks": {
            "keys": [{
              "kty": "EC",
              "crv": "P-256",
              "x": "...",
              "y": "...",
              "kid": "service-key",
              "use": "sig",
              "alg": "ES256"
            }]
          }
        }
      ]
```

Object-map form (keys become client IDs when `id` / `client_id` is omitted):

```yaml
env:
  - name: INITIAL_CLIENTS
    value: |
      {
        "webapp": {
          "secret": "super-secret-key",
          "redirect_uris": ["https://app.example.com/callback"],
          "grant_types": ["authorization_code", "refresh_token"]
        }
      }
```

Supported fields include: `id` / `client_id`, `secret` / `client_secret`, `name`, `description`, `redirect_uris`, `grant_types`, `response_types`, `scopes`, `claims`, `audience`, `token_endpoint_auth_method`, `token_endpoint_auth_signing_alg`, `jwks`, `jwks_uri`, `public`, `force_authentication`, `force_consent`, `attestation_config`, `enabled`.

#### `CLIENT_<ID>_*` pattern

| Pattern | Description | Example |
|---------|-------------|---------|
| `CLIENT_<ID>_SECRET` | Client secret (required) | `CLIENT_WEBAPP_SECRET=my-secret` |
| `CLIENT_<ID>_NAME` | Client display name | `CLIENT_WEBAPP_NAME="My Web App"` |
| `CLIENT_<ID>_REDIRECT_URIS` | Comma-separated redirect URIs | `CLIENT_WEBAPP_REDIRECT_URIS=https://app.example.com/callback,http://localhost:3000/callback` |
| `CLIENT_<ID>_GRANT_TYPES` | Comma-separated grant types | `CLIENT_WEBAPP_GRANT_TYPES=authorization_code,refresh_token` |
| `CLIENT_<ID>_RESPONSE_TYPES` | Comma-separated response types | `CLIENT_WEBAPP_RESPONSE_TYPES=code` |
| `CLIENT_<ID>_SCOPES` | Comma-separated scopes | `CLIENT_WEBAPP_SCOPES=openid,profile,email` |

**Example:**
```bash
CLIENT_WEBAPP_SECRET=super-secret-key
CLIENT_WEBAPP_NAME="My Web Application"
CLIENT_WEBAPP_REDIRECT_URIS=https://app.example.com/callback
CLIENT_WEBAPP_GRANT_TYPES=authorization_code,refresh_token
CLIENT_WEBAPP_SCOPES=openid,profile,email
```

### Dynamic User Configuration

Users can be configured via environment variables using the following pattern:

| Pattern | Description | Example |
|---------|-------------|---------|
| `USER_<ID>_USERNAME` | Username (required) | `USER_ADMIN_USERNAME=admin` |
| `USER_<ID>_PASSWORD` | User password | `USER_ADMIN_PASSWORD=secure-password` |
| `USER_<ID>_EMAIL` | User email | `USER_ADMIN_EMAIL=admin@example.com` |
| `USER_<ID>_NAME` | User display name | `USER_ADMIN_NAME="Administrator"` |

**Example:**
```bash
USER_ADMIN_USERNAME=admin
USER_ADMIN_PASSWORD=secure-password-123
USER_ADMIN_EMAIL=admin@example.com
USER_ADMIN_NAME="System Administrator"
```

### Environment Variable Precedence

1. **Environment variables** (highest priority)
2. Configuration file specified by `CONFIG_FILE` or `--config`
3. Default `config.yaml` in current directory
4. Built-in defaults (lowest priority)

### Configuration Examples

#### Minimal Production Setup
```bash
PUBLIC_BASE_URL=https://auth.example.com
JWT_SIGNING_KEY=your-256-bit-secret-key
DATABASE_TYPE=sqlite
DATABASE_PATH=./oauth2.db
API_KEY=your-api-key-for-management-endpoints
ENABLE_REGISTRATION_API=true
LOG_LEVEL=info
LOG_FORMAT=json
```

#### PostgreSQL Production Setup
```bash
PUBLIC_BASE_URL=https://auth.example.com
JWT_SIGNING_KEY=your-256-bit-secret-key
DATABASE_TYPE=postgres
DATABASE_PATH=postgres://user:password@localhost/oauth2_db?sslmode=require
API_KEY=your-api-key-for-management-endpoints
ENABLE_REGISTRATION_API=true
LOG_LEVEL=info
LOG_FORMAT=json
```

#### Proxy Mode Setup
```bash
PUBLIC_BASE_URL=https://oauth-proxy.example.com
UPSTREAM_PROVIDER_URL=https://accounts.google.com
UPSTREAM_CLIENT_ID=your-client-id.apps.googleusercontent.com
UPSTREAM_CLIENT_SECRET=your-client-secret
UPSTREAM_CALLBACK_URL=https://oauth-proxy.example.com/callback
JWT_SIGNING_KEY=your-jwt-signing-key
API_KEY=your-api-key
```

#### Proxy Mode Consent Screen

When running in proxy mode, the server can intercept the authorization flow after upstream authentication and present a local consent screen to the user before redirecting to the downstream client.

Consent interception can be enabled in two ways:
- Per client: set `force_consent=true` on that client
- Globally: set `REQUIRE_PROXY_CONSENT=true` to require consent for all proxy authorization callbacks

**Features:**
- **Client Information**: Displays the requesting client name and redirect URI
- **User Context**: Shows the authenticated user information
- **Scope Details**: Lists requested OAuth2 scopes with descriptions and icons
- **Approval/Denial**: Users can authorize or deny the request with clear buttons
- **Security Warning**: Includes a warning about granting permissions

**Consent Screen Flow:**
1. User authenticates with upstream provider (Google, etc.)
2. Server redirects to consent screen when consent is required (`force_consent=true` for the client or global `REQUIRE_PROXY_CONSENT=true`)
3. User reviews client permissions and scopes
4. User clicks "Authorize" to continue or "Deny" to cancel
5. On approval: Authorization code is issued and user redirected to client
6. On denial: User is redirected to client with `error=access_denied`

**Client Registration:**
Set `force_consent=true` during dynamic client registration to enable consent interception:

```json
{
  "client_name": "My Application",
  "redirect_uris": ["https://myapp.example.com/callback"],
  "force_consent": true,
  "scope": "openid profile email"
}
```

#### Development Setup
```bash
PORT=8080
DATABASE_TYPE=memory
LOG_LEVEL=debug
LOG_FORMAT=text
ENABLE_AUDIT_LOGGING=true
REQUIRE_HTTPS=false
ENABLE_REGISTRATION_API=true
ENABLE_TRUST_ANCHOR_API=true
API_KEY=dev-api-key-change-me
```

## OAuth 2.0 Attestation-Based Client Authentication

For detailed information about OAuth 2.0 Attestation-Based Client Authentication, including setup, configuration, and usage examples, see [docs/ATTESTATION.md](docs/ATTESTATION.md).

## OpenID 4 Verifiable Credential Issuance Support

The server implements `issuer_state` parameter support as specified in [OpenID 4 Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-issuer_state).


#### issuer_state Parameter

The `issuer_state` parameter allows credential issuers to maintain state across the OAuth2 authorization flow:

- **Authorization Request**: Include `issuer_state` in the authorization URL
- **State Persistence**: Server maintains the original `issuer_state` through proxy flows
- **UserInfo Response**: Returns `issuer_state` in userinfo responses when present in original authorization request
- **Proxy Mode**: Properly handles `issuer_state` in upstream provider proxy scenarios

#### Usage Example

```bash
# Authorization request with issuer_state
GET /auth?response_type=code&client_id=vc-wallet&redirect_uri=https://wallet.example.com/callback&scope=openid&issuer_state=abc123def456

# UserInfo response includes issuer_state
{
  "sub": "user123",
  "iss": "https://oauth2-server.example.com",
  "aud": "vc-wallet",
  "issuer_state": "abc123def456",
  "iat": 1640995200,
  "exp": 1640998800
}
```

#### Proxy Mode issuer_state Handling

When running in proxy mode, the server:

1. **Captures issuer_state**: Extracts `issuer_state` from downstream authorization requests
2. **Persists State**: Stores mapping between authorization codes and `issuer_state`
3. **Returns in UserInfo**: Includes `issuer_state` in userinfo responses for the authenticated user
4. **Clean State Management**: Properly manages state cleanup after token exchange

This enables verifiable credential wallets and issuers to maintain session state across complex OAuth2 proxy architectures.

### Security Considerations

1. **Certificate Validation**: All attestation certificates are validated against configured trust anchors
2. **Revocation Checking**: Certificate revocation status is verified when possible
3. **Timestamp Validation**: Attestation timestamps are checked for freshness
4. **Hardware Requirements**: High trust levels require hardware-backed key storage
5. **Audit Logging**: All attestation attempts are logged for security monitoring
6. **Proxy Mode Security**: Attestation verification occurs before upstream communication

### Debugging and Monitoring

The attestation system provides comprehensive debug logging for troubleshooting:

```bash
# JWT attestation verification logs
[DEBUG] JWT attestation verification starting for client: hsm-attestation-wallet-demo
[DEBUG] Leaf certificate parsed successfully - Subject: ..., Issuer: ...
[DEBUG] JWT signature verification successful
[DEBUG] Subject validation successful
[DEBUG] Attestation verification completed successfully

# Proxy mode attestation logs
[PROXY] Attestation required for client: hsm-attestation-wallet-demo
[PROXY] Attestation verification successful for client: hsm-attestation-wallet-demo
[PROXY] Removed attestation parameters from request before proxying
```

### Monitoring and Metrics

Attestation events are tracked in Prometheus metrics:

```promql
# Attestation verification attempts
oauth2_attestation_verifications_total{client_id="hsm-demo", method="jwt", result="success"}

# Trust level distribution
oauth2_attestation_trust_level{level="high", client_id="hsm-demo"}

# Verification latency
oauth2_attestation_verification_duration_seconds{method="jwt"}
```

## API Documentation

For detailed API documentation including all endpoints, authentication methods, and usage examples, see [docs/API.md](docs/API.md).

---

**Built with ❤️ using [Fosite](https://github.com/ory/fosite) - The security first OAuth2 & OpenID Connect framework

