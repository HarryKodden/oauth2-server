# AARC-G052 Proxied Token Introspection

This server implements [AARC-G052 – OAuth 2.0 Proxied Token Introspection](https://aarc-community.org/guidelines/aarc-g052/) as **AS1**: Resource Servers trust *this* Authorization Server, which can introspect tokens it did not issue by proxying to configured remote issuers (**AS2**).

## Roles

| Role | Meaning in this project |
|------|-------------------------|
| **AS1 (this server)** | Downstream issuer. RPs/RSes register here. Access tokens held by clients are this server’s tokens (`iss` = `PUBLIC_BASE_URL`). |
| **AS2 (remote issuer)** | A trusted remote AS whose JWTs this server will introspect on behalf of RSes. |
| **Upstream IdP** | Separate: optional *proxy mode* login provider (`UPSTREAM_*` / `upstream_provider`). Not the same as `remote_issuers`. |

## Behaviour (`POST /introspect`)

1. **Client authentication required** (RFC 7662 / G052). Missing/invalid → HTTP **401**.
2. **Token issued by this AS** (local Fosite session or in-memory proxy mapping) → authoritative local response with **`iss` = this AS**. Upstream IdP `iss` is never copied into the RS-facing response for our proxy tokens.
3. **Foreign JWT** with `iss` matching a configured `remote_issuers` entry → HTTP introspection to that AS’s endpoint (Basic auth). Claim rename/map/drop applied; protected claims (`iss`, `exp`, `iat`, `nbf`, `token_type`, `client_id`, `jti`) are preserved.
4. **Unknown / untrusted `iss`**, or **opaque non-JWT** foreign token → HTTP **200** `{"active":false}` (unless a G052 fallback issuer is configured).

Discovery already advertises `introspection_endpoint`.

## Configuration

```yaml
public_base_url: https://as1.example.org

remote_issuers:
  - issuer_url: https://as2.example.org
    # optional; discovered from AS metadata if omitted
    introspection_endpoint: https://as2.example.org/introspect
    client_id: oauth2-server-as-rs
    client_secret: secret
    # Rename claim *keys* (use original names)
    claim_renaming:
      weird_groups: groups
      user_id: username
    # Translate claim *values* (not key→key copy)
    claim_mapping:
      strings:
        sub:
          one-sub: other-sub
      string_arrays:
        entitlements:
          hpc:
            - compute
        weird_groups:
          all-users:
            - users
          special-users:
            - admins
            - dev
    drop_claims:
      - nonce

# optional fallbacks (issuer_url must also appear under remote_issuers)
g052:
  fallback_issuer_unknown_token_issuer: ""
  fallback_issuer_unsupported_token_issuer: ""
```

v1: configure remote issuers via **YAML only** (no public registration API). OpenID Federation may later *resolve* endpoints for an already-trusted issuer; it does not establish trust by itself.

## Lab / evaluation checklist

| # | Check | Expected |
|---|--------|----------|
| 1 | JWT from AS2 (`iss=AS2`) | minted / presented by client |
| 2–5 | RS → AS1 `/introspect` → AS2 | `200`, `active=true`, preserve `iss`/`exp`/`client_id`/`token_type` |
| 6 | Bad / missing RS credentials | `401` |
| 7 | Untrusted `iss` | `200` + `active=false` |
| 8 | Token issued by AS1 | local introspect, `iss`=AS1 |
| 9 | Opaque garbage | `200` + `active=false` |

Run: `make test-script SCRIPT=test_g052_proxied_introspection.sh`

## Differs from proxy mode

| | Proxy mode (`upstream_provider`) | G052 (`remote_issuers`) |
|--|----------------------------------|-------------------------|
| Purpose | Authenticate users / obtain upstream tokens | Introspect foreign JWTs for RSes |
| Token the RS holds | This server’s opaque proxy AT | AS2’s JWT (or this server’s AT) |
| Introspection `iss` | This server | Remote AS2’s `iss` (for foreign tokens) |
