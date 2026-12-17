#!/bin/bash
# Shared helpers for integration tests after require_pushed_authorization_requests=true.
# Front-channel /authorize must be preceded by POST /par (RFC 9126).

# oauth_par_push <base_url> <client_id> <client_secret_or_empty> <urlencoded_body>
# Body should include response_type, redirect_uri, state, scope, PKCE, etc. (client_id optional).
# Prints request_uri on stdout; errors on stderr and returns non-zero.
oauth_par_push() {
    local base_url="$1"
    local client_id="$2"
    local client_secret="${3:-}"
    local body="$4"
    local auth_args=()
    if [ -n "$client_secret" ]; then
        auth_args=(-u "${client_id}:${client_secret}")
    fi

    local data="client_id=${client_id}"
    if [ -n "$body" ]; then
        data="${data}&${body}"
    fi

    local resp
    resp=$(curl -s -X POST "${base_url}/par" \
        "${auth_args[@]}" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "$data")

    local request_uri
    request_uri=$(echo "$resp" | jq -r '.request_uri // empty' 2>/dev/null)
    if [ -z "$request_uri" ] || [ "$request_uri" = "null" ]; then
        # Fallback without jq
        request_uri=$(echo "$resp" | grep -o '"request_uri":"[^"]*"' | head -1 | cut -d'"' -f4)
    fi
    if [ -z "$request_uri" ]; then
        echo "oauth_par_push failed: $resp" >&2
        return 1
    fi
    printf '%s' "$request_uri"
}

# oauth_authorize_url <base_url> <client_id> <request_uri>
# Front-channel authorize URL after a successful PAR.
oauth_authorize_url() {
    local base_url="$1"
    local client_id="$2"
    local request_uri="$3"
    local encoded
    encoded=$(printf '%s' "$request_uri" | jq -sRr @uri)
    printf '%s/authorize?client_id=%s&request_uri=%s' "$base_url" "$client_id" "$encoded"
}

# oauth_urlencode <string>
oauth_urlencode() {
    printf '%s' "$1" | jq -sRr @uri
}
