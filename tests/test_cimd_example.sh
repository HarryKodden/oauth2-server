#!/bin/bash

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/oauth_test_helpers.sh
source "$SCRIPT_DIR/lib/oauth_test_helpers.sh"

set -euo pipefail

# Test CIMD using the example metadata server in examples/cimd
SERVER_URL="${OAUTH2_SERVER_URL:-http://localhost:8080}"
API_KEY="${API_KEY:-super-secure-random-api-key-change-in-production-32-chars-minimum}"

echo "🧪 CIMD Example Integration Test"
echo "================================"

EXAMPLE_DIR="$(pwd)/examples/cimd"

# Choose a free port dynamically to avoid collisions
PORT=$(python3 - <<'PY'
import socket
s=socket.socket()
s.bind(("",0))
print(s.getsockname()[1])
s.close()
PY
)

echo "🚀 Starting example metadata server (serve.sh) on port $PORT..."
chmod +x "$EXAMPLE_DIR/serve.sh"
nohup "$EXAMPLE_DIR/serve.sh" "$PORT" > /tmp/cimd_example_server.log 2>&1 &
SERVER_PID=$!

# Wait for the server to be ready
for i in {1..20}; do
    if curl -s "http://127.0.0.1:$PORT/client.json" >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done

if ! curl -s "http://127.0.0.1:$PORT/client.json" >/dev/null 2>&1; then
    echo "❌ Example metadata server failed to start or serve files"
    cat /tmp/cimd_example_server.log || true
    exit 1
fi

METADATA_BASE="http://127.0.0.1:$PORT"
METADATA_URL="$METADATA_BASE/client.json"

echo "✅ Example metadata server running at $METADATA_BASE (PID: $SERVER_PID)"

# Start OAuth2 server if not already running
if ! curl -s "$SERVER_URL/health" > /dev/null; then
    echo "🚀 Starting OAuth2 server with CIMD enabled (local mode)..."
    UPSTREAM_PROVIDER_URL="" CIMD_ENABLED=true CIMD_HTTP_PERMITTED=true ENABLE_TRUST_ANCHOR_API=true API_KEY="$API_KEY" LOG_LEVEL=debug ./bin/oauth2-server > server-cimd.log 2>&1 &
    OAUTH_PID=$!
    # Wait for server health
    for i in {1..10}; do
        if curl -s "$SERVER_URL/health" > /dev/null; then
            break
        fi
        sleep 1
    done
fi

echo "ℹ️  Verifying server is accessible at $SERVER_URL..."
if ! curl -s "$SERVER_URL/health" > /dev/null; then
    echo "❌ Server is not accessible at $SERVER_URL"
    kill $SERVER_PID 2>/dev/null || true
    exit 1
fi

# PKCE is enforced for the authorization code flow
CODE_VERIFIER="cimd-example-verifier-1234567890123456789012"
CODE_CHALLENGE=$(echo -n "$CODE_VERIFIER" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=')

echo "🔍 Pushing authorization request with client_id=$METADATA_URL"
OAUTH_PARAMS="response_type=code&redirect_uri=$(oauth_urlencode "${METADATA_BASE}/callback")&scope=openid&state=teststate&code_challenge=${CODE_CHALLENGE}&code_challenge_method=S256"
REQUEST_URI=$(oauth_par_push "$SERVER_URL" "$METADATA_URL" "" "$OAUTH_PARAMS")
AUTH_URL=$(oauth_authorize_url "$SERVER_URL" "$METADATA_URL" "$REQUEST_URI")

RESP=$(curl -s -i -X GET "$AUTH_URL" -H "Accept: text/html")

if echo "$RESP" | grep -qi "login\|Login\|Username\|Password"; then
    echo "✅ Authorization endpoint served login form for CIMD client - example auto-registration succeeded"
else
    echo "❌ Authorization endpoint did not return a login form"
    echo "Response preview:"
    echo "$RESP" | head -n 40
    kill $SERVER_PID 2>/dev/null || true
    if [[ -n "${OAUTH_PID:-}" ]]; then kill $OAUTH_PID 2>/dev/null || true; fi
    exit 1
fi

echo "✅ CIMD example registration flow appears to work (authorization login form returned)."

# Submit the login form (perform user authentication)
echo "🔐 Submitting login form to authenticate user $TEST_USERNAME..."
POST_RESP=$(curl -s -i -X POST "$SERVER_URL/authorize" \
    -d "client_id=$METADATA_URL" \
    -d "redirect_uri=${METADATA_BASE}/callback" \
    -d "response_type=code" \
    -d "scope=openid" \
    -d "state=teststate" \
    -d "code_challenge=$CODE_CHALLENGE" \
    -d "code_challenge_method=S256" \
    -d "username=$TEST_USERNAME" \
    -d "password=${TEST_PASSWORD:-password123}" \
    -H "Accept: text/html")

if echo "$POST_RESP" | grep -qi "Location:"; then
    LOC=$(echo "$POST_RESP" | grep -i "^Location:" | sed -E 's/Location:[[:space:]]*//I' | tr -d '\r')
    echo "✅ Received redirect Location: $LOC"
    # Extract code
    CODE=$(echo "$LOC" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
    if [ -z "$CODE" ]; then
        echo "❌ Authorization did not return a code in redirect"
        echo "Full response:"; echo "$POST_RESP"; exit 1
    fi
    echo "✅ Authorization code received: $CODE"

    # Exchange authorization code for tokens
    echo "🔁 Exchanging code for tokens at $SERVER_URL/token"
    TOKEN_RESP=$(curl -s -X POST "$SERVER_URL/token" \
        -d "grant_type=authorization_code" \
        -d "code=$CODE" \
        -d "redirect_uri=${METADATA_BASE}/callback" \
        -d "client_id=$METADATA_URL" \
        -d "code_verifier=$CODE_VERIFIER")

    if echo "$TOKEN_RESP" | grep -qi "access_token"; then
        echo "✅ Token endpoint returned tokens for CIMD-created client"
    else
        echo "❌ Token endpoint did not return tokens"
        echo "Token response:"; echo "$TOKEN_RESP"; exit 1
    fi
else
    echo "❌ Login submission did not produce a redirect Location"
    echo "Full response:"; echo "$POST_RESP"; exit 1
fi

# Verify the client exists in the server's client store via admin API
echo "🔍 Verifying client stored in server via /clients API"
CLIENTS_JSON=$(curl -s -L -H "X-API-Key: $API_KEY" "$SERVER_URL/clients/")
if echo "$CLIENTS_JSON" | grep -F "$METADATA_URL" >/dev/null; then
    echo "✅ Client appears in the server client list"
else
    echo "❌ Client not found in server client list"
    echo "Clients response:"; echo "$CLIENTS_JSON"; exit 1
fi
# Cleanup
echo "🛑 Cleaning up..."
kill $SERVER_PID 2>/dev/null || true
if [[ -n "${OAUTH_PID:-}" ]]; then
    kill $OAUTH_PID 2>/dev/null || true
    rm -f server-cimd.log
fi

echo "🎉 CIMD example integration test completed successfully"
exit 0
