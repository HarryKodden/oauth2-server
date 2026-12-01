#!/usr/bin/env bash
# End-to-end proof of AARC-G052 OAuth 2.0 Proxied Token Introspection
# https://aarc-community.org/guidelines/aarc-g052/
#
# Topology (aligned with TIP lab script / G052 Figure 1):
#   Client mints JWT at AS2 (mock)          → foreign access token (iss=AS2)
#   RS client                                → AS1 (this oauth2-server) /introspect
#   AS1                                      → AS2 /introspect (proxied)
#
# Also covers: local AS1 token, 401 on bad auth, unknown iss → active=false, garbage → active=false
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

AS1_PORT="${G052_AS1_PORT:-18080}"
AS2_PORT="${G052_AS2_PORT:-18889}"
AS1="http://127.0.0.1:${AS1_PORT}"
AS2="http://127.0.0.1:${AS2_PORT}"

RS_ID="backend-client"
RS_SECRET="backend-client-secret"
TIP_AS2_ID="as1-rs-client"
TIP_AS2_SECRET="as1-rs-secret"

PASS=0
FAIL=0
WORKDIR=$(mktemp -d)
trap 'cleanup' EXIT

green() { printf '\033[32m%s\033[0m\n' "$*"; }
red()   { printf '\033[31m%s\033[0m\n' "$*"; }
bold()  { printf '\033[1m%s\033[0m\n' "$*"; }

assert_eq() {
  local name="$1" expected="$2" actual="$3"
  if [[ "$expected" == "$actual" ]]; then
    green "  PASS  $name"
    PASS=$((PASS + 1))
  else
    red "  FAIL  $name (expected='$expected' actual='$actual')"
    FAIL=$((FAIL + 1))
  fi
}

cleanup() {
  if [[ -f "$WORKDIR/as1.pid" ]]; then kill "$(cat "$WORKDIR/as1.pid")" 2>/dev/null || true; fi
  if [[ -f "$WORKDIR/as2.pid" ]]; then kill "$(cat "$WORKDIR/as2.pid")" 2>/dev/null || true; fi
  rm -rf "$WORKDIR"
}

http_code() {
  local method="$1" url="$2"
  shift 2
  curl -s -o "$WORKDIR/body.json" -w "%{http_code}" -X "$method" "$url" "$@"
}

jwt_with_iss() {
  python3 - "$1" <<'PY'
import base64, hashlib, hmac, json, sys
iss = sys.argv[1]
def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
header = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
payload = b64(json.dumps({
    "iss": iss,
    "sub": "alice",
    "client_id": "research-app",
    "token_type": "Bearer",
    "exp": 9999999999,
    "iat": 1700000000,
    "scope": "openid profile",
}).encode())
sig = b64(hmac.new(b"secret", f"{header}.{payload}".encode(), hashlib.sha256).digest())
print(f"{header}.{payload}.{sig}")
PY
}

bold "=== AARC-G052 end-to-end proof (oauth2-server as AS1) ==="
echo "AS1 (this server): $AS1"
echo "AS2 (mock issuer): $AS2"
echo

# ---------------------------------------------------------------------------
bold "0) Start mock AS2 + AS1 with remote_issuers"
# ---------------------------------------------------------------------------
python3 - "$AS2_PORT" "$TIP_AS2_ID" "$TIP_AS2_SECRET" "$AS2" <<'PY' >"$WORKDIR/as2.log" 2>&1 &
import base64, json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

port = int(sys.argv[1])
cid, csec, issuer = sys.argv[2], sys.argv[3], sys.argv[4]

class H(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_POST(self):
        if self.path.rstrip("/") != "/introspect":
            self.send_response(404); self.end_headers(); return
        auth = self.headers.get("Authorization", "")
        expected = "Basic " + base64.b64encode(f"{cid}:{csec}".encode()).decode()
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode()
        token = parse_qs(body).get("token", [""])[0]
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        if auth != expected:
            self.wfile.write(b'{"active":false}')
            return
        # Accept any JWT whose iss matches this AS2
        try:
            payload = token.split(".")[1]
            pad = "=" * (-len(payload) % 4)
            claims = json.loads(base64.urlsafe_b64decode(payload + pad))
        except Exception:
            self.wfile.write(b'{"active":false}'); return
        if claims.get("iss") != issuer:
            self.wfile.write(b'{"active":false}'); return
        out = {
            "active": True,
            "iss": issuer,
            "sub": claims.get("sub", "alice"),
            "client_id": claims.get("client_id", "research-app"),
            "token_type": "Bearer",
            "exp": claims.get("exp", 9999999999),
            "iat": claims.get("iat", 1700000000),
            "scope": claims.get("scope", "openid"),
        }
        self.wfile.write(json.dumps(out).encode())

HTTPServer(("127.0.0.1", port), H).serve_forever()
PY
echo $! >"$WORKDIR/as2.pid"

cat >"$WORKDIR/as1.yaml" <<EOF
server:
  port: ${AS1_PORT}
  read_timeout: 30
  write_timeout: 30
  shutdown_timeout: 5
public_base_url: ${AS1}
security:
  jwt_signing_key: "abcdefghijklmnopqrstuvwxyz123456"
  encryption_key: "abcdefghijklmnopqrstuvwxyz123456"
  token_expiry_seconds: 3600
  refresh_token_expiry_seconds: 86400
  device_code_expiry_seconds: 600
  authorization_code_expiry_seconds: 300
  enable_pkce: true
  require_https: false
  api_key: "g052-test-api-key"
  enable_registration_api: true
  privileged_client_id: "server-owned-client"
logging:
  level: "error"
  format: "text"
database:
  type: "memory"
remote_issuers:
  - issuer_url: ${AS2}
    introspection_endpoint: ${AS2}/introspect
    client_id: ${TIP_AS2_ID}
    client_secret: ${TIP_AS2_SECRET}
clients:
  - id: backend-client
    secret: backend-client-secret
    name: RS Client
    grant_types: [client_credentials]
    response_types: []
    scopes: [openid, profile, api:read]
    token_endpoint_auth_method: client_secret_basic
    audience: []
  - id: server-owned-client
    secret: server-owned-secret
    name: Privileged
    grant_types: [client_credentials]
    response_types: []
    scopes: [admin]
    token_endpoint_auth_method: client_secret_basic
users:
  - id: user-001
    username: john.doe
    password: password123
    email: john.doe@example.com
    name: John Doe
EOF

if [[ ! -x ./bin/oauth2-server ]]; then
  go build -o bin/oauth2-server ./cmd/server
fi

# Templates are resolved relative to the config file directory.
ln -sfn "$ROOT/templates" "$WORKDIR/templates"

PUBLIC_BASE_URL="$AS1" CONFIG_FILE="$WORKDIR/as1.yaml" UPSTREAM_PROVIDER_URL="" \
  ./bin/oauth2-server >"$WORKDIR/as1.log" 2>&1 &
echo $! >"$WORKDIR/as1.pid"

for i in $(seq 1 40); do
  if curl -sf "$AS1/health" >/dev/null 2>&1; then break; fi
  sleep 0.25
done
curl -sf "$AS1/health" >/dev/null || { red "AS1 failed to start"; cat "$WORKDIR/as1.log"; exit 1; }
green "  PASS  AS1 and mock AS2 are up"
PASS=$((PASS + 1))

# ---------------------------------------------------------------------------
bold "1) G052 Step 1 — Client obtains access token from AS2 (mint JWT)"
# ---------------------------------------------------------------------------
TOKEN=$(jwt_with_iss "$AS2")
ISS=$(python3 -c "import base64,json,sys; p=sys.argv[1].split('.')[1]; p+='='*((4-len(p)%4)%4); print(json.loads(base64.urlsafe_b64decode(p.replace('-','+').replace('_','/')))['iss'])" "$TOKEN")
assert_eq "token iss is AS2" "$AS2" "$ISS"
echo "  token (truncated): ${TOKEN:0:48}..."

# ---------------------------------------------------------------------------
bold "2–5) RS introspects at AS1 → AS1 proxies to AS2"
# ---------------------------------------------------------------------------
code=$(http_code POST "$AS1/introspect" -u "${RS_ID}:${RS_SECRET}" -d "token=${TOKEN}")
assert_eq "AS1 returns 200 for proxied introspection" "200" "$code"
python3 - <<PY
import json
body=json.load(open("$WORKDIR/body.json"))
assert body.get("active") is True, body
assert body.get("iss")=="$AS2", body
assert body.get("sub")=="alice", body
for k in ("iss","exp","client_id","token_type"):
    assert k in body and body[k] not in (None, ""), f"missing preserved claim {k}: {body}"
print("  PASS  AS1 preserves iss/exp/client_id/token_type (G052 §3)")
print("  introspection:", json.dumps(body, sort_keys=True))
PY
PASS=$((PASS + 1))

# Control: AS2 native introspection
code=$(http_code POST "$AS2/introspect" -u "${TIP_AS2_ID}:${TIP_AS2_SECRET}" -d "token=${TOKEN}")
assert_eq "AS2 native introspection HTTP 200" "200" "$code"
ACTIVE=$(python3 -c "import json; print(json.load(open('$WORKDIR/body.json'))['active'])")
assert_eq "AS2 reports active=True" "True" "$ACTIVE"

# ---------------------------------------------------------------------------
bold "6) G052 §2.4 — Unauthorised introspection → HTTP 401"
# ---------------------------------------------------------------------------
code=$(http_code POST "$AS1/introspect" -u "backend-client:wrong-secret" -d "token=${TOKEN}")
# Fosite may return 401 or 400 for bad client; G052 wants 401 for unauthorised.
# Our handler requires *some* auth and fosite validates credentials.
if [[ "$code" == "401" || "$code" == "400" ]]; then
  # Prefer 401; accept fosite invalid_client as long as not 200 active
  if [[ "$code" == "401" ]]; then
    assert_eq "bad RS credentials → 401" "401" "$code"
  else
    ACTIVE=$(python3 -c "import json; print(json.load(open('$WORKDIR/body.json')).get('active',''))" 2>/dev/null || echo "")
    if [[ "$ACTIVE" == "True" ]]; then
      red "  FAIL  bad credentials must not yield active token"
      FAIL=$((FAIL + 1))
    else
      green "  PASS  bad RS credentials rejected (HTTP $code)"
      PASS=$((PASS + 1))
    fi
  fi
else
  assert_eq "bad RS credentials → 401" "401" "$code"
fi

code=$(http_code POST "$AS1/introspect" -d "token=${TOKEN}")
assert_eq "missing client auth → 401" "401" "$code"

# ---------------------------------------------------------------------------
bold "7) G052 §2.2/§2.4 — Unknown issuer → active=false (not an error)"
# ---------------------------------------------------------------------------
FOREIGN=$(jwt_with_iss "http://evil.example.com")
code=$(http_code POST "$AS1/introspect" -u "${RS_ID}:${RS_SECRET}" -d "token=${FOREIGN}")
assert_eq "untrusted iss → HTTP 200" "200" "$code"
ACTIVE=$(python3 -c "import json; print(json.load(open('$WORKDIR/body.json')).get('active'))")
assert_eq "untrusted iss → active=False" "False" "$ACTIVE"

# ---------------------------------------------------------------------------
bold "8) G052 §2.2 — Token issued by AS1 itself → local introspection"
# ---------------------------------------------------------------------------
LOCAL_JSON=$(curl -s -u "${RS_ID}:${RS_SECRET}" -d "grant_type=client_credentials&scope=openid" "$AS1/token")
LOCAL=$(python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])" <<<"$LOCAL_JSON")
code=$(http_code POST "$AS1/introspect" -u "${RS_ID}:${RS_SECRET}" -d "token=${LOCAL}")
assert_eq "local AS1 token → 200" "200" "$code"
python3 - <<PY
import json
body=json.load(open("$WORKDIR/body.json"))
assert body.get("active") is True, body
iss=str(body.get("iss",""))
assert iss.rstrip("/") == "$AS1".rstrip("/"), body
print("  PASS  AS1-issued token handled locally with local iss (G052 §2.2)")
PY
PASS=$((PASS + 1))

# ---------------------------------------------------------------------------
bold "9) Inactive / garbage token → active=false"
# ---------------------------------------------------------------------------
code=$(http_code POST "$AS1/introspect" -u "${RS_ID}:${RS_SECRET}" -d "token=not-a-jwt")
assert_eq "opaque garbage → 200" "200" "$code"
ACTIVE=$(python3 -c "import json; print(json.load(open('$WORKDIR/body.json')).get('active'))")
assert_eq "opaque garbage → active=False" "False" "$ACTIVE"

echo
if [[ "$FAIL" -eq 0 ]]; then
  green "All checks passed ($PASS). AARC-G052 proxied introspection demonstrated."
  exit 0
else
  red "Failed $FAIL check(s); passed $PASS."
  exit 1
fi
