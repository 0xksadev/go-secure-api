#!/usr/bin/env bash
# End-to-end security control verification against a locally running server.
# Every check is a read-only or self-contained API interaction with the local
# instance started below. No external targets are contacted.
set -euo pipefail

cd "$(dirname "$0")/.."

PORT="${PORT:-18080}"
BASE="http://127.0.0.1:${PORT}"
WORKDIR="$(mktemp -d)"
SERVER_PID=""
PASS=0
FAIL=0

cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

pass() { PASS=$((PASS + 1)); printf '  PASS  %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; }
assert_status() {
  local name="$1" want="$2" got="$3"
  if [ "$want" = "$got" ]; then pass "$name -> HTTP $got"; else fail "$name -> expected HTTP $want, got $got"; fi
}
assert_eq() {
  local name="$1" want="$2" got="$3"
  if [ "$want" = "$got" ]; then pass "$name"; else fail "$name -> expected '$want', got '$got'"; fi
}
json_get() {
  # json_get <file> <dotted.path>
  python3 - "$1" "$2" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
for part in sys.argv[2].split("."):
    if isinstance(data, list):
        data = data[int(part)]
    else:
        data = data.get(part)
print("" if data is None else data)
PY
}

echo "== building binary =="
go build -o "$WORKDIR/api" ./cmd/api

echo "== starting server on ${BASE} =="
JWT_SECRET="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
APP_ENV=test \
HTTP_ADDR="127.0.0.1:${PORT}" \
JWT_SECRET="$JWT_SECRET" \
RATE_LIMIT_PER_MINUTE=600 \
LOGIN_RATE_LIMIT_PER_MINUTE=5 \
"$WORKDIR/api" > "$WORKDIR/server.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 40); do
  if curl -fsS "$BASE/healthz" >/dev/null 2>&1; then break; fi
  sleep 0.1
done

request() {
  # request <method> <path> [body] [token] [content-type] [extra curl args...]
  local method="$1" path="$2" body="${3:-}" token="${4:-}" ctype="${5:-application/json}"
  shift 5 2>/dev/null || shift $#
  local args=(-sS -o "$WORKDIR/resp.json" -w '%{http_code}' -X "$method" "$BASE$path")
  if [ -n "$body" ]; then
    args+=(-H "Content-Type: $ctype" --data-binary "$body")
  fi
  if [ -n "$token" ]; then
    args+=(-H "Authorization: Bearer $token")
  fi
  curl "${args[@]}" "$@"
}

PASSWORD="correct-horse-battery-staple"
OTHER_PASSWORD="another-long-passphrase-99"

echo
echo "== 1. health and security headers =="
CODE=$(request GET /healthz "" "" "" -D "$WORKDIR/headers.txt")
assert_status "GET /healthz" 200 "$CODE"
grep -qi '^X-Content-Type-Options: nosniff' "$WORKDIR/headers.txt" && pass "X-Content-Type-Options: nosniff" || fail "missing nosniff"
grep -qi '^X-Frame-Options: DENY' "$WORKDIR/headers.txt" && pass "X-Frame-Options: DENY" || fail "missing X-Frame-Options"
grep -qi '^Content-Security-Policy:.*default-src' "$WORKDIR/headers.txt" && pass "Content-Security-Policy present" || fail "missing CSP"
grep -qi '^Cache-Control: no-store' "$WORKDIR/headers.txt" && pass "Cache-Control: no-store" || fail "missing Cache-Control"

echo
echo "== 2. registration enumeration resistance =="
CODE=$(request POST /api/v1/auth/register "{\"email\":\"alice@example.test\",\"password\":\"$PASSWORD\"}")
assert_status "register alice" 202 "$CODE"
FIRST_MSG=$(json_get "$WORKDIR/resp.json" message)
CODE=$(request POST /api/v1/auth/register "{\"email\":\"alice@example.test\",\"password\":\"$OTHER_PASSWORD\"}")
assert_status "duplicate register returns same 202" 202 "$CODE"
DUP_MSG=$(json_get "$WORKDIR/resp.json" message)
assert_eq "duplicate register message identical" "$FIRST_MSG" "$DUP_MSG"
CODE=$(request POST /api/v1/auth/login "{\"email\":\"alice@example.test\",\"password\":\"$OTHER_PASSWORD\"}")
assert_status "duplicate register did not overwrite password" 401 "$CODE"
CODE=$(request POST /api/v1/auth/register "{\"email\":\"bob@example.test\",\"password\":\"$PASSWORD\"}")
assert_status "register bob" 202 "$CODE"

echo
echo "== 3. login and JWT handling =="
CODE=$(request POST /api/v1/auth/login "{\"email\":\"alice@example.test\",\"password\":\"$PASSWORD\"}")
assert_status "login alice" 200 "$CODE"
cp "$WORKDIR/resp.json" "$WORKDIR/alice_login.json"
ALICE_ACCESS=$(json_get "$WORKDIR/alice_login.json" access_token)
ALICE_REFRESH=$(json_get "$WORKDIR/alice_login.json" refresh_token)
CODE=$(request POST /api/v1/auth/login "{\"email\":\"bob@example.test\",\"password\":\"$PASSWORD\"}")
assert_status "login bob" 200 "$CODE"
cp "$WORKDIR/resp.json" "$WORKDIR/bob_login.json"
BOB_ACCESS=$(json_get "$WORKDIR/bob_login.json" access_token)
if grep -q 'argon2id' "$WORKDIR/alice_login.json"; then fail "password hash leaked in login response"; else pass "no password hash in login response"; fi

CODE=$(request GET /api/v1/me "" "$ALICE_ACCESS")
assert_status "GET /me with valid token" 200 "$CODE"
assert_eq "GET /me email" "alice@example.test" "$(json_get "$WORKDIR/resp.json" email)"

CODE=$(request GET /api/v1/me "" "" "" -D "$WORKDIR/headers.txt")
assert_status "GET /me without token" 401 "$CODE"
grep -qi '^WWW-Authenticate: Bearer' "$WORKDIR/headers.txt" && pass "WWW-Authenticate: Bearer on 401" || fail "missing WWW-Authenticate"

TAMPERED="${ALICE_ACCESS%?}x"
CODE=$(request GET /api/v1/me "" "$TAMPERED")
assert_status "tampered access token rejected" 401 "$CODE"

# Craft an alg=none JWT with matching claims; the server must reject it.
NONE_TOKEN=$(python3 - <<'PY'
import base64, json, time
def b64(obj):
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
now = int(time.time())
header = {"alg": "none", "typ": "JWT"}
payload = {"sub": "any-user", "sid": "any-session", "jti": "jti", "role": "admin",
           "iss": "go-secure-api", "aud": "go-secure-api",
           "iat": now, "nbf": now, "exp": now + 3600}
print(b64(header) + "." + b64(payload) + ".")
PY
)
CODE=$(request GET /api/v1/me "" "$NONE_TOKEN")
assert_status "alg=none forged token rejected" 401 "$CODE"

echo
echo "== 4. task ownership / IDOR protection =="
CODE=$(request POST /api/v1/tasks "{\"title\":\"Alice private task\",\"description\":\"secret\"}" "$ALICE_ACCESS")
assert_status "alice creates task" 201 "$CODE"
TASK_ID=$(json_get "$WORKDIR/resp.json" id)
CODE=$(request GET "/api/v1/tasks/$TASK_ID" "" "$BOB_ACCESS")
assert_status "bob cannot read alice's task (404)" 404 "$CODE"
CODE=$(request PATCH "/api/v1/tasks/$TASK_ID" "{\"title\":\"pwned\"}" "$BOB_ACCESS")
assert_status "bob cannot update alice's task (404)" 404 "$CODE"
CODE=$(request DELETE "/api/v1/tasks/$TASK_ID" "" "$BOB_ACCESS")
assert_status "bob cannot delete alice's task (404)" 404 "$CODE"
CODE=$(request GET "/api/v1/tasks/$TASK_ID" "" "$ALICE_ACCESS")
assert_status "alice's task still intact" 200 "$CODE"
assert_eq "alice's task title unchanged" "Alice private task" "$(json_get "$WORKDIR/resp.json" title)"

echo
echo "== 5. mass assignment and input validation =="
CODE=$(request POST /api/v1/tasks "{\"title\":\"x\",\"owner_id\":\"bob\"}" "$ALICE_ACCESS")
assert_status "task create with owner_id rejected" 400 "$CODE"
CODE=$(request PATCH "/api/v1/tasks/$TASK_ID" "{\"status\":\"done\",\"owner_id\":\"bob\"}" "$ALICE_ACCESS")
assert_status "task patch with owner_id rejected" 400 "$CODE"
CODE=$(request POST /api/v1/auth/register "{\"email\":\"evil@example.test\",\"password\":\"$PASSWORD\",\"role\":\"admin\"}" "" "application/json")
assert_status "register with role field rejected" 400 "$CODE"
CODE=$(request POST /api/v1/auth/register "{\"email\":\"bad-email\",\"password\":\"$PASSWORD\"}")
assert_status "invalid email rejected" 400 "$CODE"
CODE=$(request POST /api/v1/auth/login "{\"email\":\"alice@example.test\",\"password\":\"$PASSWORD\"}" "" "text/plain")
assert_status "non-JSON content type rejected (415)" 415 "$CODE"

echo
echo "== 6. authorization / admin separation =="
CODE=$(request GET /api/v1/admin/users "" "$ALICE_ACCESS")
assert_status "normal user blocked from admin users (403)" 403 "$CODE"
CODE=$(request GET /api/v1/admin/audit "" "$ALICE_ACCESS")
assert_status "normal user blocked from admin audit (403)" 403 "$CODE"

echo
echo "== 7. request body size limit =="
python3 -c 'print("{\"title\":\"big\",\"description\":\"" + "a"*1200000 + "\"}")' > "$WORKDIR/big.json"
CODE=$(curl -sS -o "$WORKDIR/resp.json" -w '%{http_code}' -X POST "$BASE/api/v1/tasks" \
  -H "Content-Type: application/json" -H "Authorization: Bearer $ALICE_ACCESS" \
  --data-binary @"$WORKDIR/big.json")
assert_status "oversized body rejected (413)" 413 "$CODE"

echo
echo "== 8. stored XSS content is returned as escaped JSON =="
CODE=$(request POST /api/v1/tasks "{\"title\":\"<script>alert(1)</script>\",\"description\":\"x\"}" "$ALICE_ACCESS")
assert_status "create task with HTML payload" 201 "$CODE"
if grep -q '<script>' "$WORKDIR/resp.json"; then fail "raw HTML returned in JSON"; else pass "raw HTML not present in JSON response"; fi
if grep -q 'u003cscript' "$WORKDIR/resp.json"; then pass "HTML unicode-escaped by JSON encoder"; else fail "expected unicode-escaped HTML"; fi

echo
echo "== 9. refresh token rotation and reuse detection =="
CODE=$(request POST /api/v1/auth/refresh "{\"refresh_token\":\"$ALICE_REFRESH\"}")
assert_status "refresh rotates token" 200 "$CODE"
cp "$WORKDIR/resp.json" "$WORKDIR/rotated.json"
ROTATED_REFRESH=$(json_get "$WORKDIR/rotated.json" refresh_token)
if [ "$ROTATED_REFRESH" != "$ALICE_REFRESH" ]; then pass "refresh token changed"; else fail "refresh token was reused"; fi
CODE=$(request POST /api/v1/auth/refresh "{\"refresh_token\":\"$ALICE_REFRESH\"}")
assert_status "old refresh token reuse rejected (401)" 401 "$CODE"
CODE=$(request POST /api/v1/auth/refresh "{\"refresh_token\":\"$ROTATED_REFRESH\"}")
assert_status "session family revoked after reuse (401)" 401 "$CODE"

echo
echo "== 10. logout revokes refresh session =="
CODE=$(request POST /api/v1/auth/login "{\"email\":\"alice@example.test\",\"password\":\"$PASSWORD\"}")
assert_status "login alice again" 200 "$CODE"
cp "$WORKDIR/resp.json" "$WORKDIR/alice_login2.json"
ACCESS2=$(json_get "$WORKDIR/alice_login2.json" access_token)
REFRESH2=$(json_get "$WORKDIR/alice_login2.json" refresh_token)
CODE=$(request POST /api/v1/auth/logout "{\"refresh_token\":\"$REFRESH2\"}" "$ACCESS2")
assert_status "logout" 204 "$CODE"
CODE=$(request POST /api/v1/auth/refresh "{\"refresh_token\":\"$REFRESH2\"}")
assert_status "refresh after logout rejected (401)" 401 "$CODE"

echo
echo "== 11. login brute-force protection (X-Forwarded-For spoofing ignored) =="
SAW_429=0
RETRY_AFTER=""
for i in 1 2 3 4 5 6 7 8; do
  CODE=$(request POST /api/v1/auth/login "{\"email\":\"victim@example.test\",\"password\":\"wrong-password\"}" "" "application/json" \
    -H "X-Forwarded-For: 203.0.113.$i" -D "$WORKDIR/headers.txt")
  if [ "$CODE" = "429" ]; then
    SAW_429=1
    RETRY_AFTER=$(grep -i '^Retry-After:' "$WORKDIR/headers.txt" | tr -d '\r' | awk '{print $2}')
    break
  fi
done
if [ "$SAW_429" = "1" ]; then pass "login rate limit returned 429 despite spoofed X-Forwarded-For"; else fail "login rate limit never triggered"; fi
if [ -n "$RETRY_AFTER" ]; then pass "Retry-After header present on 429"; else fail "missing Retry-After header"; fi

echo
echo "== 12. CORS disabled by default =="
CODE=$(request GET /healthz "" "" "" -H "Origin: https://evil.example" -D "$WORKDIR/headers.txt")
if grep -qi '^Access-Control-Allow-Origin:' "$WORKDIR/headers.txt"; then fail "unexpected CORS header"; else pass "no Access-Control-Allow-Origin for foreign origin"; fi

echo
echo "== 13. server log hygiene =="
if grep -q "$PASSWORD" "$WORKDIR/server.log"; then fail "password leaked into server logs"; else pass "passwords not present in server logs"; fi
if grep -q "$ALICE_ACCESS" "$WORKDIR/server.log"; then fail "access token leaked into server logs"; else pass "access tokens not present in server logs"; fi
if grep -q '"http_request"' "$WORKDIR/server.log"; then pass "structured request logs present"; else fail "missing structured request logs"; fi

echo
echo "=============================================="
printf 'security PoC results: %d passed, %d failed\n' "$PASS" "$FAIL"
echo "=============================================="
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi
