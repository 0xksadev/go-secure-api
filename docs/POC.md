# Proof of Concept walkthrough

Every check runs against a server started locally by the script. Nothing leaves `127.0.0.1`. Run the complete suite with:

```bash
bash scripts/poc_security.sh
```

Expected tail:

```text
==============================================
security PoC results: 49 passed, 0 failed
==============================================
```

The script builds `./cmd/api`, starts it with a random 32-byte `JWT_SECRET`, `APP_ENV=test`, `RATE_LIMIT_PER_MINUTE=600` and `LOGIN_RATE_LIMIT_PER_MINUTE=5`, then verifies each control below and checks that passwords/tokens never reach the server log.

## Control-to-evidence map

| PoC | Control | Expected result | Related automated tests |
| --- | --- | --- | --- |
| 1 | Security headers | 200 + `nosniff`, `DENY`, CSP, `no-store` headers | `TestSecurityHeadersRequestIDAndCORS` |
| 2 | Registration enumeration resistance | new & duplicate both `202`, identical message; duplicate does not overwrite password (`401` login) | `TestRegisterLoginAndMe` |
| 3 | Login + JWT handling | login `200`; valid `/me` `200`; no token `401` + `WWW-Authenticate`; tampered token `401`; `alg=none` `401` | `TestAccessTokenTamperingAndAlgNoneRejected`, `token_test.go` |
| 4 | IDOR / object ownership | Bob GET/PATCH/DELETE Alice's task → `404`; Alice's task intact | `TestIDORProtectionAcrossUsers` |
| 5 | Mass assignment & validation | `owner_id`/`role` extra fields → `400`; bad email `400`; wrong content type `415` | `TestRegisterValidationNormalizationAndMassAssignment`, `TestTaskLifecycleAndValidation` |
| 6 | Admin separation | normal user `/admin/users` and `/admin/audit` → `403` | `TestAdminAuthorizationAndAudit` |
| 7 | Body size limit | > 1 MiB body → `413` `payload_too_large` | `TestBodyLimitAndContentType` |
| 8 | Stored XSS transport safety | HTML payload stored as text; JSON body contains `<script>`, not raw `<script>` | `TestStoredInputIsReturnedAsJSONEscaped` |
| 9 | Refresh rotation & reuse detection | refresh returns new token; old token reuse `401`; family revoked so new token also `401` | `TestRefreshRotationReuseDetectionAndLogout` |
| 10 | Logout revocation | `204`; refresh after logout `401` | `TestRefreshRotationReuseDetectionAndLogout` |
| 11 | Login brute-force limiter | `429` with `Retry-After` despite varying `X-Forwarded-For` (untrusted by default) | `TestLoginRateLimitPerAccountIgnoresSpoofedForwardedFor`, `TestLoginRateLimitUsesForwardedForOnlyWhenTrustedProxy` |
| 12 | CORS default deny | foreign `Origin` receives no `Access-Control-Allow-Origin` | `TestSecurityHeadersRequestIDAndCORS` |
| 13 | Log hygiene | password, access token absent from logs; `http_request` structured logs present | `TestLoggingDoesNotLeakCredentials` |

## Manual reproduction

Start the server in one terminal:

```bash
export JWT_SECRET="$(openssl rand -hex 32)"
export APP_ENV=development
export LOGIN_RATE_LIMIT_PER_MINUTE=5
go run ./cmd/api
```

In another terminal:

### 1. Security headers

```bash
curl -sI http://127.0.0.1:8080/healthz
# HTTP/1.1 200 OK
# Cache-Control: no-store
# Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'
# Permissions-Policy: camera=(), microphone=(), geolocation=()
# Referrer-Policy: no-referrer
# X-Content-Type-Options: nosniff
# X-Frame-Options: DENY
# X-Request-ID: <generated or echoed>
```

HSTS is added only when TLS is terminated directly or a trusted proxy sets `X-Forwarded-Proto: https` with `TRUST_PROXY=true`.

### 2. Account enumeration resistance

```bash
curl -si -X POST http://127.0.0.1:8080/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.test","password":"correct-horse-battery-staple"}'
# HTTP/1.1 202 Accepted
# {"message":"If this email is available, an account has been created."}

curl -si -X POST http://127.0.0.1:8080/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.test","password":"another-long-passphrase-99"}'
# HTTP/1.1 202 Accepted with the identical message; account is not overwritten
```

### 3. JWT tampering and `alg=none`

```bash
TOKENS=$(curl -s -X POST http://127.0.0.1:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.test","password":"correct-horse-battery-staple"}')
ACCESS=$(printf '%s' "$TOKENS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

# valid
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/api/v1/me -H "Authorization: Bearer $ACCESS"
# 200

# tampered signature
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/api/v1/me \
  -H "Authorization: Bearer ${ACCESS%?}x"
# 401

# no token
curl -si http://127.0.0.1:8080/api/v1/me | head -5
# HTTP/1.1 401 Unauthorized
# WWW-Authenticate: Bearer realm="api"
```

The PoC script also crafts an unsigned token:

```text
header  {"alg":"none","typ":"JWT"}  claims sub/sid/jti/role=admin/iss/aud/iat/nbf/exp
→ GET /api/v1/me with that token → HTTP 401
```

Unit evidence for algorithm pinning, expiry, wrong issuer/audience and missing `exp`: `internal/security/token_test.go` (`TestParseAccessTokenRejectsAlgNoneAndMissingClaims`, `TestParseAccessTokenRejectsExpiredToken`, `TestParseAccessTokenRejectsTamperingAndWrongKey`).

### 4. IDOR protection

```bash
# register + login bob, create a task as alice
BOB_TOKENS=$(curl -s -X POST http://127.0.0.1:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"bob@example.test","password":"correct-horse-battery-staple"}')
BOB_ACCESS=$(printf '%s' "$BOB_TOKENS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

TASK=$(curl -s -X POST http://127.0.0.1:8080/api/v1/tasks \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d '{"title":"Alice private task","description":"secret"}')
TASK_ID=$(printf '%s' "$TASK" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')

curl -s -o /dev/null -w 'bob GET    -> %{http_code}\n' http://127.0.0.1:8080/api/v1/tasks/$TASK_ID -H "Authorization: Bearer $BOB_ACCESS"
curl -s -o /dev/null -w 'bob PATCH  -> %{http_code}\n' -X PATCH http://127.0.0.1:8080/api/v1/tasks/$TASK_ID \
  -H "Authorization: Bearer $BOB_ACCESS" -H 'Content-Type: application/json' -d '{"title":"pwned"}'
curl -s -o /dev/null -w 'bob DELETE -> %{http_code}\n' -X DELETE http://127.0.0.1:8080/api/v1/tasks/$TASK_ID -H "Authorization: Bearer $BOB_ACCESS"

curl -s http://127.0.0.1:8080/api/v1/tasks/$TASK_ID -H "Authorization: Bearer $ACCESS"
# still "Alice private task" — bob GET/PATCH/DELETE all returned 404
```

### 5. Mass assignment and validation

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8080/api/v1/tasks \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d '{"title":"x","owner_id":"bob"}'
# 400 invalid_json (unknown field "owner_id")

curl -s -X POST http://127.0.0.1:8080/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"evil@example.test","password":"correct-horse-battery-staple","role":"admin"}'
# 400 {"error":"invalid_json", ...}

curl -s -X POST http://127.0.0.1:8080/api/v1/auth/login \
  -H 'Content-Type: text/plain' \
  -d '{"email":"alice@example.test","password":"correct-horse-battery-staple"}'
# 415 unsupported_media_type
```

### 6. Authorization separation

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/api/v1/admin/users -H "Authorization: Bearer $ACCESS"
# 403 forbidden (normal user)

curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/api/v1/admin/audit
# 401 unauthorized (anonymous)
```

Admin behavior (users list without password hashes, task listing with `owner_id` filter, audit actions) is verified in `internal/httpapi/integration_test.go::TestAdminAuthorizationAndAudit` where an admin is seeded directly in the repository — there is deliberately no API to create admins.

### 7. Body limit

```bash
python3 -c 'print("{\"title\":\"big\",\"description\":\"" + "a"*1200000 + "\"}")' > /tmp/big.json
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8080/api/v1/tasks \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' --data-binary @/tmp/big.json
# 413 payload_too_large
```

### 8. Stored HTML payload returned safely as JSON

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/tasks \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d '{"title":"<script>alert(1)</script>","description":"x"}'
# Content-Type: application/json; charset=utf-8
# body contains "<script>alert(1)</script>" — not raw "<script>"
```

The value round-trips unchanged for API clients; encoding/json escapes HTML-significant characters by default. Clients displaying data in a browser must use `textContent`, not `innerHTML` (the API does not render HTML).

### 9–10. Refresh rotation, reuse detection, logout

```bash
REFRESH=$(printf '%s' "$TOKENS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["refresh_token"])')

ROTATED=$(curl -s -X POST http://127.0.0.1:8080/api/v1/auth/refresh \
  -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$REFRESH\"}")
NEW_REFRESH=$(printf '%s' "$ROTATED" | python3 -c 'import json,sys; print(json.load(sys.stdin)["refresh_token"])')

# replaying the old token → 401 and revokes the whole family
curl -s -o /dev/null -w 'old refresh -> %{http_code}\n' -X POST http://127.0.0.1:8080/api/v1/auth/refresh \
  -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$REFRESH\"}"
curl -s -o /dev/null -w 'new refresh -> %{http_code}\n' -X POST http://127.0.0.1:8080/api/v1/auth/refresh \
  -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$NEW_REFRESH\"}"
# old refresh -> 401
# new refresh -> 401 (family revoked after reuse detection)
```

Logout requires the access token and the refresh token; it checks that the refresh token belongs to the authenticated user and revokes the family. Refresh afterwards returns `401` (verified by script step 10 and `TestRefreshRotationReuseDetectionAndLogout`, including cross-user logout → `403`).

### 11. Brute-force protection

```bash
for i in 1 2 3 4 5 6; do
  curl -s -o /dev/null -w "attempt $i -> %{http_code}\n" -X POST http://127.0.0.1:8080/api/v1/auth/login \
    -H 'Content-Type: application/json' -H "X-Forwarded-For: 203.0.113.$i" \
    -d '{"email":"victim@example.test","password":"wrong-password"}'
done
# first 5 → 401, 6th → 429 (LOGIN_RATE_LIMIT_PER_MINUTE=5)
# X-Forwarded-For is ignored because TRUST_PROXY=false
```

When `TRUST_PROXY=true`, the key uses the first valid `X-Forwarded-For` IP (tested in `TestLoginRateLimitUsesForwardedForOnlyWhenTrustedProxy`); the proxy must overwrite inbound forwarding headers.

### 12. CORS denied by default

```bash
curl -sI -H 'Origin: https://evil.example' http://127.0.0.1:8080/healthz | grep -i access-control || echo "no CORS grant"
# no CORS grant
```

When `CORS_ALLOWED_ORIGINS=https://app.example.test` is configured, only that exact origin receives `Access-Control-Allow-Origin` + `Vary: Origin`; preflight `OPTIONS` returns `204` with explicit methods/headers (`TestSecurityHeadersRequestIDAndCORS`).

### 13. Log hygiene

```bash
grep -c 'http_request' server.log   # structured logs present
grep -E 'correct-horse|Bearerey' server.log || echo "no credentials in logs"
```

Logs contain method, path (no query), status, bytes, duration, remote IP and request ID only.

## Automated static evidence

With the repo's pinned toolchain (`go.mod` → `toolchain go1.27.5`):

```text
$ go vet ./...
(no output)

$ staticcheck ./...
(no output)

$ gosec -quiet ./...
(no output — 0 issues)

$ govulncheck ./...
No vulnerabilities found.
```

On Go 1.27.3 (local toolchain before pinning), `govulncheck` reported reachable standard-library advisories fixed in Go 1.27.5 (e.g. `GO-2026-7038` encoding/json memory consumption, `GO-2026-7052` reverse-proxy trailers). The pinned toolchain resolves them; CI uses Go 1.27.5.

## Test suite

```bash
$ go test -race ./...
ok  github.com/0xksadev/go-secure-api/internal/config
ok  github.com/0xksadev/go-secure-api/internal/httpapi
ok  github.com/0xksadev/go-secure-api/internal/security
ok  github.com/0xksadev/go-secure-api/internal/service
```
