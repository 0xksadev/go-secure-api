# Security review playbook

This document is the operational guide for reviewing `go-secure-api` (or an API derived from it). It defines **what to check, where to look, how to prove it, and how to report it**. Pair it with [THREAT_MODEL.md](THREAT_MODEL.md), the PR checklist in [SECURITY_CHECKLIST.md](SECURITY_CHECKLIST.md), and the reproducible checks in [POC.md](POC.md).

## 1. Review mindset and ground rules

- Treat every client-controlled value as untrusted until it passes validation or is only echoed inside a typed response.
- Authorization belongs in the service layer with server-derived actor identity — never trust IDs/roles from the request body.
- Prefer denying by default (CORS off, no wildcard origins, generic error bodies, strict JSON decoding).
- A finding is only real when you can show a concrete request → response or a test that demonstrates the behavior.
- Separate **defects** from **accepted residual risks** (listed at the end of this document); both belong in the report, with rationale.

## 2. Automated gates (run first)

```bash
bash scripts/security-review.sh
```

| Gate | Command | What it proves |
| --- | --- | --- |
| Build | `go build ./...` | Code compiles with the pinned toolchain |
| Vet | `go vet ./...` | Standard static checks |
| Tests + race | `go test -race -coverpkg=./... ./...` | Unit + integration tests including security-negative cases; no data races |
| Coverage | `go tool cover -func=coverage.out` | Coverage across packages including handler→service→repository flows |
| Staticcheck | `staticcheck ./...` | Unused code, suspicious constructs |
| gosec | `gosec -quiet ./...` | Security lint (expected: 0 issues) |
| govulncheck | `govulncheck ./...` | Reachable known vulnerabilities (expected: none with Go 1.27.5) |
| Security PoC | `bash scripts/poc_security.sh` | 49 end-to-end HTTP assertions against a live instance |

CI template: [`ci/ci.yml`](../ci/ci.yml). Toolchain pin: `go.mod` → `toolchain go1.27.5` (first patch fixing stdlib advisories `GO-2026-7038`, `GO-2026-7052` and related items reported on Go 1.27.3).

## 3. Manual walkthrough (60 minutes)

Review in this order — each step lists the question to answer and the files to open.

### Step 1 — Composition & config (5 min)
Files: `cmd/api/main.go`, `internal/config/config.go`, `.env.example`, `Dockerfile`, `docker-compose.yml`.

- Is `JWT_SECRET` mandatory, ≥ 32 bytes, whitespace-trimmed? Are there any default secrets? (Expected: fail fast, no default.)
- Are token TTLs validated (`access < refresh`, positive)? Rate limits positive? Max body bounded?
- Is `TRUST_PROXY` false by default? Is wildcard CORS rejected and origins required to be `http(s)://`?
- Are HTTP server timeouts set (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, `MaxHeaderBytes`)?
- Does `main` avoid logging secrets and exit cleanly on server error?
- Container: multi-stage build, `CGO_ENABLED=0`, distroless non-root, `read_only`, `cap_drop: ALL`, `no-new-privileges`, port bound to loopback in compose?

### Step 2 — Routing & middleware order (10 min)
Files: `internal/httpapi/server.go`, `internal/httpapi/middleware.go`.

- Trace middleware order: request ID → logging → recovery → security headers → CORS → global rate limit → body limit. Is every response (including 401/403/429/500) covered by security headers and request ID? (Headers middleware wraps the rest.)
- Which routes are public vs authenticated vs admin? Verify each protected route is wrapped with `requireAuth`; admin routes also `requireAdmin`.
- Is `requireAuth` applied **before** `requireJSON` on protected routes so unauthenticated callers get `401`?
- Is `X-Request-ID` validated and bounded before echoing? Are generated IDs unpredictable enough (96-bit hex)?
- Does logging omit query strings, `Authorization`, bodies and credentials? Is client IP derived safely (`TRUST_PROXY` gate)?
- Panic recovery: logged server-side, generic 500 to client, no double-write if response started?
- CORS: no-op by default, exact-origin allowlist, no origin reflection, `Vary: Origin`, explicit preflight methods/headers?
- Rate limit: per-IP global + per-(IP,email-hash) login; `Retry-After` set; memory bounded via sweep? Is spoofed `X-Forwarded-For` ignored when `TRUST_PROXY=false`?
- Body limit: `http.MaxBytesReader` applied to every request; `*http.MaxBytesError` mapped to `413`?

### Step 3 — Authentication & tokens (15 min)
Files: `internal/security/password.go`, `token.go`, `validate.go`, `internal/service/auth.go`, `internal/httpapi/handlers_auth.go`.

**Passwords**
- Algorithm Argon2id with salt ≥ 16 bytes, key 32 bytes, parameters within sane bounds (`m=48128,t=1,p=1`)? Does verification parse and bounds-check stored params (no memory bomb from corrupted hash)?
- Constant-time comparison (`subtle.ConstantTimeCompare`)? Unique salt per hash?
- Password policy: length-first (12–128 runes), control chars rejected, common-password blocklist, email/local-part equality rejected; no arbitrary composition rules? Blocklist production plan documented?
- Are passwords ever logged, returned, or stored outside `PasswordHash`?

**Access tokens**
- Parser pins `HS256` (`WithValidMethods` + explicit alg check) → rejects `alg=none` and algorithm confusion?
- `iss`, `aud`, required `exp`, `iat`, `nbf`, leeway bounded? Are `sub`/`sid`/`jti` non-empty?
- Is the signing secret copied at construction and never logged?
- Is the user reloaded from the repository on each request (`Authenticate`) and rejected if missing/disabled?

**Refresh tokens**
- Opaque 256-bit random, stored only as SHA-256 hash? Never logged/returned except once to the client?
- Rotation on every use: old record revoked, new record created in the same family, access token bound to family ID (`sid`)?
- Reuse of a revoked token revokes the whole family and writes `auth.refresh.reuse_detected` audit event?
- Is rotation atomic? In-memory: `refreshMu`; DB: transaction/row-lock requirement documented?
- Expired tokens rejected and revoked? Disabled/missing users rejected and family revoked?
- Logout requires auth, verifies token belongs to actor (`403` otherwise), revokes family, idempotent for unknown tokens?

**Responses & enumeration**
- Registration: identical `202` for new/duplicate; duplicate does not overwrite password; validation errors still `400` with field only?
- Login: identical `401` body for unknown email / wrong password / disabled account; dummy hash verification on unknown email?
- Token responses contain no hash or internal IDs beyond public fields?

### Step 4 — Authorization & object-level access (10 min)
Files: `internal/service/task.go`, `handlers_tasks.go`, `handlers_admin.go`, `middleware.go`.

- Ownership: `getOwned` loads by ID then compares `OwnerID`; cross-user access returns `ErrNotFound` (404) for GET/PATCH/DELETE — not 403. Same for nonexistent ID.
- List endpoints filter by actor ID; admin list optionally filters by `owner_id` (validated length).
- Role checks: `requireAdmin` reads `Principal.User.IsAdmin()` from the user record loaded from the repository, not the JWT `role` claim.
- Mass assignment: do request DTOs contain only client-settable fields? Is `DisallowUnknownFields` on and are trailing objects rejected? Can a client set `role`, `owner_id`, `id`, `disabled`, `created_at`? Expected: rejected with 400 because fields are unknown to the DTO.
- Are responses DTOs that exclude `PasswordHash` and other internals? Check admin user list and `/me`.
- Is there any API path that can change a role or create an admin? Expected: no.

### Step 5 — Input validation & parsing (5 min)
Files: `internal/httpapi/request.go`, `internal/security/validate.go`, `internal/service/task.go`.

- Exactly one JSON object decoded; unknown fields rejected; trailing data rejected; body size capped.
- Content-Type strictly `application/json` (charset param allowed) → `415` otherwise.
- Email: normalized lowercase, ≤ 254 chars, local ≤ 64, valid labels, no consecutive dots; validated before use.
- Password bounds (12–128 runes, ≤ 512 bytes) before hashing.
- Task fields: title trimmed 1–120 runes, no control chars/newlines; description ≤ 2000 runes with limited whitespace; status enum; priority 1–5.
- Pagination: `limit` parsed as int, negative rejected, default 20, clamped to 100.
- Errors are `ValidationError{Field, Message}` with static safe messages — no user input reflected in error messages.

### Step 6 — Output & transport security (5 min)
Files: `internal/httpapi/response.go`, `middleware.go`, `report`/OpenAPI docs.

- All responses are JSON with UTF-8 content type; no HTML rendering; `encoding/json` escapes `<`, `>`, `&` (defense in depth for stored HTML payloads).
- 204 responses have no body; error envelope includes `request_id`; 401 includes `WWW-Authenticate: Bearer`.
- Security headers: CSP `default-src 'none'; frame-ancestors 'none'; ...`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store`, COOP/CORP; HSTS only when TLS/trusted proxy.
- Unexpected errors: generic `500 internal_error`, logged with request ID only.

### Step 7 — Logging, audit & privacy (5 min)
Files: `middleware.go`, `service/auth.go`, `handlers_admin.go`.

- Request logs contain method, path (no query), status, bytes, duration, remote IP, request ID — no headers/bodies/tokens.
- Audit events written for register, login success/failure, refresh, refresh reuse detection, logout; metadata contains no secrets or PII (IP + truncated UA only).
- Audit endpoint admin-only; audit fields are DTO-mapped; newest-first ordering? (Repository returns newest-first.)
- Log injection: values are emitted via structured `slog` JSON, not string concatenation, so newlines/UAs are escaped.

### Step 8 — Concurrency, limits & robustness (5 min)
Files: `limiter.go`, `repository/memory/memory.go`, `service/auth.go`.

- Memory repository uses `sync.RWMutex` around all map access; copies returned (audit metadata deep-copied).
- Rate limiter locked; sweep bounds memory; refresh mutex prevents double-redeem race.
- No goroutine leaks, unbounded slices (audit capped at 5000 in memory), or unbounded body reads.
- Graceful shutdown: signal context, timeout, drains connections.

## 4. OWASP API Security Top 10 (2023) mapping

| Risk | How this codebase addresses it | Where | Verification |
| --- | --- | --- | --- |
| **API1: Broken Object Level Authorization** | Ownership check in service; cross-user returns `404`; list filters by actor; admin filter explicit | `service/task.go:getOwned`, `handlers_tasks.go` | `TestIDORProtectionAcrossUsers`, PoC §4 |
| **API2: Broken Authentication** | Argon2id, pinned HS256 JWT validation (alg/iss/aud/exp), rotating opaque refresh tokens with reuse detection, generic errors, login rate limit, no enum | `security/*`, `service/auth.go`, `httpapi/middleware.go` | `token_test.go`, `TestRefreshRotation...`, `TestLoginErrorsAreGeneric`, PoC §2–3, §9–11 |
| **API3: Broken Object Property Level Authorization** | Explicit DTOs; unknown fields rejected; no sensitive fields in responses; mass assignment blocked | `handlers_*.go`, `request.go` | `TestRegisterValidation...`, `TestAdminAuthorizationAndAudit`, PoC §5 |
| **API4: Unrestricted Resource Consumption** | Body cap 1 MiB, pagination clamp 100, server timeouts, rate limiters, password length caps, Argon2 memory bounded and rate-limited | `middleware.go`, `server.go`, `main.go`, `task.go`, `password.go` | `TestBodyLimitAndContentType`, `TestPaginationLimits`, `TestGlobalRateLimit` |
| **API5: Broken Function Level Authorization** | Admin routes guarded by `requireAdmin` from DB role; public vs protected routes explicit | `server.go`, `middleware.go` | `TestAdminAuthorizationAndAudit`, PoC §6 |
| **API6: Unrestricted Access to Sensitive Business Flows** | Per-(IP,account) login limiter + global IP limiter; refresh reuse detection revokes family | `limiter.go`, `service/auth.go` | `TestLoginRateLimit...`, PoC §9, §11 |
| **API7: Server Side Request Forgery** | API performs no outbound requests and accepts no URLs | whole codebase | Code review; new-feature rule in threat model |
| **API8: Security Misconfiguration** | Fail-fast config (secret length, TTLs, CORS wildcard, sizes); security headers; CORS off by default; no debug endpoint; generic errors | `config.go`, `middleware.go`, `response.go` | `config_test.go`, `TestSecurityHeadersRequestIDAndCORS` |
| **API9: Improper Inventory Management** | Single versioned prefix `/api/v1`, OpenAPI contract, only documented routes, health endpoints scoped | `server.go`, `api/openapi.yaml` | Route table review |
| **API10: Unsafe Consumption of APIs** | No third-party API consumption; dependencies pinned (`go.mod`/`go.sum`), `govulncheck` in CI | `go.mod`, CI template | `govulncheck ./...` clean on Go 1.27.5 |

## 5. Review exercises: spot the flaw

Use these pairs to train reviewers or validate that a change keeps the invariants.

### Exercise 1 — Object-level authorization

**Vulnerable**
```go
func (s *TaskService) GetForOwner(ctx context.Context, ownerID, taskID string) (domain.Task, error) {
    return s.tasks.GetByID(ctx, taskID) // ignores ownerID → IDOR
}
```
**Fixed (this repo)**
```go
task, err := s.tasks.GetByID(ctx, taskID)
if err != nil { return domain.Task{}, err }
if task.OwnerID != ownerID { return domain.Task{}, domain.ErrNotFound }
return task, nil
```
Review question: does every read/update/delete path for a user-owned object call a helper that enforces ownership, and does the failure map to `404`?

### Exercise 2 — Mass assignment

**Vulnerable**
```go
var user domain.User
json.NewDecoder(r.Body).Decode(&user) // client can set Role, ID, Disabled
s.users.Create(ctx, user)
```
**Fixed (this repo)**: dedicated `registerRequest{Email, Password}` decoded with `DisallowUnknownFields`; server sets `Role = RoleUser`, random ID, timestamps. Review question: is every server-controlled field absent from request DTOs?

### Exercise 3 — JWT verification

**Vulnerable**
```go
token, _ := jwt.Parse(raw, func(t *jwt.Token) (any, error) { return secret, nil }) // no alg restriction, ignores err
```
**Fixed (this repo)**: `jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}), jwt.WithIssuer(...), jwt.WithAudience(...), jwt.WithExpirationRequired(), ...)`; keyfunc re-checks method; parse errors → `401`; user reloaded from DB. Review question: is the signing algorithm pinned, is `exp` mandatory, and is the checked token the one returned as valid?

### Exercise 4 — SQL injection (when swapping to SQL)

**Vulnerable**
```go
query := fmt.Sprintf("SELECT * FROM users WHERE email = '%s'", email)
row := db.QueryRowContext(ctx, query)
```
**Fixed**
```go
row := db.QueryRowContext(ctx, `SELECT id, email, password_hash, role, disabled, created_at
    FROM users WHERE email = $1`, email)
```
Review question: any SQL string constructed with formatting/concatenation? Search for `Sprintf`, `+` next to `Query`/`Exec`. A Go SAST rule for this pattern lives in the sibling [`sast-lens`](https://github.com/0xksadev/sast-lens) ruleset (`SL-GO-002`).

### Exercise 5 — Refresh token replay

**Vulnerable**: store refresh token plaintext, never rotate, accept forever.
**Fixed (this repo)**: hash at rest, revoke on use, rotate within family, reuse → revoke family + audit. Review question: can the same refresh token be redeemed twice sequentially or concurrently? Is the storage comparison based on hash? Is the old record revoked before issuing a replacement?

### Exercise 6 — Error and log leaks

**Vulnerable**: `http.Error(w, err.Error(), 500)`, logging `r.Header` or full body.
**Fixed**: `handleError` logs error with request ID and returns static `internal_error`; logging middleware records path/method/status/duration/IP only. Review question: search all `writeError`/log calls for `err.Error()` in response bodies or user input in logs.

## 6. Adding or changing an endpoint: review checklist

1. **Contract** — DTOs explicit, documented in `api/openapi.yaml`; no server-managed fields in request.
2. **Route protection** — public/auth/admin explicit; `requireAuth` before `requireJSON` on protected mutations.
3. **Validation** — strict decode + service-level field validation with `ValidationError`; bounds on lengths/counts.
4. **Authorization** — actor ID from `Principal`; ownership check in service; admin checked via role; object mismatch → `404`.
5. **Output** — DTO excludes secrets/internal fields; JSON only; no HTML rendering.
6. **Resource limits** — body cap applies globally; pagination clamp; applicable rate limiter.
7. **Audit/logs** — security-relevant action audited without secrets/PII; logs contain path only.
8. **Tests** — happy path, validation boundaries, `401` unauthenticated, `403` wrong role, `404` cross-user, mass-assignment/unknown-field rejection, rate/size behavior where applicable.
9. **Threat model** — update `THREAT_MODEL.md` for new data flows/trust boundaries.
10. **Evidence** — attach `bash scripts/security-review.sh` and relevant PoC output to the PR.

## 7. Severity rubric and reporting

Use the template in [REVIEW_REPORT_TEMPLATE.md](REVIEW_REPORT_TEMPLATE.md); an example deliverable is in [SAMPLE_REVIEW_REPORT.md](SAMPLE_REVIEW_REPORT.md).

| Severity | Criteria | Examples in this domain |
| --- | --- | --- |
| Critical | Unauthenticated compromise of accounts/data, RCE, auth bypass | JWT alg confusion accepted, SQLi dumping users, IDOR exposing all tasks to any user |
| High | Privilege escalation, account takeover with preconditions, sensitive data exposure | Admin route missing role check, refresh reuse not detected, secrets logged |
| Medium | Limited-impact authz/info flaws, DoS with moderate effort, misconfigurations | Missing login rate limit, permissive CORS with credentials, missing security headers on HTML |
| Low | Hardening gaps, low-impact info leak, defense-in-depth | Missing `Permissions-Policy`, verbose server header, verbose validation messages |
| Info / Accepted | Documented trade-offs and residual risks | Access token valid until 15m expiry after logout; in-memory store |

Each finding must include: ID, title, severity, CWE/OWASP reference, location (file:line), description, reproducible request/response or test, impact, remediation, status/owner.

## 8. Evidence commands cheat-sheet

```bash
# specific security tests
go test -race -run 'TestIDORProtectionAcrossUsers|TestAccessTokenTamperingAndAlgNoneRejected' ./internal/httpapi/...
go test -race -run 'TestRefreshRotationReuseDetectionAndLogout|TestLoginRateLimit' ./internal/httpapi/...
go test -race ./internal/security/... ./internal/service/... ./internal/config/...

# full end-to-end PoC (49 assertions)
bash scripts/poc_security.sh

# static analysis / vulnerability scanning
go vet ./...
staticcheck ./...
gosec -quiet ./...
govulncheck ./...
```

## 9. Accepted residual risks (tracked)

1. Access tokens remain valid until expiry (≤ 15 min) after logout — refresh family is revoked immediately. Upgrade: `jti` denylist or session table check.
2. In-memory repositories and rate limiters are process-local and volatile — replace before production / multi-replica.
3. No MFA, email verification, or password reset — production onboarding requirements.
4. Admin accounts are provisioned out-of-band; no role mutation API exists.
5. Registration timing may still leak minor information despite dummy-hash equalisation.
6. Audit log is in-memory and not tamper-evident — ship to append-only external storage.

Re-review when any of these change: token format/claims, cookie usage, CORS config, repository implementation, middleware order, or a new outbound HTTP call.
