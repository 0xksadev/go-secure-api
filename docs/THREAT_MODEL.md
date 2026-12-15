# Threat model

Method: asset-centric STRIDE analysis over the request flows in `ARCHITECTURE.md`, with concrete attack scenarios mapped to controls and tests. Review this document whenever a new endpoint, claim, role, or data store is added.

## Scope and assumptions

**In scope:** the Go HTTP service in this repository, its authentication/authorization logic, input handling, token lifecycle, logging/audit, and configuration.

**Out of scope / external assumptions:**
- TLS termination and edge DDoS protection (assumed provided by a trusted reverse proxy/load balancer).
- Operating system, container runtime and database hardening (guidance in `DEPLOYMENT.md`).
- Client-side rendering security (the API returns JSON; clients must encode output contextually).
- Email delivery, MFA enrolment, password reset flows (not implemented).
- The in-memory repository is process-local and volatile; persistence is a documented swap point.

## Assets and data classification

| Asset | Classification | Location |
| --- | --- | --- |
| User credentials (Argon2id hashes) | Confidential / high integrity | `User.PasswordHash` (repository) |
| Password plaintext (transit) | Confidential | Request body during register/login; never logged or stored |
| Refresh tokens (hashed at rest) | Confidential / high integrity | `RefreshToken.TokenHash` |
| Access tokens (JWT) | Confidential (bearer) | Client-held; short-lived |
| JWT signing secret | Secret | Environment `JWT_SECRET` (≥ 32 bytes) |
| User tasks | Internal / per-user confidential | `Task` |
| Audit events | Internal / integrity-sensitive | `AuditEvent` |
| User roles | High integrity | `User.Role` |
| Service availability | Availability | All endpoints |
| Request IDs / logs | Operational | stdout JSON logs |

## Actors

| Actor | Capability | Trust |
| --- | --- | --- |
| Anonymous internet client | Can reach public endpoints (register, login, refresh?) | Untrusted |
| Authenticated user | Holds valid access/refresh tokens for own account | Untrusted input, authorized for own data |
| Admin | Valid token with admin role | Trusted for admin reads, still untrusted input |
| Malicious/compromised client | Can replay, tamper, fuzz, spoof headers | Untrusted |
| Operator / CI | Manages config, secrets, deploys, seeds admins | Trusted with least privilege |
| Reverse proxy | Terminates TLS, forwards client metadata | Trusted only when `TRUST_PROXY=true` |

## Trust boundaries

```mermaid
flowchart LR
    subgraph Internet["Untrusted network"]
        A["Anonymous"]
        U["Authenticated user"]
        X["Admin"]
        M["Attacker / malicious client"]
    end
    subgraph Edge["Trust boundary 1: edge"]
        P["TLS reverse proxy<br/>strips client forwarding headers"]
    end
    subgraph Service["Trust boundary 2: Go service"]
        MW["Middleware: limits, headers, CORS, rate limit, auth"]
        APP["Handlers → Services → repository interfaces"]
        SEC["Security primitives: Argon2id, JWT, validators"]
    end
    subgraph Data["Trust boundary 3: data"]
        DB[("Users, tasks, refresh tokens, audit")]
        ENV["Secrets env (JWT_SECRET)"]
    end
    A --> P
    U --> P
    X --> P
    M --> P
    P --> MW
    MW --> APP
    APP --> SEC
    APP --> DB
    APP --> ENV
```

- **Boundary 1 (edge):** clients control every header, body and path. Only the trusted proxy's `X-Forwarded-For`/`X-Forwarded-Proto` may be honored, and only when `TRUST_PROXY=true`.
- **Boundary 2 (service):** all input is untrusted until validated; authorization decisions happen here, not at the edge.
- **Boundary 3 (data/secrets):** least-privilege access; tokens hashed; passwords never reversible; secrets never logged.

## STRIDE analysis

### S — Spoofing identity

| Threat | Scenario | Controls | Evidence / residual |
| --- | --- | --- | --- |
| Credential stuffing / brute force | Attacker sprays common passwords across accounts | Per-IP global limiter + per-IP/account login limiter with `Retry-After`; Argon2id cost; generic `401`; password blocklist/strength policy | `TestLoginRateLimitPerAccountIgnoresSpoofedForwardedFor`, `TestLoginRateLimitUsesForwardedForOnlyWhenTrustedProxy`; residual: distributed attacks need edge rate limiting + MFA |
| Account enumeration (login) | Different responses/timing for unknown vs existing email | Identical `401` body; dummy Argon2 verification when email unknown; login audit only on known accounts | `TestLoginErrorsAreGeneric`, service `Login`; residual: timing differences not formally measured in CI |
| Account enumeration (register) | `409` on existing email reveals accounts | Register always returns identical `202` message; duplicate email performs dummy hash and does not overwrite; no audit event for duplicates | `TestRegisterLoginAndMe`; residual: registration timing can still differ slightly |
| JWT forgery (`alg=none`, wrong key) | Attacker crafts unsigned token or signs with guessed key | Pinned `HS256` via `WithValidMethods` + keyfunc check; secret length ≥ 32 bytes; signature verified | `token_test.go`, `TestAccessTokenTamperingAndAlgNoneRejected` |
| Token confusion / claim injection | Token with wrong issuer/audience, missing `exp`, tampered payload | Issuer, audience, expiry required, `iat`/`nbf`, leeway 30s, user reloaded from repository | `TestParseAccessTokenRejectsAlgNoneAndMissingClaims`, `TestIssueAndParseAccessToken` |
| Session hijack via refresh token theft | Stolen refresh token replayed after victim rotates | Rotation on every use; reuse of revoked token revokes whole family and audits `auth.refresh.reuse_detected` | `TestRefreshRotationReuseDetectionAndLogout`; residual: theft before first rotation is not detectable without device binding |
| Spoofed client IP | Attacker sends `X-Forwarded-For` to bypass rate limits | Forwarding headers ignored unless `TRUST_PROXY=true`; when trusted, only first valid IP is used | `TestLoginRateLimit...`; residual: proxy must overwrite inbound XFF |
| Logout misuse | Attacker logs out another user's session body with own access token | Logout checks `record.UserID == actorID` → `403` | `TestRefreshRotationReuseDetectionAndLogout` |

### T — Tampering with data

| Threat | Scenario | Controls | Evidence / residual |
| --- | --- | --- | --- |
| Mass assignment (privilege escalation) | Client sends `"role":"admin"` on register or `"owner_id":"victim"` on task create/patch | Explicit DTOs, `DisallowUnknownFields`, single JSON object, server sets role/owner | `TestRegisterValidationNormalizationAndMassAssignment`, `TestTaskLifecycleAndValidation` |
| IDOR / object tampering | User B modifies/reads user A's task by guessing ID | Ownership check in service; cross-user access returns `404` (no existence oracle) | `TestIDORProtectionAcrossUsers`, `docs/POC.md` PoC 4 |
| Token tampering | Modify JWT payload/signature | HMAC-SHA256 signature verification; any failure → `401` | `TestParseAccessTokenRejectsTamperingAndWrongKey` |
| Input corruption | Overlong fields, control characters, invalid enums/priorities | Rune-count bounds, control-char rejection, enum/priority validation | `task_test.go`, `TestTaskLifecycleAndValidation` |
| SQL injection | If swapped to SQL, query built from user input | Reference implementation has no SQL; swap guide mandates parameterised queries; tests/fixtures show Go SQLi rule in sibling repo | `ARCHITECTURE.md#replacing-the-in-memory-repositories`; residual depends on DB adapter review |
| Refresh token race | Two concurrent refreshes with same token both succeed | `refreshMu` serialises refresh/logout; DB guide requires transaction/row lock | Code inspection; residual for multi-instance DB adapter if transaction omitted |

### R — Repudiation

| Threat | Scenario | Controls | Evidence / residual |
| --- | --- | --- | --- |
| Missing accountability | User denies login/logout/register | Audit events for register, login success/failed, refresh, reuse detection, logout with actor ID, IP, UA, timestamp | `TestAdminAuthorizationAndAudit`; admin-only `/admin/audit` |
| Log tampering | Attacker alters audit entries | In-memory audit is read-only via API; production guidance: append-only DB role, external log shipping | `DEPLOYMENT.md`; residual: no tamper-evident hash chain |
| Request correlation | Hard to trace incident to request | `X-Request-ID` validated/generated, echoed in headers and error bodies, included in logs | `TestSecurityHeadersRequestIDAndCORS` |

### I — Information disclosure

| Threat | Scenario | Controls | Evidence / residual |
| --- | --- | --- | --- |
| Password hash exposure | API returns user entity incl. hash | Dedicated DTOs (`userResponse`, `taskResponse`, `auditResponse`); no repository entity serialized directly | `TestRegisterLoginAndMe`, `TestAdminAuthorizationAndAudit` |
| Token leakage in logs | Access/refresh tokens or passwords written to logs | Logger records method/path/status/duration/IP only; no query string, headers or bodies; tests assert secrets absent | `TestLoggingDoesNotLeakCredentials`, `poc_security.sh` step 13 |
| Sensitive response caching | Shared caches store API responses | `Cache-Control: no-store`, `Pragma: no-cache` on all responses | `TestSecurityHeadersRequestIDAndCORS` |
| Internal error details | Stack traces/SQL errors returned | `handleError` logs details server-side, returns generic `internal_error`; recovery middleware suppresses traces | Code inspection |
| Cross-origin data theft | Misconfigured CORS exposes API to any origin | CORS disabled by default; exact allowlist; wildcard rejected at config load; no reflection of arbitrary Origin | `TestSecurityHeadersRequestIDAndCORS`, `config_test.go` |
| Credential in URL/logs | Tokens passed in query strings | API accepts tokens only in `Authorization: Bearer` or refresh body; logs omit query strings | Middleware code |
| Version/tech disclosure | Error pages/headers reveal internals | No `Server` version header from app; JSON errors | `poc_security.sh` |
| Stored XSS via JSON | Malicious HTML stored then rendered insecurely by a client | JSON content type; Go `encoding/json` escapes `<`, `>`, `&` (`<script>`); no HTML responses | `TestStoredInputIsReturnedAsJSONEscaped`; residual: clients must still encode/avoid `innerHTML` |

### D — Denial of service

| Threat | Scenario | Controls | Evidence / residual |
| --- | --- | --- | --- |
| Oversized request body | 100 MB JSON body | `http.MaxBytesReader` (default 1 MiB) → `413` | `TestBodyLimitAndContentType` |
| Slowloris / slow clients | Slow headers or body tie up connections | `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, `MaxHeaderBytes` | `cmd/api/main.go` |
| Login brute force as CPU/memory DoS | Argon2 47 MiB per attempt | Login rate limiter (default 10/min per account/IP), global IP limiter, password length cap 128 runes / 512 bytes, dummy hash only when not rate limited | `TestLoginRateLimit...`; residual: distributed attack still costs CPU → edge rate limiting + worker sizing |
| Pagination abuse | `limit=100000000` | `NormalizeLimit` clamps to max 100, negative rejected | `TestPaginationLimits` |
| Rate limiter memory growth | Millions of spoofed IPs/accounts | Keyed limiter evicts idle entries; forwarded headers ignored unless trusted; account key is hash of email | `limiter.go` |
| Crash via malformed input | Invalid JSON, type confusion, unknown fields | Strict decoder returns `400`; panic recovery returns `500` without crashing process | `TestRegisterValidation...` |
| Refresh spam | Repeated refresh attempts | Rotation invalidates tokens on reuse; rate-limited globally per IP | Tests + architecture |

### E — Elevation of privilege

| Threat | Scenario | Controls | Evidence / residual |
| --- | --- | --- | --- |
| Broken function-level auth | Normal user calls `/api/v1/admin/*` | `requireAdmin` checks role from freshly loaded user record; route group explicitly wrapped | `TestAdminAuthorizationAndAudit` |
| Token role tampering | Client edits `role` claim — but cannot re-sign | Signature verification rejects; role claims ignored for authz anyway (DB record authoritative) | `token.go`, `requireAuth` |
| Disabled user retains access | Admin disables account | `Authenticate` rejects disabled users on every request; refresh also revokes family for disabled users | Code inspection; no admin mutate endpoint yet |
| Logout does not revoke access token | Stolen access token keeps working after logout | Accepted residual: 15-minute access TTL; upgrade path `jti` denylist/session check | Documented in README limitations |
| Admin bootstrap abuse | API used to create admin | No API path accepts role; admins seeded out-of-band | DTO + service inspection |

## Attack scenario walkthroughs

### Scenario A — Attacker tries to read another user's task
1. Attacker registers a normal account and logs in → obtains `user` access token.
2. Enumerates or guesses a victim task ID and calls `GET /api/v1/tasks/{id}`.
3. `requireAuth` resolves the attacker; `TaskService.getOwned` sees `task.OwnerID != actorID` and returns `ErrNotFound`.
4. Handler returns `404 {"error":"not_found"}` — identical to a nonexistent ID, so no existence oracle.
5. `PATCH` and `DELETE` take the same path; `GET /api/v1/tasks` filters by owner. Admin routes require the admin role.

### Scenario B — Stolen refresh token replay
1. Attacker obtains a refresh token and uses it before the victim.
2. Legitimate client later refreshes; the server sees a revoked token → revokes the entire `familyID`, writes audit `auth.refresh.reuse_detected`, returns `401`.
3. Attacker's rotated token (if any) is now revoked too; both parties must log in again. Short access-token TTL limits damage.

### Scenario C — Password spraying
1. Attacker sends wrong passwords for many accounts from one IP.
2. Global limiter caps total requests per IP; per-account limiter caps attempts against the same email (even when spoofing `X-Forwarded-For`, unless behind a trusted proxy).
3. Every response is the same generic `401` until `429` with `Retry-After`; no account-existence signal leaks.

### Scenario D — Request forgery / SSRF
1. The API accepts no URLs or outbound callbacks; there is no HTTP client making server-side requests.
2. Adding a feature that fetches URLs requires an allowlist, scheme/IP restrictions, redirect blocking and DNS-rebinding defenses — add a new threat-model entry before merging.

## Residual risk register

| Risk | Severity | Status / mitigation plan |
| --- | --- | --- |
| Access token valid up to 15 min after logout | Medium | Accepted for reference; reduce TTL or add `jti` denylist for high-assurance deployments |
| In-memory store loses data / not shared | High (if used in prod) | Reference only; implement SQL repositories per `ARCHITECTURE.md` |
| In-memory rate limits per instance | Medium | Use shared limiter (Redis) in multi-replica deployments |
| No MFA / email verification / password reset | Medium | Required before production use; design with same generic-response principles |
| Registration timing may still differ for existing emails | Low | Dummy hash equalisation implemented; add constant-time email verification flow for production |
| Admin audit log is in-memory and not tamper-evident | Medium | Ship logs externally; append-only DB role + retention policy |
| Edge proxy misconfiguration (`TRUST_PROXY` set without header sanitisation) | High | Only enable behind a proxy that overwrites `X-Forwarded-*`; default `false` |
