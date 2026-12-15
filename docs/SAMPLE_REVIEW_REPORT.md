# Security Review Report — sample deliverable

> Illustrative sample report based on a review of this repository. It demonstrates structure, evidence style and severity calibration; findings are accepted trade-offs documented in the codebase.

| Field | Value |
| --- | --- |
| Review ID | `SR-2026-001` |
| Target | `go-secure-api` (main branch) |
| Reviewer | Kevin Sahala |
| Date | 2026-12-15 |
| Review type | Code / pre-release |
| Commit range | initial release |

## 1. Scope

- **In scope:** `cmd/api`, `internal/config`, `internal/domain`, `internal/security`, `internal/repository`, `internal/service`, `internal/httpapi`, OpenAPI contract, configuration, container build.
- **Out of scope:** TLS termination/edge proxy configuration, operating system/runtime hardening, client-side rendering, database adapter (not present; in-memory reference only).

## 2. Methodology

- Automated: `go vet`, `go test -race -coverpkg=./... ./...`, `staticcheck ./...`, `gosec -quiet ./...`, `govulncheck ./...`, `bash scripts/poc_security.sh` (49 passed, 0 failed).
- Manual walkthrough following `docs/SECURITY_REVIEW.md`: config → middleware order → auth/tokens → authorization → input parsing → output/headers → logging/audit → concurrency.
- Negative testing: IDOR matrix (GET/PATCH/DELETE across users), mass assignment (`role`, `owner_id`), JWT tampering / `alg=none` / wrong key / missing `exp`, refresh reuse and family revocation, spoofed `X-Forwarded-For` rate-limit bypass, oversized body, wrong content type, stored HTML payload encoding.

## 3. Summary

| Severity | Count |
| --- | --- |
| Critical | 0 |
| High | 0 |
| Medium | 1 |
| Low | 2 |
| Info / Accepted | 0 |

**Overall assessment:** Approved with accepted residual risks. All implemented controls verified; no blocking findings for the reference scope. Findings below are documented trade-offs with recommended upgrade paths before production use.

## 4. Findings

### SR-2026-001 — Access tokens remain valid after logout until expiry

| Field | Value |
| --- | --- |
| Severity | Medium |
| Status | Accepted (documented residual risk) |
| Location | `internal/service/auth.go` (`Logout`), `internal/httpapi/middleware.go` (`requireAuth`) |
| CWE / OWASP | CWE-613 / API2:2023 |
| Confidence | High |

**Description**  
Logout revokes the refresh-token family, so no new access token can be obtained. However, an access token issued before logout remains accepted by `requireAuth` until its `exp` (default 15 minutes) because authentication is stateless and no `jti` denylist or session-state check is performed.

**Evidence**
```bash
# login → tokens A/R; logout with A/R → 204; refresh with R → 401 (PASS)
# GET /api/v1/me with A after logout → 200 until A expires
```
`poc_security.sh` step 10 verifies refresh revocation; `TestRefreshRotationReuseDetectionAndLogout` verifies refresh fails after logout.

**Impact**  
A stolen access token remains usable for at most the configured access-token TTL after the legitimate user logs out. Total exposure is bounded by `ACCESS_TOKEN_TTL` (15m default; config enforces it is shorter than refresh TTL).

**Remediation**  
For higher-assurance environments: add a `jti` denylist with TTL ≥ access TTL, or maintain a session table keyed by `sid` checked in `Authenticate`; alternatively reduce `ACCESS_TOKEN_TTL` to 5 minutes. Ensure logout revokes the session identifier as well.

**Owner / Due** — tracked in README "Known limitations"; implement before production if the threat model requires immediate access-token revocation.

### SR-2026-002 — Audit log and repositories are in-memory (volatile, per instance)

| Field | Value |
| --- | --- |
| Severity | Low (Medium if deployed as-is) |
| Status | Accepted (reference-only scope) |
| Location | `internal/repository/memory/memory.go` |
| CWE / OWASP | CWE-778 / API9:2023 |
| Confidence | High |

**Description**  
Users, tasks, refresh tokens and audit events are stored in process memory. Restarting the service clears audit history and logs users out; multiple replicas do not share state.

**Evidence**  
`memory.go` uses maps guarded by `sync.RWMutex`; `cmd/api/main.go` wires `memory.New()`. `ARCHITECTURE.md` documents the SQL swap path including transaction requirements for refresh rotation.

**Impact**  
Not suitable for production; auditability is lost on restart. In-memory rate limiters are also per-instance.

**Remediation**  
Implement the repository interfaces with PostgreSQL (parameterised queries; refresh rotation in a transaction with row lock; unique constraints on email/token hash; append-only audit role) and use a shared limiter (e.g., Redis) for multi-replica deployments.

### SR-2026-003 — Registration timing can reveal minor side-channel information

| Field | Value |
| --- | --- |
| Severity | Low |
| Status | Accepted |
| Location | `internal/service/auth.go` (`Register`) |
| CWE / OWASP | CWE-208 / API2:2023 |
| Confidence | Medium |

**Description**  
New registrations perform one Argon2id hash (47 MiB) and one dummy verification on conflict, but the two paths do not execute identical work. Timing differences may be measurable; response status and body are identical (`202`).

**Evidence**  
`Register` calls `HashPassword` then on `ErrConflict` calls `VerifyPassword(password, dummyHash)`; `TestRegisterLoginAndMe` asserts indistinguishable status/body and no overwrite.

**Remediation**  
For production onboarding, return `202` and defer account creation to an email-verified flow so timing and state changes are uniform; add response-time monitoring in tests if timing attacks are in scope.

## 5. Controls verified

| Control | Result | Evidence |
| --- | --- | --- |
| Password hashing (Argon2id, bounded params, constant time) | Pass | `password_test.go`; `gosec` 0 issues |
| JWT validation (alg pinning, iss/aud/exp/nbf, user reload, tamper rejection) | Pass | `token_test.go`, `TestAccessTokenTamperingAndAlgNoneRejected` |
| Refresh rotation, reuse detection, family revocation, logout | Pass | `TestRefreshRotationReuseDetectionAndLogout`, PoC §9–10 |
| IDOR / object-level authorization (404 on cross-user access) | Pass | `TestIDORProtectionAcrossUsers`, PoC §4 |
| Mass assignment & strict JSON decoding | Pass | `TestRegisterValidationNormalizationAndMassAssignment`, `TestTaskLifecycleAndValidation` |
| Role authorization (admin endpoints, DB-derived role) | Pass | `TestAdminAuthorizationAndAudit`, PoC §6 |
| Rate limiting (global + per-account, XFF spoof resistance) | Pass | `TestLoginRateLimit...`, `TestGlobalRateLimit`, PoC §11 |
| Resource limits (body cap, pagination clamp, server timeouts) | Pass | `TestBodyLimitAndContentType`, `TestPaginationLimits` |
| Security headers, CORS default-deny, request ID | Pass | `TestSecurityHeadersRequestIDAndCORS`, PoC §1, §12 |
| Output safety (JSON escaping, no hash leak, generic 500) | Pass | `TestStoredInputIsReturnedAsJSONEscaped`, `TestAdminAuthorizationAndAudit` |
| Log hygiene & audit trail | Pass | `TestLoggingDoesNotLeakCredentials`, `TestAdminAuthorizationAndAudit`, PoC §13 |
| Config validation & secret handling | Pass | `config_test.go` |
| Dependency/supply chain | Pass | `govulncheck` clean on Go 1.27.5; `go.sum` pinned |

## 6. Residual risks & accepted trade-offs

| Risk | Severity | Rationale / mitigation | Owner |
| --- | --- | --- | --- |
| Access token valid ≤ 15m after logout | Medium | Short TTL; refresh revoked immediately; `jti` denylist upgrade path documented | Engineering |
| In-memory storage and rate limiters | Medium (production) | Reference scope; SQL/Redis migration documented | Engineering |
| No MFA / email verification / password reset | Medium | Out of scope for reference; required before production | Product/Engineering |
| Admin provisioning out-of-band | Low | No role-grant API; seed via migration | Operations |
| Audit log not tamper-evident | Medium | Ship logs to append-only external store | Operations |

## 7. Sign-off

| Role | Name | Decision | Date |
| --- | --- | --- | --- |
| Reviewer | Kevin Sahala | Approved with accepted residual risks | 2026-12-15 |
| Engineering owner | — | Pending | — |
