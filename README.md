# go-secure-api

![Go](https://img.shields.io/badge/go-1.27.5-00ADD8?logo=go&logoColor=white)
![Tests](https://img.shields.io/badge/tests-race%20passing-brightgreen)
![gosec](https://img.shields.io/badge/gosec-0%20issues-brightgreen)
![govulncheck](https://img.shields.io/badge/govulncheck-0%20vulnerabilities-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)

A deliberately **security-focused reference backend in Go**: a small tasks API built with the standard library router and three dependencies, designed so that every security control is explicit, testable and reviewable. It ships with a full architecture document, STRIDE threat model, security-review playbook, PR checklist, OpenAPI contract and a scripted proof-of-concept suite.

> **Purpose:** a portfolio/reference implementation and security-review target for local use. Review [Known limitations](#known-limitations) before deploying anything similar in production.

## What is implemented

| Area | Control | Where | Verified by |
| --- | --- | --- | --- |
| Passwords | Argon2id hashing (OWASP baseline params), constant-time verify, parameter bounds | `internal/security/password.go` | `password_test.go` |
| Access tokens | HS256 JWT with pinned algorithm, issuer/audience/expiry/`nbf`/`iat`/`jti`, short TTL, secret ≥ 32 bytes | `internal/security/token.go` | `token_test.go`, `TestAccessTokenTamperingAndAlgNoneRejected` |
| Refresh tokens | Opaque 256-bit token, SHA-256 at rest, rotation on use, family reuse detection, logout revocation | `internal/service/auth.go` | `TestRefreshRotationReuseDetectionAndLogout` |
| Brute force | Global per-IP limiter + per-IP/account login limiter with `Retry-After`; spoofed `X-Forwarded-For` ignored unless `TRUST_PROXY=true` | `internal/httpapi/limiter.go` | `TestLoginRateLimit...`, `TestGlobalRateLimit` |
| Access control | Ownership checks returning `404` (no IDOR existence leak); admin role checked from DB record; admin routes separated | `internal/service/task.go`, `internal/httpapi/middleware.go` | `TestIDORProtectionAcrossUsers`, `TestAdminAuthorizationAndAudit` |
| Mass assignment | Explicit request DTOs + `DisallowUnknownFields` + single-object decode | `internal/httpapi/request.go` | `TestRegisterValidation...`, `TestTaskLifecycle...` |
| Input validation | Email/password policy (NIST-style length-first + blocklist), task field bounds, control-char rejection, pagination clamps | `internal/security/validate.go`, `internal/service/task.go` | `validate_test.go`, `task_test.go` |
| DoS limits | 1 MiB body cap (`MaxBytesReader`), request/read/write/idle timeouts, password length caps, pagination max 100 | `internal/httpapi/middleware.go`, `cmd/api/main.go` | `TestBodyLimitAndContentType`, `TestPaginationLimits` |
| Headers & transport | CSP, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`, HSTS when TLS trusted | `internal/httpapi/middleware.go` | `TestSecurityHeadersRequestIDAndCORS` |
| CORS | Disabled by default; exact-origin allowlist; wildcard rejected by config | `internal/httpapi/middleware.go`, `internal/config/config.go` | `TestSecurityHeadersRequestIDAndCORS`, `config_test.go` |
| Enumeration resistance | Registration always returns identical `202`; login returns one generic `401`; dummy hash equalises unknown-account timing | `internal/service/auth.go` | `TestRegisterLoginAndMe`, `TestLoginErrorsAreGeneric` |
| Output safety | JSON-only responses, HTML escaped by `encoding/json`, no password fields in DTOs, generic 500s | `internal/httpapi/response.go`, `handlers_*.go` | `TestStoredInputIsReturnedAsJSONEscaped` |
| Logging & audit | JSON request logs with request ID, path only (no query/Authorization/body); audit trail for auth events; admin-only audit endpoint | `internal/httpapi/middleware.go`, `service/auth.go` | `TestLoggingDoesNotLeakCredentials`, `TestAdminAuthorizationAndAudit` |
| Config | Validated env config; fail-fast on weak/missing `JWT_SECRET`, bad durations, wildcard CORS | `internal/config/config.go` | `config_test.go` |
| Operations | Graceful shutdown, `healthz`/`readyz`, hardened multi-stage Dockerfile + compose | `cmd/api/main.go`, `Dockerfile` | `go test -race ./...` |

## Quick start

```bash
# 1. Provide configuration (required: JWT_SECRET >= 32 bytes)
export JWT_SECRET="$(openssl rand -hex 32)"
export APP_ENV=development

# 2. Run the API
go run ./cmd/api
# {"level":"INFO","msg":"http server listening","addr":":8080","env":"development"}

# 3. Register (always 202 generic) and log in
curl -s -X POST http://127.0.0.1:8080/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.test","password":"correct-horse-battery-staple"}'

TOKENS=$(curl -s -X POST http://127.0.0.1:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.test","password":"correct-horse-battery-staple"}')
ACCESS=$(printf '%s' "$TOKENS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

# 4. Use the API
curl -s -X POST http://127.0.0.1:8080/api/v1/tasks \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d '{"title":"Review threat model","priority":4}'

curl -s http://127.0.0.1:8080/api/v1/tasks -H "Authorization: Bearer $ACCESS"
```

Run the complete security verification (49 automated checks against a local instance):

```bash
bash scripts/poc_security.sh
```

Run the automated review gate (build, vet, race + coverage, staticcheck, gosec, govulncheck):

```bash
bash scripts/security-review.sh
```

## API overview

Base path: `/api/v1`. Machine-readable contract: [`api/openapi.yaml`](api/openapi.yaml).

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/healthz`, `/readyz` | none | Liveness / readiness probes |
| `POST` | `/api/v1/auth/register` | none | Create account; always `202` generic response (no enumeration) |
| `POST` | `/api/v1/auth/login` | none | Rate-limited login returning access + refresh tokens |
| `POST` | `/api/v1/auth/refresh` | none (refresh token in body) | Rotate refresh token; reuse revokes the session family |
| `POST` | `/api/v1/auth/logout` | Bearer | Revoke the refresh-token family |
| `GET` | `/api/v1/me` | Bearer | Current user profile |
| `POST` | `/api/v1/tasks` | Bearer | Create task (`201` + `Location`) |
| `GET` | `/api/v1/tasks?limit=` | Bearer | List own tasks (default 20, max 100) |
| `GET` | `/api/v1/tasks/{id}` | Bearer | Get own task (`404` for other users' IDs) |
| `PATCH` | `/api/v1/tasks/{id}` | Bearer | Partial update (strict DTO, no ownership fields) |
| `DELETE` | `/api/v1/tasks/{id}` | Bearer | Delete own task (`204`) |
| `GET` | `/api/v1/admin/users` | Admin | List users (no password hashes) |
| `GET` | `/api/v1/admin/tasks?owner_id=` | Admin | List all tasks, optionally filtered |
| `GET` | `/api/v1/admin/audit` | Admin | Recent audit events, newest first |

Errors are always JSON: `{"error":"code","message":"human message","field":"optional","request_id":"..."}`.

## Project layout

```text
go-secure-api/
├── cmd/api/main.go              # composition root, HTTP server, graceful shutdown
├── internal/
│   ├── config/                  # env loading + validation (fail-fast)
│   ├── domain/                  # entities, sentinel errors, validation error
│   ├── security/                # Argon2id, JWT manager, validators
│   ├── repository/              # persistence interfaces
│   │   └── memory/              # concurrency-safe in-memory implementation
│   ├── service/                 # auth, tasks, admin use cases + authorization
│   └── httpapi/                 # router, middleware, handlers, DTOs
├── api/openapi.yaml             # OpenAPI 3.0.3 contract
├── scripts/
│   ├── poc_security.sh          # 49 end-to-end security checks
│   └── security-review.sh       # automated review gate
├── docs/
│   ├── ARCHITECTURE.md          # diagrams, flows, data model, SQL migration path
│   ├── THREAT_MODEL.md          # assets, boundaries, STRIDE, attack scenarios
│   ├── SECURITY_REVIEW.md       # review playbook, OWASP API Top 10 mapping, exercises
│   ├── SECURITY_CHECKLIST.md    # PR security review checklist
│   ├── SAMPLE_REVIEW_REPORT.md  # example review report deliverable
│   ├── REVIEW_REPORT_TEMPLATE.md
│   ├── POC.md                   # reproducible control-by-control proof of concept
│   ├── DEPLOYMENT.md            # hardening, secrets, scaling, incident response
│   └── adr/                     # architecture decision records
├── ci/ci.yml                    # GitHub Actions workflow template
├── Dockerfile                   # multi-stage, distroless, non-root
├── docker-compose.yml           # read-only, no-new-privileges, cap_drop ALL
├── Makefile
└── .env.example
```

## Security review toolkit

- **[ARCHITECTURE.md](docs/ARCHITECTURE.md)** — layer rules, C4-style diagrams, request/auth/refresh sequences, data model, SQL swap guidance.
- **[THREAT_MODEL.md](docs/THREAT_MODEL.md)** — assets, trust boundaries, STRIDE analysis, concrete attack scenarios and residual risks.
- **[SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md)** — the review playbook: automated gates, 60-minute manual walkthrough, OWASP API Top 10 (2023) mapping, vulnerable-vs-fixed exercises, how to add a new endpoint securely.
- **[SECURITY_CHECKLIST.md](docs/SECURITY_CHECKLIST.md)** — copy-paste PR checklist used by [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).
- **[POC.md](docs/POC.md)** — 49 reproducible checks mapping each control to commands, expected responses and tests.
- **[SAMPLE_REVIEW_REPORT.md](docs/SAMPLE_REVIEW_REPORT.md)** + **[REVIEW_REPORT_TEMPLATE.md](docs/REVIEW_REPORT_TEMPLATE.md)** — how findings are documented and triaged.

## Testing & tooling

```bash
go test ./...                  # unit + integration tests
go test -race ./...            # race detector
go test -coverpkg=./... -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1
go vet ./...                   # static checks
staticcheck ./...              # optional (installed separately)
gosec -quiet ./...             # optional security lint
govulncheck ./...              # optional vulnerability scan
bash scripts/poc_security.sh   # end-to-end security PoC
```

`go.mod` pins `toolchain go1.27.5` (the first patch that resolves the standard-library advisories `GO-2026-7038` / `GO-2026-7052` / etc. reported by `govulncheck` on Go 1.27.3).

## Production data store

The reference uses `internal/repository/memory`. Implementations of the interfaces in `internal/repository/repository.go` can be swapped for PostgreSQL without touching services or handlers. Guidance for transactions (refresh-token rotation), parameterised queries, constraints and indexes is in [ARCHITECTURE.md](docs/ARCHITECTURE.md#replacing-the-in-memory-repositories).

## Known limitations

These are deliberate scope boundaries and documented residual risks for review:

- **In-memory storage** — data resets on restart and is per-instance; not for multi-replica production.
- **Logout does not revoke issued access tokens** — they remain valid until expiry (≤ 15 minutes). Refresh tokens are revoked immediately. A `jti` denylist or session lookup is the upgrade path.
- **Rate limiters are per-process** — multi-instance deployments need a shared limiter (e.g. Redis).
- **No email verification / MFA / password reset** — registration is immediate with a generic `202`; production onboarding should add verification.
- **Admin provisioning is out-of-band** — no API can grant roles; seed admins via database migration/bootstrap. (Integration tests seed one directly through the repository.)
- **TLS terminates upstream** — the binary serves plain HTTP; enable `TRUST_PROXY` only behind a trusted proxy that sets `X-Forwarded-Proto` and strips client-supplied forwarding headers.
- **Argon2 memory cost** — 47 MiB per hash; size worker memory and login rate limits together.

## License

MIT — see [LICENSE](LICENSE). Security policy: [SECURITY.md](SECURITY.md).
