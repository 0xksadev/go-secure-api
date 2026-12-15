# Architecture

`go-secure-api` is a layered HTTP service with a strict dependency direction: transport → services → repository interfaces/domain, with security primitives isolated in `internal/security`. It intentionally uses the Go standard library router (`net/http.ServeMux` method patterns, Go 1.22+) plus three small dependencies: `golang-jwt/jwt/v5`, `golang.org/x/crypto` (Argon2) and `golang.org/x/time` (token bucket).

## Goals & non-goals

**Goals**
- Demonstrate secure-by-default patterns in a small, fully readable codebase.
- Make every security control traceable to code, tests and documentation for security review.
- Keep handlers thin, put authorization decisions in services, and keep domain types free of transport/storage concerns.

**Non-goals**
- Production-grade persistence (in-memory repository is the reference; SQL migration path documented below).
- OAuth2/OIDC provider, MFA, email delivery, password reset.
- Multi-region/distributed rate limiting.

## System context

```mermaid
flowchart LR
    Client["API client / web SPA"] -->|"HTTPS (terminated at reverse proxy)"| Proxy["Reverse proxy / load balancer<br/>TLS, request limits"]
    Proxy -->|"HTTP + X-Forwarded-* (trusted only)"| API["go-secure-api<br/>stateless HTTP service"]
    API --> Store[("Repository layer<br/>in-memory reference / PostgreSQL")]
    Ops["Operator / CI"] -->|"healthz, readyz, logs, audit API"| API
```

## Containers / components

```mermaid
flowchart TD
    subgraph Transport["internal/httpapi (transport)"]
        MW["Middleware chain<br/>RequestID → Log → Recover → SecurityHeaders → CORS → RateLimit → BodyLimit"]
        MW --> Mux["ServeMux routes"]
        Mux --> HA["handlers_auth.go"]
        Mux --> HT["handlers_tasks.go"]
        Mux --> HAD["handlers_admin.go"]
        HA --> Req["request.go<br/>strict decode"]
        HT --> Req
        HAD --> Req
        Resp["response.go<br/>JSON + error mapping"] --- HA
        Resp --- HT
        Resp --- HAD
    end
    HA --> AS["service.AuthService"]
    HT --> TS["service.TaskService"]
    HAD --> ADS["service.AdminService"]
    AS --> SEC["internal/security<br/>Argon2id, JWT, validators"]
    AS --> RI["repository interfaces"]
    TS --> RI
    ADS --> RI
    RI --> MEM["repository/memory"]
    RI -. "swap for production" .-> SQL[("PostgreSQL implementation")]
    AS --> DOM["internal/domain"]
    TS --> DOM
    ADS --> DOM
    SEC --> DOM
```

**Dependency rule**
- `domain` imports only the standard library.
- `security` depends on `domain` (for `ValidationError`, sentinel errors).
- `service` depends on `repository` interfaces, `security`, `domain`.
- `httpapi` depends on `service`, `security` (claims/principal), `domain`, `config`.
- `repository/memory` depends on `domain` and implements the interfaces.
- `cmd/api` is the only composition root, wiring concrete repositories into services and the server.

## Request lifecycle

```mermaid
sequenceDiagram
    participant C as Client
    participant MW as Middleware chain
    participant H as Handler
    participant S as Service
    participant R as Repository

    C->>MW: HTTP request
    MW->>MW: RequestID (validate/generate X-Request-ID)
    MW->>MW: Logging wrapper (status, bytes, duration)
    MW->>MW: Panic recovery
    MW->>MW: Security headers (+ HSTS if TLS/trusted proxy)
    MW->>MW: CORS (allowlist, preflight)
    MW->>MW: Global per-IP rate limit (429 + Retry-After)
    MW->>MW: Body cap (http.MaxBytesReader)
    MW->>H: route match (method + path)
    H->>H: requireAuth (Bearer → JWT parse → load user)
    H->>H: requireAdmin (role from DB record)
    H->>H: requireJSON (Content-Type: application/json)
    H->>H: decodeJSON (DisallowUnknownFields, single object)
    H->>S: call use case with actor + validated DTO
    S->>S: validate business rules + authorization (ownership/role)
    S->>R: repository call
    R-->>S: entity / error
    S-->>H: result / domain error
    H->>H: map to JSON response or safe error envelope
    H-->>MW: response
    MW-->>C: status + headers + JSON body + request ID
```

Middleware order is defined once in `internal/httpapi/server.go`:

1. `requestIDMiddleware` — accepts `X-Request-ID` only if it matches `[A-Za-z0-9._-]{1,64}`, otherwise generates one; echoes it in the response and stores it in context for error bodies and logs.
2. `loggingMiddleware` — wraps `ResponseWriter` to capture status/bytes; logs method, **path only** (never query string), status, duration, client IP, request ID. Never logs `Authorization`, bodies or tokens.
3. `recoverMiddleware` — converts panics into logged 500s without stack traces in responses; avoids double-writing if the header was already sent.
4. `securityHeadersMiddleware` — sets `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, restrictive `Content-Security-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Cache-Control: no-store`, `Pragma: no-cache`; adds HSTS only for direct TLS or trusted `X-Forwarded-Proto: https`.
5. `corsMiddleware` — no-op unless `CORS_ALLOWED_ORIGINS` is set (wildcard rejected at config load); exact-origin matching, `Vary: Origin`, explicit preflight allowlists.
6. `rateLimitMiddleware` — global per-IP token bucket; `429` JSON + `Retry-After`.
7. `bodyLimitMiddleware` — wraps every request body in `http.MaxBytesReader` (`MAX_BODY_BYTES`, default 1 MiB).

Route middleware order (per route, outermost first):
- Public auth routes: `requireJSON`.
- Protected routes: `requireAuth` then `requireJSON` (so unauthenticated callers always receive `401` regardless of content type).
- Admin routes: `requireAuth` → `requireAdmin`.

## Authentication design

```mermaid
sequenceDiagram
    participant C as Client
    participant API as Auth handler
    participant AS as AuthService
    participant R as Repositories

    Note over C,API: Login
    C->>API: POST /auth/login {email, password}
    API->>API: per-IP+email rate limit (429 + Retry-After)
    API->>AS: Login(email, password, ip, ua)
    AS->>R: GetByEmail(normalized email)
    alt unknown email
        AS->>AS: VerifyPassword(password, dummyHash) — timing equalisation
        AS-->>API: ErrInvalidCredentials
    else known email
        AS->>AS: Argon2id verify (constant time)
        AS->>R: Create refresh token record (hash, familyID)
        AS->>AS: Issue HS256 JWT (15m) bound to familyID
        AS->>R: Append audit auth.login.success
        AS-->>API: Access + Refresh tokens
    end

    Note over C,API: Refresh rotation and reuse detection
    C->>API: POST /auth/refresh {refresh_token}
    API->>AS: Refresh(raw, ip, ua)
    AS->>R: GetByHash(SHA-256(raw))
    alt token already revoked
        AS->>R: RevokeFamily(familyID)
        AS->>R: Append audit auth.refresh.reuse_detected
        AS-->>API: ErrTokenReuse → 401
    else valid and unexpired
        AS->>R: Revoke old token record
        AS->>R: Create new token record (same familyID)
        AS->>AS: Issue new access token for same familyID
        AS-->>API: New token pair
    end
```

**Access token claims** (`internal/security/token.go`)

| Claim | Value | Validation |
| --- | --- | --- |
| `alg` | `HS256` only | `jwt.WithValidMethods(["HS256"])` + keyfunc algorithm check (rejects `none`/RS256 confusion) |
| `sub` | User ID | Non-empty; user reloaded from repository on every request |
| `sid` | Refresh session family ID | Non-empty; informational binding |
| `role` | `user` / `admin` | Informational only — authorization uses the current DB user record |
| `iss`, `aud` | `go-secure-api` | Enforced by parser |
| `iat`, `nbf`, `exp` | Issued/not-before/expiry (15m default) | Expiry required, 30s leeway, `WithIssuedAt` |
| `jti` | Random UUID v4 | Non-empty; enables future denylist |

**Refresh token design**
- Opaque 32 random bytes (`base64url`), stored only as SHA-256 digest — never plaintext.
- One token record per issuance; rotation revokes the old record and issues a new one in the same `familyID`.
- Presenting a revoked refresh token is treated as theft: the entire family is revoked and audited (`auth.refresh.reuse_detected`).
- Logout revokes the whole family.
- In-process mutex serialises refresh/logout so concurrent replay cannot win a race; a database implementation must use a transaction/row lock instead.
- Residual: access tokens remain valid until expiry after logout (≤ 15m). See `jti` denylist note in limitations.

## Data model

```mermaid
erDiagram
    USER ||--o{ TASK : owns
    USER ||--o{ REFRESH_TOKEN : holds
    USER ||--o{ AUDIT_EVENT : "acts in (nullable actor)"

    USER {
        string id PK
        string email UK "normalized lowercase"
        string password_hash "argon2id encoded"
        string role "user | admin"
        bool disabled
        time created_at
    }
    TASK {
        string id PK
        string owner_id FK
        string title "1..120 runes"
        string description "<=2000 runes"
        string status "todo | in_progress | done"
        int priority "1..5"
        time created_at
        time updated_at
    }
    REFRESH_TOKEN {
        string id PK
        string user_id FK
        string family_id "session family"
        bytes token_hash "sha256 unique"
        time expires_at
        time revoked_at "nullable"
        time created_at
    }
    AUDIT_EVENT {
        string id PK
        string actor_id
        string action
        string target_id
        string ip
        string user_agent "truncated 256"
        time created_at
        map metadata
    }
```

## Error model

Services return domain sentinels or `*domain.ValidationError`. `httpapi.Server.handleError` maps them to a stable JSON envelope; unexpected errors are logged with the request ID and returned as generic `500` with no internal detail.

| Domain error | HTTP status | Error code | Notes |
| --- | --- | --- | --- |
| `*domain.ValidationError` | 400 | `validation_error` | Includes `field` and safe message |
| `ErrInvalidCredentials` | 401 | `invalid_credentials` | Identical body for unknown email and wrong password |
| `ErrUnauthorized`, `ErrTokenReuse` | 401 | `unauthorized` | Generic message; `WWW-Authenticate` set by auth middleware |
| `ErrForbidden` | 403 | `forbidden` | Role check or cross-user logout token use |
| `ErrNotFound` | 404 | `not_found` | Also used for cross-user task access (IDOR-safe) |
| `ErrConflict` | 409 | `conflict` | Repository uniqueness conflicts |
| decode: unknown fields/trailing/invalid JSON | 400 | `invalid_json` | Generic message; no parser internals echoed |
| decode: body over limit | 413 | `payload_too_large` | From `http.MaxBytesError` |
| wrong/missing content type | 415 | `unsupported_media_type` | `application/json` (optional charset) only |
| rate limiter | 429 | `rate_limited` | Adds `Retry-After` |
| anything else | 500 | `internal_error` | Logged server-side only |

## Authorization model

- **Authentication** (`requireAuth`): parse Bearer token → validate JWT → reload user from repository → reject missing/disabled users; attach `Principal{User, Claims}` to context.
- **Ownership** (`TaskService.getOwned`): loads task then compares `OwnerID`; mismatch returns `ErrNotFound` rather than `ErrForbidden` so callers cannot probe whether an ID exists.
- **Role**: admin routes require `Principal.User.IsAdmin()` using the user record loaded by `requireAuth`, not the token's `role` claim.
- **Admin provisioning**: out-of-band only (database/migration). No handler accepts a role field; strict decoding rejects `role` in registration.

## Concurrency and availability

- `http.Server` sets `ReadHeaderTimeout` 5s, `ReadTimeout` 10s, `WriteTimeout` 15s, `IdleTimeout` 60s, `MaxHeaderBytes` 64 KiB.
- `signal.NotifyContext` handles SIGINT/SIGTERM; `server.Shutdown` drains connections with a 10s timeout.
- In-memory repositories guard all maps with `sync.RWMutex`; returned structs are copies, audit metadata maps are cloned.
- Rate limiter uses `golang.org/x/time/rate` per key with lazy eviction (entries idle > 15 min swept at most every 5 min).
- `AuthService.refreshMu` serialises refresh/logout; password hashing (47 MiB Argon2id) bounds concurrency indirectly through goroutines and rate limits.

## Replacing the in-memory repositories

Implement the four interfaces in `internal/repository/repository.go` with your database driver and pass them to the services in `cmd/api/main.go`. Key requirements when doing so:

1. **Parameterised queries only** — never format SQL with `fmt.Sprintf`; pass values as arguments (`$1`, `?`).
2. **Refresh rotation must be atomic** — in a transaction: `SELECT ... FOR UPDATE` on the token row by hash; verify not revoked and not expired; `UPDATE ... SET revoked_at = now()`; insert the replacement in the same family; commit. On reuse (revoked row found), revoke the family in the same transaction and commit before returning `ErrTokenReuse`.
3. **Constraints** — `UNIQUE (email)` on users (normalized lowercase), `UNIQUE (token_hash)` on refresh tokens; `CHECK` constraints for role/status/priority as defense in depth; foreign keys with `ON DELETE` chosen deliberately (tasks cascade or restrict).
4. **Indexes** — `tasks(owner_id, created_at DESC, id)` for listing; `refresh_tokens(family_id)`, `refresh_tokens(expires_at)` for revocation/cleanup; `audit_events(created_at DESC)`.
5. **Error mapping** — map unique-violation errors to `domain.ErrConflict` and `sql.ErrNoRows` to `domain.ErrNotFound`.
6. **Least privilege** — application DB user needs DML on app tables; audit table should be append-only for the app role.
7. **Time** — store UTC timestamps; compare expiry using the database clock or a single injected clock to avoid skew.

## Extension guide: adding an endpoint safely

1. Define request/response DTOs with explicit fields (never bind directly to domain entities).
2. Decode with `decodeJSON` (rejects unknown fields and trailing data); keep the route behind `requireAuth` (+ `requireAdmin` if needed) and `requireJSON` for mutations.
3. Put business validation in the service using `*domain.ValidationError` (field + safe message).
4. Perform authorization inside the service using the authenticated actor ID (ownership) or role; return `ErrNotFound` for cross-user object access.
5. Never accept ownership/role/ID fields from the client for server-controlled attributes.
6. Return a DTO that excludes sensitive fields; use `writeJSON` and `handleError`.
7. Add tests: happy path, validation boundaries, unauthenticated `401`, wrong-role `403`, cross-user `404`, mass-assignment attempt, and rate/size limits where relevant.
8. Update `api/openapi.yaml`, `docs/SECURITY_REVIEW.md` mappings and the PR checklist if a new data flow is introduced.

See [ADR-0001](adr/0001-stdlib-router.md), [ADR-0002](adr/0002-access-and-refresh-tokens.md), [ADR-0003](adr/0003-in-memory-repositories.md).
