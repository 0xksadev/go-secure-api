# Security review checklist (pull requests)

Copy the relevant sections into a PR review. Every checked box should be backed by code, a test, or a documented accepted risk. See [SECURITY_REVIEW.md](SECURITY_REVIEW.md) for the full playbook.

## Authentication
- [ ] Passwords hashed with Argon2id (random salt ≥ 16 bytes, constant-time verify, bounded params)
- [ ] Password policy enforces length-first rules and rejects common/context passwords; no plaintext password stored or logged
- [ ] Access tokens: algorithm pinned (`HS256`), `iss`/`aud`/`exp`/`nbf`/`iat` validated, expiry required, user reloaded from repository
- [ ] Token signing secret ≥ 32 bytes from environment, no default/fallback secret, never logged
- [ ] Refresh tokens: opaque high-entropy, hashed at rest, rotated on every use, reuse revokes the family and is audited
- [ ] Logout requires authentication, checks token ownership, revokes the refresh family
- [ ] Login/register responses do not enumerate accounts (generic status/body, dummy hash path)
- [ ] Login and global rate limits enforced; `Retry-After` returned; spoofed forwarding headers ignored unless `TRUST_PROXY=true`

## Authorization
- [ ] Every non-public route is wrapped with `requireAuth`; admin routes additionally with `requireAdmin`
- [ ] Role/authorization decisions use the database user record, not JWT claims or client input
- [ ] Ownership enforced in the service layer for every read/update/delete of user-owned objects; mismatch returns `404`
- [ ] List endpoints filter by authenticated actor ID; admin filters validated
- [ ] No API can grant roles or create admins; admin provisioning is out-of-band
- [ ] Request DTOs contain no server-controlled fields (`role`, `owner_id`, `id`, `disabled`, timestamps)

## Input handling
- [ ] JSON decoded with `DisallowUnknownFields`, single object, trailing data rejected
- [ ] `Content-Type: application/json` enforced for mutations (`415` otherwise)
- [ ] Body size capped via `http.MaxBytesReader` (`413` on overflow)
- [ ] All string inputs bounded by rune/byte length; control characters rejected where inappropriate
- [ ] Enums, numeric ranges, pagination limits validated and clamped
- [ ] Validation errors use static messages and `ValidationError{Field, Message}`; no user input reflected

## Output, headers & transport
- [ ] Responses are DTOs that exclude password hashes, tokens, and internal fields
- [ ] Error responses are generic for `500`; internal errors logged server-side with request ID only
- [ ] Security headers present: CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`
- [ ] HSTS only on direct TLS or trusted proxy HTTPS; `TRUST_PROXY` disabled by default
- [ ] CORS disabled by default; exact origin allowlist; wildcard rejected; no origin reflection
- [ ] No HTML rendering of user data; JSON encoder escapes `<`, `>`, `&`; clients must encode contextually

## Resource controls & availability
- [ ] `http.Server` timeouts configured (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`)
- [ ] Pagination default/max enforced; no unbounded list queries
- [ ] Expensive operations (password hashing, token verification) protected by rate limiting and bounded input sizes
- [ ] Limiter and cache memory bounded (eviction/sweep)
- [ ] Graceful shutdown drains connections with a timeout

## Data & cryptography
- [ ] Refresh tokens and secrets hashed/encrypted appropriately; no reversible secrets in logs or responses
- [ ] Random values use `crypto/rand`; IDs not predictable
- [ ] No custom cryptography; vetted primitives only (`argon2`, `golang-jwt/jwt/v5`, stdlib)
- [ ] SQL adapters (if added): parameterised queries only, transactions for multi-step state changes, constraints/indexes present

## Logging, audit & privacy
- [ ] Request logs exclude query strings, headers, bodies, tokens and passwords
- [ ] Security events audited: register, login success/failure, refresh, reuse detection, logout
- [ ] Audit metadata contains no secrets/PII; IP and truncated UA only
- [ ] Audit endpoint admin-only

## Configuration, dependencies & deployment
- [ ] Config validated at startup; weak/missing secrets and wildcard CORS fail fast
- [ ] `go.mod` toolchain pinned to patched Go release; dependencies pinned with `go.sum`
- [ ] `go vet`, tests with `-race`, `staticcheck`, `gosec`, `govulncheck` pass
- [ ] Container: multi-stage, static binary, distroless non-root, read-only rootfs, `cap_drop: ALL`, `no-new-privileges`
- [ ] Threat model and OpenAPI updated for new flows/endpoints

## Tests & evidence
- [ ] New/changed endpoint tests cover: happy path, validation bounds, `401` unauthenticated, `403` wrong role, `404` cross-user, mass-assignment/unknown-field rejection
- [ ] Security-relevant behavior changes include regression tests
- [ ] `bash scripts/security-review.sh` and `bash scripts/poc_security.sh` (or targeted subset) attached to PR
