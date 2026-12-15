# ADR-0002: Short-lived JWT access tokens + opaque rotating refresh tokens

## Status
Accepted

## Context
The API needs stateless request authentication for horizontal scaling while keeping revocation and theft-detection properties. Options considered:

1. **Server-side sessions only** (opaque token per request): easy revocation, but every request needs a store lookup and session storage becomes hot.
2. **Long-lived JWT only**: no store lookup, but revocation/logout is impossible before expiry and theft windows are large.
3. **Hybrid (chosen)**: short-lived signed JWT access token + opaque refresh token stored hashed, rotated on use, grouped into session families with reuse detection.

## Decision
- Access token: HS256 JWT, 15-minute default TTL, claims `sub`, `sid` (session family), `role` (informational), `iss`, `aud`, `iat`, `nbf`, `exp`, `jti`. Parser pins `HS256`, requires `exp`, enforces issuer/audience and reloads the user record for authorization/disabled status.
- Refresh token: 32 random bytes (base64url), stored only as SHA-256 digest, 7-day default TTL. Every refresh revokes the presented record and issues a replacement in the same `familyID`. Presenting a revoked token revokes the whole family and writes `auth.refresh.reuse_detected` audit event. Logout revokes the family. Refresh/logout operations are serialised (mutex in-process; DB transaction in SQL implementation).

## Consequences
- Logout and theft response are immediate for refresh tokens; access tokens remain valid up to their short TTL (documented residual risk, `jti` denylist is the upgrade path).
- The signing secret is a single point of failure; configuration requires ≥ 32 random bytes and no default.
- Refresh rotation state must be atomic; the in-memory store uses a service mutex and `ARCHITECTURE.md` mandates a transaction/row lock for SQL.
- Token responses include both tokens in JSON; browser clients are expected to use a BFF or secure storage strategy (not cookies in this reference, avoiding CSRF complexity).
