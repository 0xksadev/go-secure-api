# ADR-0001: Standard library HTTP router and minimal dependencies

## Status
Accepted

## Context
The service needs method/path routing, middleware composition, JSON handling and TLS-ready `net/http` compatibility. Go 1.22+ extended `http.ServeMux` with method and wildcard path patterns (`POST /api/v1/tasks`, `GET /api/v1/tasks/{id}`), which covers all routes in this API. A security reference project benefits from a small dependency surface that reviewers can audit quickly.

## Decision
Use `net/http.ServeMux` as the router and plain `func(http.Handler) http.Handler` middleware. Keep dependencies to three modules: `github.com/golang-jwt/jwt/v5`, `golang.org/x/crypto` (Argon2), and `golang.org/x/time` (rate limiter).

## Consequences
- Smaller supply-chain attack surface; `govulncheck`/`gosec`/`staticcheck` cover the whole dependency set quickly.
- No framework-provided binding/validation magic: DTO decoding, strict JSON rules and validation are explicit and reviewable.
- We implement small helpers for routing errors (default `405` from `ServeMux`), path parameters (`r.PathValue`), and middleware composition ourselves.
- If requirements grow (complex middleware ecosystem, OpenAPI-first codegen), swapping to a router library is contained in `internal/httpapi/server.go`.
