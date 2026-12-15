# Security policy

## Reporting a vulnerability

Please report security issues privately via GitHub Security Advisories on this repository (`Security` → `Report a vulnerability`). Include:

- affected version/commit,
- reproduction steps or proof of concept against a local instance,
- impact assessment,
- suggested remediation if available.

Please do not open public issues for undisclosed vulnerabilities. This project is a reference implementation; the maintainer will acknowledge reports on a best-effort basis.

## Supported versions

| Version | Supported |
| --- | --- |
| `main` (latest) | Yes |

## Scope

In scope: the Go service code, configuration, container build and automation scripts in this repository. Out of scope: third-party infrastructure, deployments you operate, or social engineering.

## Security model summary

- Passwords: Argon2id, bounded parameters, constant-time verification.
- Access tokens: HS256 JWT with algorithm pinning, issuer/audience/expiry validation, short TTL, user reloaded on every request.
- Refresh tokens: opaque, hashed at rest, rotated on use, family revocation on reuse detection, revoked on logout.
- Authorization: ownership checks in services returning `404` for cross-user access; admin role derived from the user record.
- Input handling: strict JSON decoding (unknown fields/trailing data rejected), body size cap, field bounds, content-type enforcement.
- Operational controls: rate limits, security headers, CORS default-deny, structured logs without secrets, audit trail, graceful shutdown.

Known limitations and accepted residual risks are documented in [README.md](README.md#known-limitations), [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md#9-accepted-residual-risks-tracked), and [docs/SAMPLE_REVIEW_REPORT.md](docs/SAMPLE_REVIEW_REPORT.md).

## Safe defaults

The server refuses to start without a `JWT_SECRET` of at least 32 bytes; CORS is disabled unless explicit origins are configured; wildcard origins and invalid durations/limits fail configuration validation.
