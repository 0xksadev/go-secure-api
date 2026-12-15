# Deployment hardening guide

This service is a reference implementation; follow these controls if you deploy it or use it as a base for a production API.

## 1. Configuration & secrets

Required:
- `JWT_SECRET` — at least 32 bytes of random data (e.g. `openssl rand -hex 32`). The service refuses to start if missing, too short, or padded with whitespace.
- `APP_ENV` — `development`, `production`, or `test`.

Recommended overrides:
- `ACCESS_TOKEN_TTL` (default `15m`) — keep short; must be shorter than `REFRESH_TOKEN_TTL`.
- `REFRESH_TOKEN_TTL` (default `168h`).
- `RATE_LIMIT_PER_MINUTE` (default `120`), `LOGIN_RATE_LIMIT_PER_MINUTE` (default `10`) — tune with capacity tests; remember each Argon2id hash uses 47 MiB.
- `TRUST_PROXY` (default `false`) — set `true` **only** behind a proxy that overwrites inbound `X-Forwarded-For` / `X-Forwarded-Proto`.
- `CORS_ALLOWED_ORIGINS` — exact comma-separated origins; wildcard rejected.
- `MAX_BODY_BYTES` (default `1048576`, range 1 KiB–16 MiB).

Secret management:
- Inject via orchestrator secret store (Kubernetes Secret with encryption at rest, Vault, cloud secret manager) — never bake into images or commit `.env`.
- Rotating `JWT_SECRET` invalidates all access tokens immediately; plan a dual-key rollout if zero-downtime rotation is required (not implemented in the reference; would require verifying against old+new keys during transition).
- Rotating refresh tokens is not required: they are opaque and stored hashed.

## 2. TLS and reverse proxy

- Terminate TLS 1.2+ (prefer 1.3) at a trusted reverse proxy/load balancer.
- The proxy must strip client-supplied `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Real-IP` and set its own. Only then enable `TRUST_PROXY=true`; otherwise clients can spoof rate-limit keys and HSTS decisions.
- Forward: `X-Forwarded-Proto: https` (for HSTS), client IP.
- Example nginx location headers to add if not already set globally:
  ```nginx
  proxy_set_header X-Forwarded-For $remote_addr;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Request-ID $request_id;
  ```
- Rate limit at the edge as well (per-IP connection/request limits) because app-level limiters are per instance and cannot stop distributed floods.
- Do not expose `/healthz` or `/readyz` to the public internet unnecessarily.

## 3. Container hardening

`Dockerfile` is multi-stage, builds a static binary (`CGO_ENABLED=0`), uses `gcr.io/distroless/static-debian12:nonroot` (non-root UID 65532) and runs read-only compatible.

`docker-compose.yml` demonstrates:
- `read_only: true` + `tmpfs: /tmp`
- `cap_drop: [ALL]`
- `security_opt: ["no-new-privileges:true"]`
- `pids_limit`, `mem_limit` (set memory above Argon2 concurrency × 47 MiB)
- port bound to `127.0.0.1:8080` for local use

Production platform (Kubernetes) equivalents:
- `runAsNonRoot: true`, `runAsUser: 65532`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`.
- Resource requests/limits; pod disruption budget; liveness `/healthz`, readiness `/readyz` (HTTPGet probes; distroless has no shell/curl).
- NetworkPolicy: deny ingress except from the proxy/ingress namespace; deny egress unless the DB/secret store is required.

## 4. Persistence and scaling

The reference uses in-memory repositories. Before running multiple replicas or storing real data:

1. Implement PostgreSQL repositories per [ARCHITECTURE.md](ARCHITECTURE.md#replacing-the-in-memory-repositories) — parameterised queries, refresh rotation transaction with row lock, unique constraints, indexes, least-privilege DB roles.
2. Replace in-process rate limiters with a shared store (e.g., Redis token buckets) so limits are global.
3. Configure connection pooling (`database/sql` settings), DB TLS verification, backups and point-in-time recovery.
4. Decide access-token revocation semantics across instances if adding a `jti` denylist (shared store required).
5. Drain connections on deploy (SIGTERM + 10s shutdown timeout); ensure proxy retries/uploads respect timeouts.

## 5. Observability

- Logs are structured JSON (`log/slog`) on stdout: `http_request` entries contain `request_id`, `method`, `path` (no query), `status`, `bytes`, `duration_ms`, `remote_ip`. Sensitive fields are never logged (verified by tests/PoC).
- Ship logs to a centralized store with retention and access controls; alert on:
  - spikes in `401`/`403` (credential attacks, authorization probing),
  - `429` patterns,
  - `5xx`,
  - audit actions `auth.refresh.reuse_detected` and `auth.login.failed`.
- `/api/v1/admin/audit` exposes recent in-memory audit events to admins; in production persist audit events to an append-only table/log pipeline.
- Correlate client-visible `X-Request-ID` with server logs; error responses include `request_id`.

## 6. Incident response quick actions

| Scenario | Immediate action |
| --- | --- |
| `JWT_SECRET` leaked | Rotate secret and redeploy — all access tokens become invalid; refresh tokens remain valid until rotated/revoked, so revoke sessions (restart with cleared refresh store or implement DB bulk revoke) |
| Refresh-token store leaked | Tokens are SHA-256 hashed (not directly usable), but revoke affected families / rotate store; investigate reuse audit events |
| Credential stuffing spike | Tighten edge + app login limits, block offending IPs, monitor `auth.login.failed`; consider temporary lockouts via edge |
| Suspected IDOR report | Reproduce with two accounts; confirm service ownership check maps mismatch to `404`; audit all code paths calling repository directly |
| Container compromise | Kill pods, rotate `JWT_SECRET`, inspect logs, rebuild from pinned image digest |

## 7. Production readiness checklist

- [ ] `JWT_SECRET` injected from secret manager, ≥ 32 bytes, rotation plan documented
- [ ] TLS terminated at trusted proxy; proxy overwrites `X-Forwarded-*`; `TRUST_PROXY` set deliberately
- [ ] Edge rate limits + WAF in addition to app limiters
- [ ] PostgreSQL repositories implemented and reviewed (transactions, parameterised queries, constraints)
- [ ] Shared rate limiter / session revocation semantics for multi-replica
- [ ] Container non-root, read-only rootfs, dropped capabilities, resource limits
- [ ] Logs shipped centrally with alerts; audit events persisted append-only
- [ ] `go test -race ./...`, `staticcheck`, `gosec`, `govulncheck`, `scripts/poc_security.sh` all pass in CI
- [ ] Email verification / MFA / password reset added if required by product risk profile
- [ ] Backups + restore tested; incident response runbook reviewed
