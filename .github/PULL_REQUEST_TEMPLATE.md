## Summary

<!-- What changed and why? Link issues. -->

## Security review

Complete the relevant items from [docs/SECURITY_CHECKLIST.md](../docs/SECURITY_CHECKLIST.md):

- [ ] No new unauthenticated route; every protected route has `requireAuth` (admin: `requireAdmin`)
- [ ] Authorization/ownership enforced in service layer; cross-user access returns `404`
- [ ] Request DTOs exclude server-controlled fields; strict JSON decoding preserved
- [ ] Inputs validated and bounded; errors use static `ValidationError` messages
- [ ] Response DTOs exclude secrets/internal fields; generic 500 errors
- [ ] No secrets/tokens/PII added to logs; audit events updated if security-relevant
- [ ] Rate/resource limits apply to expensive operations
- [ ] `api/openapi.yaml`, `docs/THREAT_MODEL.md`, `docs/SECURITY_REVIEW.md` updated if contract/flows changed
- [ ] Tests added: happy path, validation bounds, `401`, `403`, `404` cross-user, mass-assignment rejection

## Evidence

- [ ] `go test -race ./...` passes
- [ ] `bash scripts/security-review.sh` passes
- [ ] `bash scripts/poc_security.sh` passes (or targeted subset with explanation)

## Risk / rollback

<!-- Residual risk, deployment notes, rollback plan. -->
