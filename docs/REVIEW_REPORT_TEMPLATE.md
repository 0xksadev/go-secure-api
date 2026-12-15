# Security Review Report

| Field | Value |
| --- | --- |
| Review ID | `SR-YYYY-NNN` |
| Target | repository / commit / version |
| Reviewer | name / handle |
| Date | YYYY-MM-DD |
| Review type | Design / Code / Pre-release / PR |
| Commit range | `base..head` |

## 1. Scope

- Components in scope:
- Trust boundaries and data flows reviewed:
- Explicitly out of scope (with rationale):

## 2. Methodology

- [ ] Automated gates (`go vet`, `go test -race`, `staticcheck`, `gosec`, `govulncheck`, `scripts/poc_security.sh`)
- [ ] Threat model reviewed/updated
- [ ] Manual walkthrough per `docs/SECURITY_REVIEW.md`
- [ ] Targeted negative testing (IDOR, mass assignment, token tampering, rate limits, body limits)
- Evidence attached (logs/report paths):

## 3. Summary

| Severity | Count |
| --- | --- |
| Critical | 0 |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Info / Accepted | 0 |

**Overall assessment:** (e.g. "Approved with accepted residual risks — no blocking findings.")

## 4. Findings

### Finding ID — Title

| Field | Value |
| --- | --- |
| Severity | Critical / High / Medium / Low / Info |
| Status | Open / Fixed / Accepted / False positive |
| Location | `path/file.go:line` |
| CWE / OWASP | CWE-xxx / APIx:2023 |
| Confidence | High / Medium / Low |

**Description**  
What is wrong and why it matters.

**Evidence / Proof of Concept**  
Request, response, test output, or code snippet that demonstrates the issue.

**Impact**  
Concrete consequence for users/data/system.

**Remediation**  
Specific change plus regression test to add.

**Owner / Due**  
name / date

## 5. Controls verified

| Control | Result | Evidence |
| --- | --- | --- |
| Authentication (Argon2id, JWT validation, refresh rotation) | Pass | test names / PoC steps |
| Authorization (RBAC, ownership/IDOR) | Pass | |
| Input validation & mass assignment | Pass | |
| Output safety & headers | Pass | |
| Rate limiting & resource limits | Pass | |
| Logging & audit hygiene | Pass | |
| Dependencies & toolchain | Pass | |

## 6. Residual risks & accepted trade-offs

| Risk | Severity | Rationale / mitigation | Owner |
| --- | --- | --- | --- |

## 7. Sign-off

| Role | Name | Decision | Date |
| --- | --- | --- | --- |
| Reviewer | | Approved / Changes requested | |
| Engineering owner | | | |
