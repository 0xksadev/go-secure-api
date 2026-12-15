---
name: Security review request
about: Request or track a security review using the repository playbook
title: "[Security Review] "
labels: security-review
---

## Scope

- Components / endpoints / commit range:
- Data flows or trust boundaries touched:
- Out of scope:

## Checklist reference

Follow [docs/SECURITY_REVIEW.md](../../docs/SECURITY_REVIEW.md) and attach:

- [ ] `bash scripts/security-review.sh` output
- [ ] `bash scripts/poc_security.sh` output
- [ ] Threat model diff (`docs/THREAT_MODEL.md`)
- [ ] Report using `docs/REVIEW_REPORT_TEMPLATE.md`

## Notes

<!-- Known residual risks, deadlines, reviewers. -->
