#!/usr/bin/env bash
# Automated portion of the security review checklist (see docs/SECURITY_REVIEW.md).
# Runs build, vet, race tests, coverage and optional third-party analyzers when
# they are installed (gosec, govulncheck, staticcheck).
set -euo pipefail

cd "$(dirname "$0")/.."
FAIL=0

run_step() {
  local name="$1"
  shift
  echo
  echo "== ${name} =="
  if "$@"; then
    echo "PASS: ${name}"
  else
    echo "FAIL: ${name}"
    FAIL=1
  fi
}

run_step "go build" go build ./...
run_step "go vet" go vet ./...

echo
echo "== go test -race -cover =="
COVER_FILE="$(mktemp)"
trap 'rm -f "$COVER_FILE"' EXIT
if go test -race -coverpkg=./... -coverprofile="$COVER_FILE" -covermode=atomic ./...; then
  echo "PASS: go test -race -cover"
  go tool cover -func="$COVER_FILE" | tail -n 1
else
  echo "FAIL: go test -race -cover"
  FAIL=1
fi

if command -v staticcheck >/dev/null 2>&1; then
  run_step "staticcheck" staticcheck ./...
else
  echo
  echo "SKIP: staticcheck not installed (go install honnef.co/go/tools/cmd/staticcheck@latest)"
fi

if command -v gosec >/dev/null 2>&1; then
  run_step "gosec" gosec -quiet ./...
else
  echo
  echo "SKIP: gosec not installed (go install github.com/securego/gosec/v2/cmd/gosec@latest)"
fi

if command -v govulncheck >/dev/null 2>&1; then
  run_step "govulncheck" govulncheck ./...
else
  echo
  echo "SKIP: govulncheck not installed (go install golang.org/x/vuln/cmd/govulncheck@latest)"
fi

echo
if [ "$FAIL" -ne 0 ]; then
  echo "security review checks failed"
  exit 1
fi
echo "all available security review checks passed"
