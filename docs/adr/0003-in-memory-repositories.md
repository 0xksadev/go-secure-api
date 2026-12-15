# ADR-0003: Repository interfaces with an in-memory reference implementation

## Status
Accepted

## Context
The project is a security review reference that must run with zero external infrastructure (`go run ./cmd/api`, tests, PoC script) while keeping a realistic path to production persistence. Binding services directly to SQL would require a database for every test and hide transaction/authorization boundaries inside queries.

## Decision
Define four narrow repository interfaces in `internal/repository/repository.go` (`UserRepository`, `TaskRepository`, `RefreshTokenRepository`, `AuditRepository`). Provide a concurrency-safe in-memory implementation in `internal/repository/memory` and inject it at the composition root (`cmd/api/main.go`). Document the requirements for a SQL implementation (parameterised queries, refresh-rotation transaction with row lock, constraints/indexes, least privilege).

## Consequences
- Tests and PoCs are deterministic, fast and offline; `go test -race` exercises real concurrency on maps/limiter state.
- Authorization stays in services (ownership/role checks) rather than leaking into storage queries; this is what makes the IDOR tests meaningful.
- Production needs a real adapter; state is volatile and per-instance. The refresh mutex is process-local — a distributed deployment must move atomicity into the database transaction.
- Repository interfaces are intentionally small; adding pagination cursors or filtering will extend method signatures and require updating the memory and SQL implementations together.
