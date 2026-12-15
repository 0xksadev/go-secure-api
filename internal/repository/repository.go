// Package repository defines persistence interfaces used by services.
package repository

import (
	"context"
	"time"

	"github.com/0xksadev/go-secure-api/internal/domain"
)

// UserRepository persists user accounts.
type UserRepository interface {
	Create(ctx context.Context, user domain.User) error
	GetByID(ctx context.Context, id string) (domain.User, error)
	GetByEmail(ctx context.Context, email string) (domain.User, error)
	List(ctx context.Context, limit int) ([]domain.User, error)
}

// TaskRepository persists user-owned tasks.
type TaskRepository interface {
	Create(ctx context.Context, task domain.Task) error
	GetByID(ctx context.Context, id string) (domain.Task, error)
	Update(ctx context.Context, task domain.Task) error
	Delete(ctx context.Context, id string) error
	ListByOwner(ctx context.Context, ownerID string, limit int) ([]domain.Task, error)
	ListAll(ctx context.Context, ownerID string, limit int) ([]domain.Task, error)
}

// RefreshTokenRepository persists hashed refresh tokens.
type RefreshTokenRepository interface {
	Create(ctx context.Context, token domain.RefreshToken) error
	GetByHash(ctx context.Context, hash [32]byte) (domain.RefreshToken, error)
	Revoke(ctx context.Context, id string, at time.Time) error
	RevokeFamily(ctx context.Context, familyID string, at time.Time) error
}

// AuditRepository appends and lists security audit events.
type AuditRepository interface {
	Append(ctx context.Context, event domain.AuditEvent) error
	List(ctx context.Context, limit int) ([]domain.AuditEvent, error)
}
