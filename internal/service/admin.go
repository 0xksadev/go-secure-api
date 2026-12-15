package service

import (
	"context"

	"github.com/0xksadev/go-secure-api/internal/domain"
	"github.com/0xksadev/go-secure-api/internal/repository"
)

// AdminService provides read-only administrative listing use cases.
type AdminService struct {
	users  repository.UserRepository
	tasks  repository.TaskRepository
	audits repository.AuditRepository
}

// NewAdminService constructs an AdminService.
func NewAdminService(
	users repository.UserRepository,
	tasks repository.TaskRepository,
	audits repository.AuditRepository,
) *AdminService {
	return &AdminService{users: users, tasks: tasks, audits: audits}
}

// ListUsers returns accounts (services/handlers must strip PasswordHash).
func (s *AdminService) ListUsers(ctx context.Context, limit int) ([]domain.User, int, error) {
	effective, err := NormalizeLimit(limit)
	if err != nil {
		return nil, 0, err
	}
	users, err := s.users.List(ctx, effective)
	return users, effective, err
}

// ListTasks returns tasks across all users, optionally filtered by ownerID.
func (s *AdminService) ListTasks(ctx context.Context, limit int, ownerID string) ([]domain.Task, int, error) {
	if len(ownerID) > 64 {
		return nil, 0, &domain.ValidationError{Field: "owner_id", Message: "owner_id is too long"}
	}
	effective, err := NormalizeLimit(limit)
	if err != nil {
		return nil, 0, err
	}
	tasks, err := s.tasks.ListAll(ctx, ownerID, effective)
	return tasks, effective, err
}

// ListAudit returns the most recent audit events, newest first.
func (s *AdminService) ListAudit(ctx context.Context, limit int) ([]domain.AuditEvent, int, error) {
	effective, err := NormalizeLimit(limit)
	if err != nil {
		return nil, 0, err
	}
	events, err := s.audits.List(ctx, effective)
	return events, effective, err
}
