package service

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/0xksadev/go-secure-api/internal/domain"
	"github.com/0xksadev/go-secure-api/internal/repository"
	"github.com/0xksadev/go-secure-api/internal/security"
)

const (
	defaultListLimit = 20
	maxListLimit     = 100
	defaultPriority  = 3
	maxTitleRunes    = 120
	maxDescRunes     = 2000
)

// CreateTaskInput is the validated input for creating a task.
type CreateTaskInput struct {
	Title       string
	Description string
	Status      string
	Priority    int
}

// UpdateTaskInput holds optional fields for a partial update.
type UpdateTaskInput struct {
	Title       *string
	Description *string
	Status      *string
	Priority    *int
}

// TaskService enforces task validation and per-owner authorization.
type TaskService struct {
	tasks repository.TaskRepository
	now   func() time.Time
	newID func() (string, error)
}

// NewTaskService constructs a TaskService.
func NewTaskService(tasks repository.TaskRepository) *TaskService {
	return &TaskService{
		tasks: tasks,
		now:   time.Now,
		newID: security.NewID,
	}
}

// NormalizeLimit validates and clamps pagination limits.
func NormalizeLimit(limit int) (int, error) {
	if limit < 0 {
		return 0, &domain.ValidationError{Field: "limit", Message: "limit must not be negative"}
	}
	if limit == 0 {
		return defaultListLimit, nil
	}
	if limit > maxListLimit {
		return maxListLimit, nil
	}
	return limit, nil
}

// Create creates a task owned by ownerID.
func (s *TaskService) Create(ctx context.Context, ownerID string, input CreateTaskInput) (domain.Task, error) {
	title := strings.TrimSpace(input.Title)
	status := domain.TaskStatus(input.Status)
	if status == "" {
		status = domain.TaskStatusTodo
	}
	priority := input.Priority
	if priority == 0 {
		priority = defaultPriority
	}
	if err := validateTaskFields(title, input.Description, status, priority); err != nil {
		return domain.Task{}, err
	}
	id, err := s.newID()
	if err != nil {
		return domain.Task{}, err
	}
	now := s.now().UTC()
	task := domain.Task{
		ID:          id,
		OwnerID:     ownerID,
		Title:       title,
		Description: input.Description,
		Status:      status,
		Priority:    priority,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := s.tasks.Create(ctx, task); err != nil {
		return domain.Task{}, err
	}
	return task, nil
}

// GetForOwner returns a task only when it belongs to ownerID; otherwise ErrNotFound.
func (s *TaskService) GetForOwner(ctx context.Context, ownerID, taskID string) (domain.Task, error) {
	return s.getOwned(ctx, ownerID, taskID)
}

// ListForOwner lists the caller's tasks and returns the effective page limit.
func (s *TaskService) ListForOwner(ctx context.Context, ownerID string, limit int) ([]domain.Task, int, error) {
	effective, err := NormalizeLimit(limit)
	if err != nil {
		return nil, 0, err
	}
	tasks, err := s.tasks.ListByOwner(ctx, ownerID, effective)
	return tasks, effective, err
}

// UpdateForOwner applies a validated partial update to an owned task.
func (s *TaskService) UpdateForOwner(
	ctx context.Context,
	ownerID, taskID string,
	patch UpdateTaskInput,
) (domain.Task, error) {
	if patch.Title == nil && patch.Description == nil && patch.Status == nil && patch.Priority == nil {
		return domain.Task{}, &domain.ValidationError{Field: "body", Message: "at least one field must be provided"}
	}
	task, err := s.getOwned(ctx, ownerID, taskID)
	if err != nil {
		return domain.Task{}, err
	}
	if patch.Title != nil {
		task.Title = strings.TrimSpace(*patch.Title)
	}
	if patch.Description != nil {
		task.Description = *patch.Description
	}
	if patch.Status != nil {
		task.Status = domain.TaskStatus(*patch.Status)
	}
	if patch.Priority != nil {
		task.Priority = *patch.Priority
	}
	if err := validateTaskFields(task.Title, task.Description, task.Status, task.Priority); err != nil {
		return domain.Task{}, err
	}
	task.UpdatedAt = s.now().UTC()
	if err := s.tasks.Update(ctx, task); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return domain.Task{}, domain.ErrNotFound
		}
		return domain.Task{}, err
	}
	return task, nil
}

// DeleteForOwner removes an owned task.
func (s *TaskService) DeleteForOwner(ctx context.Context, ownerID, taskID string) error {
	if _, err := s.getOwned(ctx, ownerID, taskID); err != nil {
		return err
	}
	return s.tasks.Delete(ctx, taskID)
}

func (s *TaskService) getOwned(ctx context.Context, ownerID, taskID string) (domain.Task, error) {
	if taskID == "" || len(taskID) > 64 {
		return domain.Task{}, domain.ErrNotFound
	}
	task, err := s.tasks.GetByID(ctx, taskID)
	if err != nil {
		return domain.Task{}, err
	}
	if task.OwnerID != ownerID {
		// Return not-found rather than forbidden so task IDs cannot be enumerated.
		return domain.Task{}, domain.ErrNotFound
	}
	return task, nil
}

func validateTaskFields(title, description string, status domain.TaskStatus, priority int) error {
	titleRunes := utf8.RuneCountInString(title)
	if titleRunes < 1 {
		return &domain.ValidationError{Field: "title", Message: "title is required"}
	}
	if titleRunes > maxTitleRunes {
		return &domain.ValidationError{Field: "title", Message: "title must be at most 120 characters"}
	}
	if containsDisallowedControl(title, false) {
		return &domain.ValidationError{Field: "title", Message: "title must not contain control characters"}
	}
	if utf8.RuneCountInString(description) > maxDescRunes {
		return &domain.ValidationError{Field: "description", Message: "description must be at most 2000 characters"}
	}
	if containsDisallowedControl(description, true) {
		return &domain.ValidationError{Field: "description", Message: "description contains disallowed control characters"}
	}
	if !status.Valid() {
		return &domain.ValidationError{Field: "status", Message: "status must be one of todo, in_progress, done"}
	}
	if priority < 1 || priority > 5 {
		return &domain.ValidationError{Field: "priority", Message: "priority must be between 1 and 5"}
	}
	return nil
}

func containsDisallowedControl(value string, allowNewlines bool) bool {
	for _, r := range value {
		if allowNewlines && (r == '\n' || r == '\t') {
			continue
		}
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
