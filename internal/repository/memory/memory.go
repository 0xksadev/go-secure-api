// Package memory provides concurrency-safe in-memory repository implementations.
// It is intended for tests, local runs and as a reference implementation of the
// repository interfaces. Replace with a database-backed implementation for
// production — see docs/ARCHITECTURE.md for SQL and transaction guidance.
package memory

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/0xksadev/go-secure-api/internal/domain"
)

const (
	defaultLimit = 50
	maxLimit     = 100
	maxAuditSize = 5000
)

type store struct {
	mu              sync.RWMutex
	users           map[string]domain.User
	userIDByEmail   map[string]string
	tasks           map[string]domain.Task
	refreshByHash   map[[32]byte]domain.RefreshToken
	refreshHashByID map[string][32]byte
	audit           []domain.AuditEvent
}

// Repositories bundles the in-memory repository implementations over one store.
type Repositories struct {
	Users         *UserRepo
	Tasks         *TaskRepo
	RefreshTokens *RefreshRepo
	Audits        *AuditRepo
}

// New creates an empty set of in-memory repositories.
func New() *Repositories {
	s := &store{
		users:           make(map[string]domain.User),
		userIDByEmail:   make(map[string]string),
		tasks:           make(map[string]domain.Task),
		refreshByHash:   make(map[[32]byte]domain.RefreshToken),
		refreshHashByID: make(map[string][32]byte),
	}
	return &Repositories{
		Users:         &UserRepo{store: s},
		Tasks:         &TaskRepo{store: s},
		RefreshTokens: &RefreshRepo{store: s},
		Audits:        &AuditRepo{store: s},
	}
}

func normalizeLimit(limit int) int {
	if limit <= 0 {
		return defaultLimit
	}
	if limit > maxLimit {
		return maxLimit
	}
	return limit
}

// ---------------------------------------------------------------- users ----

// UserRepo implements repository.UserRepository.
type UserRepo struct{ store *store }

func (r *UserRepo) Create(ctx context.Context, user domain.User) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	email := strings.ToLower(user.Email)
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, exists := r.store.userIDByEmail[email]; exists {
		return domain.ErrConflict
	}
	if _, exists := r.store.users[user.ID]; exists {
		return domain.ErrConflict
	}
	r.store.users[user.ID] = user
	r.store.userIDByEmail[email] = user.ID
	return nil
}

func (r *UserRepo) GetByID(ctx context.Context, id string) (domain.User, error) {
	if err := ctx.Err(); err != nil {
		return domain.User{}, err
	}
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	user, ok := r.store.users[id]
	if !ok {
		return domain.User{}, domain.ErrNotFound
	}
	return user, nil
}

func (r *UserRepo) GetByEmail(ctx context.Context, email string) (domain.User, error) {
	if err := ctx.Err(); err != nil {
		return domain.User{}, err
	}
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	id, ok := r.store.userIDByEmail[strings.ToLower(email)]
	if !ok {
		return domain.User{}, domain.ErrNotFound
	}
	user, ok := r.store.users[id]
	if !ok {
		return domain.User{}, domain.ErrNotFound
	}
	return user, nil
}

func (r *UserRepo) List(ctx context.Context, limit int) ([]domain.User, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	users := make([]domain.User, 0, len(r.store.users))
	for _, user := range r.store.users {
		users = append(users, user)
	}
	sort.Slice(users, func(i, j int) bool {
		if users[i].CreatedAt.Equal(users[j].CreatedAt) {
			return users[i].ID < users[j].ID
		}
		return users[i].CreatedAt.Before(users[j].CreatedAt)
	})
	if len(users) > normalizeLimit(limit) {
		users = users[:normalizeLimit(limit)]
	}
	return users, nil
}

// ---------------------------------------------------------------- tasks ----

// TaskRepo implements repository.TaskRepository.
type TaskRepo struct{ store *store }

func (r *TaskRepo) Create(ctx context.Context, task domain.Task) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, exists := r.store.tasks[task.ID]; exists {
		return domain.ErrConflict
	}
	r.store.tasks[task.ID] = task
	return nil
}

func (r *TaskRepo) GetByID(ctx context.Context, id string) (domain.Task, error) {
	if err := ctx.Err(); err != nil {
		return domain.Task{}, err
	}
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	task, ok := r.store.tasks[id]
	if !ok {
		return domain.Task{}, domain.ErrNotFound
	}
	return task, nil
}

func (r *TaskRepo) Update(ctx context.Context, task domain.Task) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, exists := r.store.tasks[task.ID]; !exists {
		return domain.ErrNotFound
	}
	r.store.tasks[task.ID] = task
	return nil
}

func (r *TaskRepo) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, exists := r.store.tasks[id]; !exists {
		return domain.ErrNotFound
	}
	delete(r.store.tasks, id)
	return nil
}

func (r *TaskRepo) ListByOwner(ctx context.Context, ownerID string, limit int) ([]domain.Task, error) {
	return r.list(ctx, ownerID, limit)
}

func (r *TaskRepo) ListAll(ctx context.Context, ownerID string, limit int) ([]domain.Task, error) {
	return r.list(ctx, ownerID, limit)
}

func (r *TaskRepo) list(ctx context.Context, ownerID string, limit int) ([]domain.Task, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	tasks := make([]domain.Task, 0, len(r.store.tasks))
	for _, task := range r.store.tasks {
		if ownerID != "" && task.OwnerID != ownerID {
			continue
		}
		tasks = append(tasks, task)
	}
	sort.Slice(tasks, func(i, j int) bool {
		if tasks[i].CreatedAt.Equal(tasks[j].CreatedAt) {
			return tasks[i].ID < tasks[j].ID
		}
		return tasks[i].CreatedAt.After(tasks[j].CreatedAt)
	})
	if len(tasks) > normalizeLimit(limit) {
		tasks = tasks[:normalizeLimit(limit)]
	}
	return tasks, nil
}

// --------------------------------------------------------- refresh tokens ----

// RefreshRepo implements repository.RefreshTokenRepository.
type RefreshRepo struct{ store *store }

func (r *RefreshRepo) Create(ctx context.Context, token domain.RefreshToken) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, exists := r.store.refreshByHash[token.TokenHash]; exists {
		return domain.ErrConflict
	}
	r.store.refreshByHash[token.TokenHash] = token
	r.store.refreshHashByID[token.ID] = token.TokenHash
	return nil
}

func (r *RefreshRepo) GetByHash(ctx context.Context, hash [32]byte) (domain.RefreshToken, error) {
	if err := ctx.Err(); err != nil {
		return domain.RefreshToken{}, err
	}
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	token, ok := r.store.refreshByHash[hash]
	if !ok {
		return domain.RefreshToken{}, domain.ErrNotFound
	}
	return token, nil
}

func (r *RefreshRepo) Revoke(ctx context.Context, id string, at time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	hash, ok := r.store.refreshHashByID[id]
	if !ok {
		return domain.ErrNotFound
	}
	token := r.store.refreshByHash[hash]
	if token.RevokedAt == nil {
		revokedAt := at.UTC()
		token.RevokedAt = &revokedAt
		r.store.refreshByHash[hash] = token
	}
	return nil
}

func (r *RefreshRepo) RevokeFamily(ctx context.Context, familyID string, at time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	revokedAt := at.UTC()
	for hash, token := range r.store.refreshByHash {
		if token.FamilyID == familyID && token.RevokedAt == nil {
			token.RevokedAt = &revokedAt
			r.store.refreshByHash[hash] = token
		}
	}
	return nil
}

// ---------------------------------------------------------------- audit ----

// AuditRepo implements repository.AuditRepository.
type AuditRepo struct{ store *store }

func (r *AuditRepo) Append(ctx context.Context, event domain.AuditEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if event.Metadata != nil {
		copied := make(map[string]string, len(event.Metadata))
		for key, value := range event.Metadata {
			copied[key] = value
		}
		event.Metadata = copied
	}
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	r.store.audit = append(r.store.audit, event)
	if len(r.store.audit) > maxAuditSize {
		r.store.audit = r.store.audit[len(r.store.audit)-maxAuditSize:]
	}
	return nil
}

func (r *AuditRepo) List(ctx context.Context, limit int) ([]domain.AuditEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	n := normalizeLimit(limit)
	total := len(r.store.audit)
	if n > total {
		n = total
	}
	events := make([]domain.AuditEvent, 0, n)
	for i := total - 1; i >= total-n; i-- {
		event := r.store.audit[i]
		if event.Metadata != nil {
			copied := make(map[string]string, len(event.Metadata))
			for key, value := range event.Metadata {
				copied[key] = value
			}
			event.Metadata = copied
		}
		events = append(events, event)
	}
	return events, nil
}
