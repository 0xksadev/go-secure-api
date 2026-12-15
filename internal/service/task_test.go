package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/0xksadev/go-secure-api/internal/domain"
	"github.com/0xksadev/go-secure-api/internal/repository/memory"
)

func newTaskServiceForTest() (*TaskService, *time.Time) {
	fixed := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	svc := NewTaskService(memory.New().Tasks)
	svc.now = func() time.Time { return fixed }
	return svc, &fixed
}

func TestTaskCreateDefaultsAndTrim(t *testing.T) {
	svc, _ := newTaskServiceForTest()
	task, err := svc.Create(context.Background(), "alice", CreateTaskInput{
		Title:       "  Buy milk  ",
		Description: "two litres",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if task.Title != "Buy milk" || task.Status != domain.TaskStatusTodo || task.Priority != 3 {
		t.Fatalf("unexpected defaults: %+v", task)
	}
	if task.OwnerID != "alice" || task.ID == "" || task.CreatedAt.IsZero() {
		t.Fatalf("unexpected task metadata: %+v", task)
	}
}

func TestTaskValidation(t *testing.T) {
	svc, _ := newTaskServiceForTest()
	cases := []struct {
		name  string
		input CreateTaskInput
		field string
	}{
		{"empty title", CreateTaskInput{Title: "   "}, "title"},
		{"long title", CreateTaskInput{Title: strings.Repeat("a", 121)}, "title"},
		{"title control char", CreateTaskInput{Title: "bad\x00title"}, "title"},
		{"title newline", CreateTaskInput{Title: "line\nbreak"}, "title"},
		{"long description", CreateTaskInput{Title: "ok", Description: strings.Repeat("d", 2001)}, "description"},
		{"description control char", CreateTaskInput{Title: "ok", Description: "bad\x01text"}, "description"},
		{"invalid status", CreateTaskInput{Title: "ok", Status: "archived"}, "status"},
		{"priority too low", CreateTaskInput{Title: "ok", Priority: -1}, "priority"},
		{"priority too high", CreateTaskInput{Title: "ok", Priority: 6}, "priority"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.Create(context.Background(), "alice", tc.input)
			var validation *domain.ValidationError
			if !errors.As(err, &validation) || validation.Field != tc.field {
				t.Fatalf("expected validation error on %q, got %v", tc.field, err)
			}
		})
	}
}

func TestTaskOwnershipReturnsNotFoundForOtherUsers(t *testing.T) {
	svc, _ := newTaskServiceForTest()
	ctx := context.Background()
	task, err := svc.Create(ctx, "alice", CreateTaskInput{Title: "Alice secret"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.GetForOwner(ctx, "bob", task.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-user get, got %v", err)
	}
	newTitle := "hacked"
	if _, err := svc.UpdateForOwner(ctx, "bob", task.ID, UpdateTaskInput{Title: &newTitle}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-user update, got %v", err)
	}
	if err := svc.DeleteForOwner(ctx, "bob", task.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-user delete, got %v", err)
	}
	// Alice's task must be unchanged.
	got, err := svc.GetForOwner(ctx, "alice", task.ID)
	if err != nil || got.Title != "Alice secret" {
		t.Fatalf("task modified by other user: %+v err=%v", got, err)
	}
	bobTasks, _, err := svc.ListForOwner(ctx, "bob", 0)
	if err != nil || len(bobTasks) != 0 {
		t.Fatalf("bob should not see alice's tasks: %+v err=%v", bobTasks, err)
	}
}

func TestTaskUpdatePatchSemantics(t *testing.T) {
	svc, now := newTaskServiceForTest()
	ctx := context.Background()
	task, err := svc.Create(ctx, "alice", CreateTaskInput{Title: "Initial", Description: "desc"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.UpdateForOwner(ctx, "alice", task.ID, UpdateTaskInput{}); err == nil {
		t.Fatal("expected empty patch to fail validation")
	}
	*now = now.Add(time.Hour)
	newStatus := "done"
	newPriority := 5
	updated, err := svc.UpdateForOwner(ctx, "alice", task.ID, UpdateTaskInput{
		Status:   &newStatus,
		Priority: &newPriority,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Title != "Initial" || updated.Description != "desc" {
		t.Fatalf("partial update changed omitted fields: %+v", updated)
	}
	if updated.Status != domain.TaskStatusDone || updated.Priority != 5 {
		t.Fatalf("update not applied: %+v", updated)
	}
	if !updated.UpdatedAt.Equal(now.Add(0)) {
		t.Fatalf("UpdatedAt = %v, want %v", updated.UpdatedAt, *now)
	}
	badStatus := "nope"
	if _, err := svc.UpdateForOwner(ctx, "alice", task.ID, UpdateTaskInput{Status: &badStatus}); err == nil {
		t.Fatal("expected invalid status to fail")
	}
	if err := svc.DeleteForOwner(ctx, "alice", task.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := svc.GetForOwner(ctx, "alice", task.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected deleted task to be not found, got %v", err)
	}
}

func TestNormalizeLimitAndListing(t *testing.T) {
	if _, err := NormalizeLimit(-1); err == nil {
		t.Fatal("expected negative limit error")
	}
	if got, _ := NormalizeLimit(0); got != 20 {
		t.Fatalf("default limit = %d", got)
	}
	if got, _ := NormalizeLimit(500); got != 100 {
		t.Fatalf("clamped limit = %d", got)
	}
	svc, _ := newTaskServiceForTest()
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := svc.Create(ctx, "alice", CreateTaskInput{Title: "task"}); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}
	tasks, limit, err := svc.ListForOwner(ctx, "alice", 2)
	if err != nil || len(tasks) != 2 || limit != 2 {
		t.Fatalf("unexpected listing: %d tasks limit=%d err=%v", len(tasks), limit, err)
	}
}
