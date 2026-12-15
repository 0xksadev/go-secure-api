package httpapi

import (
	"net/http"
	"time"
)

type userListResponse struct {
	Items []userResponse `json:"items"`
	Count int            `json:"count"`
	Limit int            `json:"limit"`
}

type auditResponse struct {
	ID        string            `json:"id"`
	ActorID   string            `json:"actor_id"`
	Action    string            `json:"action"`
	TargetID  string            `json:"target_id"`
	IP        string            `json:"ip"`
	UserAgent string            `json:"user_agent"`
	CreatedAt time.Time         `json:"created_at"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

type auditListResponse struct {
	Items []auditResponse `json:"items"`
	Count int             `json:"count"`
	Limit int             `json:"limit"`
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	limit, err := parseLimitQuery(r)
	if err != nil {
		s.handleError(w, r, err)
		return
	}
	users, effectiveLimit, err := s.admin.ListUsers(r.Context(), limit)
	if err != nil {
		s.handleError(w, r, err)
		return
	}
	items := make([]userResponse, 0, len(users))
	for _, user := range users {
		items = append(items, toUserResponse(user))
	}
	writeJSON(w, r, http.StatusOK, userListResponse{Items: items, Count: len(items), Limit: effectiveLimit})
}

func (s *Server) handleAdminListTasks(w http.ResponseWriter, r *http.Request) {
	limit, err := parseLimitQuery(r)
	if err != nil {
		s.handleError(w, r, err)
		return
	}
	ownerID := r.URL.Query().Get("owner_id")
	tasks, effectiveLimit, err := s.admin.ListTasks(r.Context(), limit, ownerID)
	if err != nil {
		s.handleError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, toTaskList(tasks, effectiveLimit))
}

func (s *Server) handleAdminListAudit(w http.ResponseWriter, r *http.Request) {
	limit, err := parseLimitQuery(r)
	if err != nil {
		s.handleError(w, r, err)
		return
	}
	events, effectiveLimit, err := s.admin.ListAudit(r.Context(), limit)
	if err != nil {
		s.handleError(w, r, err)
		return
	}
	items := make([]auditResponse, 0, len(events))
	for _, event := range events {
		items = append(items, auditResponse{
			ID:        event.ID,
			ActorID:   event.ActorID,
			Action:    event.Action,
			TargetID:  event.TargetID,
			IP:        event.IP,
			UserAgent: event.UserAgent,
			CreatedAt: event.CreatedAt,
			Metadata:  event.Metadata,
		})
	}
	writeJSON(w, r, http.StatusOK, auditListResponse{Items: items, Count: len(items), Limit: effectiveLimit})
}
