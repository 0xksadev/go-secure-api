// Package httpapi implements the HTTP transport layer: routing, middleware and handlers.
package httpapi

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/0xksadev/go-secure-api/internal/config"
	"github.com/0xksadev/go-secure-api/internal/service"
)

// Deps bundles dependencies for the HTTP server.
type Deps struct {
	Config *config.Config
	Auth   *service.AuthService
	Tasks  *service.TaskService
	Admin  *service.AdminService
	Logger *slog.Logger
}

// Server wires routes and middleware around the service layer.
type Server struct {
	cfg          *config.Config
	auth         *service.AuthService
	tasks        *service.TaskService
	admin        *service.AdminService
	logger       *slog.Logger
	now          func() time.Time
	apiLimiter   *keyedLimiter
	loginLimiter *keyedLimiter
	handler      http.Handler
}

// New constructs a Server with all routes and global middleware registered.
func New(deps Deps) *Server {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		cfg:          deps.Config,
		auth:         deps.Auth,
		tasks:        deps.Tasks,
		admin:        deps.Admin,
		logger:       logger,
		now:          time.Now,
		apiLimiter:   newKeyedLimiter(deps.Config.RateLimitPerMin),
		loginLimiter: newKeyedLimiter(deps.Config.LoginRatePerMin),
	}

	mux := http.NewServeMux()
	// Liveness/readiness probes are intentionally unauthenticated.
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)

	// Public authentication endpoints.
	mux.Handle("POST /api/v1/auth/register", s.with(s.handleRegister, s.requireJSON))
	mux.Handle("POST /api/v1/auth/login", s.with(s.handleLogin, s.requireJSON))
	mux.Handle("POST /api/v1/auth/refresh", s.with(s.handleRefresh, s.requireJSON))

	// Authenticated endpoints.
	mux.Handle("POST /api/v1/auth/logout", s.with(s.handleLogout, s.requireAuth, s.requireJSON))
	mux.Handle("GET /api/v1/me", s.with(s.handleMe, s.requireAuth))

	mux.Handle("POST /api/v1/tasks", s.with(s.handleCreateTask, s.requireAuth, s.requireJSON))
	mux.Handle("GET /api/v1/tasks", s.with(s.handleListTasks, s.requireAuth))
	mux.Handle("GET /api/v1/tasks/{id}", s.with(s.handleGetTask, s.requireAuth))
	mux.Handle("PATCH /api/v1/tasks/{id}", s.with(s.handleUpdateTask, s.requireAuth, s.requireJSON))
	mux.Handle("DELETE /api/v1/tasks/{id}", s.with(s.handleDeleteTask, s.requireAuth))

	// Admin endpoints (authentication + role check).
	mux.Handle("GET /api/v1/admin/users", s.with(s.handleAdminListUsers, s.requireAuth, s.requireAdmin))
	mux.Handle("GET /api/v1/admin/tasks", s.with(s.handleAdminListTasks, s.requireAuth, s.requireAdmin))
	mux.Handle("GET /api/v1/admin/audit", s.with(s.handleAdminListAudit, s.requireAuth, s.requireAdmin))

	// Middleware order is outermost first: request ID -> logging -> panic
	// recovery -> security headers -> CORS -> global rate limit -> body limit.
	s.handler = chain(mux,
		s.requestIDMiddleware,
		s.loggingMiddleware,
		s.recoverMiddleware,
		s.securityHeadersMiddleware,
		s.corsMiddleware,
		s.rateLimitMiddleware,
		s.bodyLimitMiddleware,
	)
	return s
}

// Handler returns the composed HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]string{"status": "ready"})
}
