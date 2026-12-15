package httpapi

import (
	"net/http"
	"time"

	"github.com/0xksadev/go-secure-api/internal/domain"
	"github.com/0xksadev/go-secure-api/internal/service"
)

type registerRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type tokenResponse struct {
	TokenType        string    `json:"token_type"`
	AccessToken      string    `json:"access_token"`
	AccessExpiresAt  time.Time `json:"access_expires_at"`
	RefreshToken     string    `json:"refresh_token"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
}

type userResponse struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

func toUserResponse(user domain.User) userResponse {
	return userResponse{
		ID:        user.ID,
		Email:     user.Email,
		Role:      string(user.Role),
		CreatedAt: user.CreatedAt,
	}
}

func toTokenResponse(pair service.TokenPair) tokenResponse {
	return tokenResponse{
		TokenType:        "Bearer",
		AccessToken:      pair.AccessToken,
		AccessExpiresAt:  pair.AccessExpiresAt,
		RefreshToken:     pair.RefreshToken,
		RefreshExpiresAt: pair.RefreshExpiresAt,
	}
}

// handleRegister responds with the same 202 for new and existing emails to
// avoid account enumeration. Validation failures still return 400.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDecodeError(w, r, err)
		return
	}
	if err := s.auth.Register(
		r.Context(), req.Email, req.Password,
		clientIP(r, s.cfg.TrustProxy), r.UserAgent(),
	); err != nil {
		s.handleError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusAccepted, map[string]string{
		"message": "If this email is available, an account has been created.",
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDecodeError(w, r, err)
		return
	}
	ip := clientIP(r, s.cfg.TrustProxy)
	allowed, retryAfter := s.loginLimiter.Allow(loginKey(ip, req.Email))
	if !allowed {
		w.Header().Set("Retry-After", retryAfterSeconds(retryAfter))
		writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many login attempts, try again later", "")
		return
	}
	pair, err := s.auth.Login(r.Context(), req.Email, req.Password, ip, r.UserAgent())
	if err != nil {
		s.handleError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, toTokenResponse(pair))
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDecodeError(w, r, err)
		return
	}
	pair, err := s.auth.Refresh(
		r.Context(), req.RefreshToken,
		clientIP(r, s.cfg.TrustProxy), r.UserAgent(),
	)
	if err != nil {
		s.handleError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, toTokenResponse(pair))
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	principal, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required", "")
		return
	}
	var req refreshRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDecodeError(w, r, err)
		return
	}
	if err := s.auth.Logout(
		r.Context(), req.RefreshToken, principal.User.ID,
		clientIP(r, s.cfg.TrustProxy), r.UserAgent(),
	); err != nil {
		s.handleError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	principal, ok := principalFromContext(r.Context())
	if !ok {
		writeError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required", "")
		return
	}
	writeJSON(w, r, http.StatusOK, toUserResponse(principal.User))
}
