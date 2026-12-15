package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/0xksadev/go-secure-api/internal/domain"
)

type errorResponse struct {
	Error     string `json:"error"`
	Message   string `json:"message"`
	Field     string `json:"field,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if payload == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, message, field string) {
	writeJSON(w, r, status, errorResponse{
		Error:     code,
		Message:   message,
		Field:     field,
		RequestID: requestIDFromContext(r.Context()),
	})
}

func (s *Server) writeDecodeError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errPayloadTooLarge) {
		writeError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds the allowed size", "")
		return
	}
	writeError(w, r, http.StatusBadRequest, "invalid_json", "request body must be valid JSON with only expected fields", "")
}

// handleError maps domain errors to safe HTTP responses. Unexpected errors are
// logged server-side and returned as a generic 500 without internal details.
func (s *Server) handleError(w http.ResponseWriter, r *http.Request, err error) {
	var validation *domain.ValidationError
	switch {
	case errors.As(err, &validation):
		writeError(w, r, http.StatusBadRequest, "validation_error", validation.Message, validation.Field)
	case errors.Is(err, domain.ErrInvalidCredentials):
		writeError(w, r, http.StatusUnauthorized, "invalid_credentials", "invalid email or password", "")
	case errors.Is(err, domain.ErrUnauthorized), errors.Is(err, domain.ErrTokenReuse):
		writeError(w, r, http.StatusUnauthorized, "unauthorized", "invalid or expired token", "")
	case errors.Is(err, domain.ErrForbidden):
		writeError(w, r, http.StatusForbidden, "forbidden", "you do not have permission to perform this action", "")
	case errors.Is(err, domain.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", "resource not found", "")
	case errors.Is(err, domain.ErrConflict):
		writeError(w, r, http.StatusConflict, "conflict", "resource conflict", "")
	default:
		s.logger.Error("unhandled service error",
			"request_id", requestIDFromContext(r.Context()),
			"error", err.Error(),
		)
		writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error", "")
	}
}
