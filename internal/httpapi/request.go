package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

var (
	errInvalidJSON     = errors.New("invalid json body")
	errPayloadTooLarge = errors.New("request body too large")
)

// decodeJSON decodes exactly one JSON object, rejecting unknown fields and
// trailing data. Body size is enforced by MaxBytesReader in middleware.
func decodeJSON(r *http.Request, dst any) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return errPayloadTooLarge
		}
		return errInvalidJSON
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errInvalidJSON
	}
	return nil
}
