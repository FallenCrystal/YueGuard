package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

const DefaultMaxBodyBytes int64 = 2 << 20 // 2 MiB

// APIError is a structured HTTP error carrying status code, machine code, message, and optional extra fields.
type APIError struct {
	Status  int
	Code    string
	Message string
	Extra   map[string]any
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s (%d): %s", e.Code, e.Status, e.Message)
}

// NewAPIError builds an APIError with status, code, and message.
func NewAPIError(status int, code, message string) *APIError {
	return &APIError{
		Status:  status,
		Code:    code,
		Message: message,
	}
}

// WriteJSON writes v as UTF-8 JSON with the given status code.
// On 204 No Content or 304 Not Modified, writes strictly 0 body bytes.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	if status == http.StatusNoContent || status == http.StatusNotModified {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"INTERNAL_ERROR","message":"failed to encode response"}}` + "\n"))
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// WriteError writes the frozen standard error envelope: { "error": { "code", "message" } }.
func WriteError(w http.ResponseWriter, status int, code, message string) {
	WriteJSON(w, status, ErrorResponse{
		Error: ErrorBody{
			Code:    code,
			Message: message,
		},
	})
}

// WriteErrorWithExtra writes the standard error envelope plus extra top-level fields
// (e.g., attempts_remaining / retry_after_sec on /verify-pin).
func WriteErrorWithExtra(w http.ResponseWriter, status int, code, message string, extra map[string]any) {
	out := make(map[string]any, len(extra)+1)
	for k, v := range extra {
		out[k] = v
	}
	out["error"] = ErrorBody{
		Code:    code,
		Message: message,
	}
	WriteJSON(w, status, out)
}

// WriteAPIError writes an *APIError (or falls back to 500 INTERNAL_ERROR).
func WriteAPIError(w http.ResponseWriter, err error) {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		if len(apiErr.Extra) > 0 {
			WriteErrorWithExtra(w, apiErr.Status, apiErr.Code, apiErr.Message, apiErr.Extra)
			return
		}
		WriteError(w, apiErr.Status, apiErr.Code, apiErr.Message)
		return
	}
	WriteError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "internal server error")
}

// DecodeJSON decodes a single JSON object from r.Body with size limiting and trailing-garbage detection.
// If allowEmpty is true, an empty request body succeeds without modifying dst.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64, allowEmpty bool) error {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "request body is required")
	}
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return NewAPIError(http.StatusRequestEntityTooLarge, "INVALID_REQUEST", "request body too large")
		}
		return NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "failed to read request body")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if allowEmpty {
			return nil
		}
		return NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "request body is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(dst); err != nil {
		return NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "invalid JSON payload")
	}
	// Reject trailing extra JSON tokens.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return NewAPIError(http.StatusBadRequest, "INVALID_REQUEST", "request body must contain a single JSON value")
	}
	return nil
}
