// Package api implements the versioned HTTP API (P4-01) and SSE stream (P4-02).
//
// Design rules:
//   - DTOs are separate from database models; nothing leaks a store row directly.
//   - Every response carries a request id; errors use a stable machine code.
//   - All state changes go through the engine; the API never writes state itself.
//   - Authorization is enforced here, in Go, for every request.
package api

import (
	"encoding/json"
	"errors"
	"net/http"
)

// ErrorCode is a stable, machine-readable error identifier.
type ErrorCode string

const (
	CodeBadRequest    ErrorCode = "bad_request"
	CodeUnauthorized  ErrorCode = "unauthorized"
	CodeForbidden     ErrorCode = "forbidden"
	CodeNotFound      ErrorCode = "not_found"
	CodeConflict      ErrorCode = "conflict"
	CodeUnprocessable ErrorCode = "unprocessable"
	CodeTooLarge      ErrorCode = "request_too_large"
	CodeRateLimited   ErrorCode = "rate_limited"
	CodeInternal      ErrorCode = "internal_error"
	CodeUnavailable   ErrorCode = "unavailable"
)

// httpStatus maps a code to its status.
func (c ErrorCode) httpStatus() int {
	switch c {
	case CodeBadRequest:
		return http.StatusBadRequest
	case CodeUnauthorized:
		return http.StatusUnauthorized
	case CodeForbidden:
		return http.StatusForbidden
	case CodeNotFound:
		return http.StatusNotFound
	case CodeConflict:
		return http.StatusConflict
	case CodeUnprocessable:
		return http.StatusUnprocessableEntity
	case CodeTooLarge:
		return http.StatusRequestEntityTooLarge
	case CodeRateLimited:
		return http.StatusTooManyRequests
	case CodeUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

// APIError is the error body returned to a client.
type APIError struct {
	Code      ErrorCode `json:"code"`
	Message   string    `json:"message"`
	RequestID string    `json:"request_id,omitempty"`
}

// errorResponse is the envelope for a failed request.
type errorResponse struct {
	Error APIError `json:"error"`
}

// writeError writes a JSON error with the given code and message.
func writeError(w http.ResponseWriter, r *http.Request, code ErrorCode, msg string) {
	reqID := requestIDFrom(r.Context())
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Request-ID", reqID)
	w.WriteHeader(code.httpStatus())
	_ = json.NewEncoder(w).Encode(errorResponse{Error: APIError{
		Code: code, Message: msg, RequestID: reqID,
	}})
}

// writeJSON writes a successful JSON response.
func writeJSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Request-ID", requestIDFrom(r.Context()))
	w.WriteHeader(status)
	if body == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(body)
}

// Sentinel errors the handlers map to codes.
var (
	ErrNotFound     = errors.New("api: not found")
	ErrForbidden    = errors.New("api: forbidden")
	ErrConflict     = errors.New("api: conflict")
	ErrInvalidInput = errors.New("api: invalid input")
)
