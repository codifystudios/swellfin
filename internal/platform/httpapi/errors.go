package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
)

// Problem is the error body of the API (RFC 9457). Clients decide by Code,
// which stays stable; Detail is for people.
type Problem struct {
	Title  string       `json:"title"`
	Status int          `json:"status"`
	Code   string       `json:"code"`
	Detail string       `json:"detail,omitempty"`
	Errors []FieldError `json:"errors,omitempty"`
}

// FieldError names a part of the request that was rejected.
type FieldError struct {
	Location string `json:"location,omitempty"`
	Message  string `json:"message"`
}

func (p *Problem) Error() string { return p.Detail }

// GetStatus implements huma.StatusError.
func (p *Problem) GetStatus() int { return p.Status }

// ContentType implements huma.ContentTypeFilter.
func (p *Problem) ContentType(contentType string) string {
	if contentType == "application/json" {
		return "application/problem+json"
	}

	return contentType
}

// Error returns a problem with a code of its own, such as project_not_found.
func Error(status int, code, detail string) *Problem {
	return &Problem{
		Title:  http.StatusText(status),
		Status: status,
		Code:   code,
		Detail: detail,
	}
}

var statusCodes = map[int]string{
	http.StatusBadRequest:            "invalid_request",
	http.StatusUnauthorized:          "unauthenticated",
	http.StatusForbidden:             "permission_denied",
	http.StatusNotFound:              "not_found",
	http.StatusConflict:              "conflict",
	http.StatusRequestEntityTooLarge: "request_too_large",
	http.StatusUnsupportedMediaType:  "unsupported_media_type",
	http.StatusUnprocessableEntity:   "invalid_request",
	http.StatusServiceUnavailable:    "unavailable",
}

func newProblem(status int, message string, errs ...error) huma.StatusError {
	code, known := statusCodes[status]
	if !known {
		code = "internal_error"
	}

	problem := Error(status, code, message)

	// A parser error can quote the request, so it is not passed on.
	if status == http.StatusBadRequest {
		return problem
	}

	for _, err := range errs {
		var detail *huma.ErrorDetail
		if errors.As(err, &detail) {
			// detail.Value is left out on purpose.
			problem.Errors = append(problem.Errors, FieldError{
				Location: detail.Location,
				Message:  detail.Message,
			})
		}
	}

	return problem
}

func denyCrossOrigin(w http.ResponseWriter, _ *http.Request) {
	problem := Error(
		http.StatusForbidden,
		"cross_origin_request",
		"cross-origin request denied",
	)

	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(problem.Status)
	_ = json.NewEncoder(w).Encode(problem)
}
