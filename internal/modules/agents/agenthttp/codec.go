package agenthttp

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

type httpFailure struct {
	status int
	code   protocol.TransportErrorCode
}

func decodeRequest[T any](
	w http.ResponseWriter,
	r *http.Request,
) (T, *httpFailure) {
	var result T

	contentTypes := r.Header.Values("Content-Type")

	if len(contentTypes) != 1 {
		return result, &httpFailure{
			status: http.StatusUnsupportedMediaType,
			code:   protocol.TransportErrorUnsupportedMediaType,
		}
	}

	mediaType, params, err := mime.ParseMediaType(
		contentTypes[0],
	)
	if err != nil || mediaType != "application/json" {
		return result, &httpFailure{
			status: http.StatusUnsupportedMediaType,
			code:   protocol.TransportErrorUnsupportedMediaType,
		}
	}

	for name, value := range params {
		if name != "charset" ||
			!strings.EqualFold(value, "utf-8") {
			return result, &httpFailure{
				status: http.StatusUnsupportedMediaType,
				code:   protocol.TransportErrorUnsupportedMediaType,
			}
		}
	}

	encodings := r.Header.Values("Content-Encoding")

	if len(encodings) > 1 ||
		(len(encodings) == 1 &&
			!strings.EqualFold(encodings[0], "identity")) {
		return result, &httpFailure{
			status: http.StatusUnsupportedMediaType,
			code:   protocol.TransportErrorUnsupportedMediaType,
		}
	}

	if r.ContentLength > int64(protocol.MaxMessageBytes) {
		return result, &httpFailure{
			status: http.StatusRequestEntityTooLarge,
			code:   protocol.TransportErrorPayloadTooLarge,
		}
	}

	if r.Body == nil {
		return result, &httpFailure{
			status: http.StatusBadRequest,
			code:   protocol.TransportErrorInvalidRequest,
		}
	}

	body := http.MaxBytesReader(
		w,
		r.Body,
		int64(protocol.MaxMessageBytes),
	)
	defer body.Close()

	data, err := io.ReadAll(body)
	if err != nil {
		var sizeError *http.MaxBytesError

		if errors.As(err, &sizeError) {
			return result, &httpFailure{
				status: http.StatusRequestEntityTooLarge,
				code:   protocol.TransportErrorPayloadTooLarge,
			}
		}

		return result, &httpFailure{
			status: http.StatusBadRequest,
			code:   protocol.TransportErrorInvalidRequest,
		}
	}

	trimmed := bytes.TrimSpace(data)

	if len(trimmed) == 0 || trimmed[0] != '{' {
		return result, &httpFailure{
			status: http.StatusBadRequest,
			code:   protocol.TransportErrorInvalidRequest,
		}
	}

	err = json.Unmarshal(
		data,
		&result,
		json.RejectUnknownMembers(true),
		json.MatchCaseInsensitiveNames(false),
	)
	if err != nil {
		var empty T

		return empty, &httpFailure{
			status: http.StatusBadRequest,
			code:   protocol.TransportErrorInvalidRequest,
		}
	}

	return result, nil
}

func writeJSON(
	w http.ResponseWriter,
	status int,
	value any,
) {
	data, err := json.Marshal(value)

	if err != nil || len(data) > protocol.MaxMessageBytes {
		status = http.StatusInternalServerError
		data = []byte(`{"code":"unavailable"}`)
	}

	w.Header().Set(
		"Content-Type",
		"application/json",
	)
	w.Header().Set(
		"Cache-Control",
		"no-store",
	)
	w.Header().Set(
		"X-Content-Type-Options",
		"nosniff",
	)

	w.WriteHeader(status)

	_, _ = w.Write(data)
}

func writeHTTPFailure(
	w http.ResponseWriter,
	failure *httpFailure,
) {
	if failure == nil {
		failure = &httpFailure{
			status: http.StatusServiceUnavailable,
			code:   protocol.TransportErrorUnavailable,
		}
	}

	writeJSON(
		w,
		failure.status,
		protocol.TransportErrorResponse{
			Code: failure.code,
		},
	)
}

func mapServiceError(err error) *httpFailure {
	switch {
	case errors.Is(err, agents.ErrInvalidInput):
		return &httpFailure{
			status: http.StatusBadRequest,
			code:   protocol.TransportErrorInvalidRequest,
		}

	case errors.Is(err, agents.ErrInvalidEnrollmentToken),
		errors.Is(err, agents.ErrInvalidCredential),
		errors.Is(err, agents.ErrAgentRevoked),
		errors.Is(err, agents.ErrAccessDenied),
		errors.Is(err, agents.ErrAgentNotFound),
		errors.Is(err, agents.ErrTargetNotFound),
		errors.Is(err, agents.ErrTargetArchived):
		return &httpFailure{
			status: http.StatusUnauthorized,
			code:   protocol.TransportErrorUnauthorized,
		}

	case errors.Is(err, agents.ErrInvalidSession):
		return &httpFailure{
			status: http.StatusConflict,
			code:   protocol.TransportErrorInvalidSession,
		}

	case errors.Is(err, agents.ErrCredentialRotationPending):
		return &httpFailure{
			status: http.StatusConflict,
			code:   protocol.TransportErrorRotationPending,
		}

	case errors.Is(err, agents.ErrCommandNotFound):
		return &httpFailure{
			status: http.StatusNotFound,
			code:   protocol.TransportErrorNotFound,
		}

	case errors.Is(err, agents.ErrAgentAlreadyEnrolled),
		errors.Is(err, agents.ErrCommandConflict):
		return &httpFailure{
			status: http.StatusConflict,
			code:   protocol.TransportErrorConflict,
		}

	default:
		return &httpFailure{
			status: http.StatusServiceUnavailable,
			code:   protocol.TransportErrorUnavailable,
		}
	}
}
