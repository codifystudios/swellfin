package agenthttp

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

const validHelloJSON = `{"supportedVersions":[1],"agentVersion":"test"}`

func TestDecodeAgentRequest(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		mediaType string
	}{
		{
			"valid JSON",
			validHelloJSON,
			"application/json",
		},
		{
			"UTF-8 charset",
			validHelloJSON,
			"application/json; charset=utf-8",
		},
		{
			"trailing whitespace",
			validHelloJSON + "\n\t ",
			"application/json",
		},
		{
			"maximum body size",
			validHelloJSON + strings.Repeat(
				" ",
				protocol.MaxMessageBytes-len(validHelloJSON),
			),
			"application/json",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequestWithContext(
				t.Context(),
				http.MethodPost,
				protocol.HelloPath,
				strings.NewReader(test.body),
			)

			request.Header.Set(
				"Content-Type",
				test.mediaType,
			)

			recorder := httptest.NewRecorder()

			result, failure := decodeRequest[protocol.HelloRequest](
				recorder,
				request,
			)
			if failure != nil {
				t.Fatalf("unexpected failure: %+v", failure)
			}

			if err := result.Validate(); err != nil {
				t.Fatal(err)
			}

			if result.AgentVersion != "test" ||
				len(result.SupportedVersions) != 1 ||
				result.SupportedVersions[0] != protocol.Version1 {
				t.Fatal("unexpected decoded request")
			}
		})
	}
}

func TestDecodeAgentRequestRejection(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		configure func(*http.Request)
		status    int
		code      protocol.TransportErrorCode
	}{
		{
			"empty body",
			"",
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"malformed JSON",
			`{"agentVersion":`,
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"null body",
			`null`,
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"array body",
			`[]`,
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"unknown member",
			`{"supportedVersions":[1],"agentVersion":"test","secret":"value"}`,
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"duplicate member",
			`{"supportedVersions":[1],"agentVersion":"test","agentVersion":"other"}`,
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"escaped duplicate member",
			`{"supportedVersions":[1],"agentVersion":"test","agent\u0056ersion":"other"}`,
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"incorrect member case",
			`{"supportedVersions":[1],"AgentVersion":"test"}`,
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"invalid UTF-8",
			"{\"supportedVersions\":[1],\"agentVersion\":\"\xff\"}",
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"multiple JSON objects",
			validHelloJSON + `{}`,
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"trailing invalid data",
			validHelloJSON + `invalid`,
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"oversized body",
			strings.Repeat("x", protocol.MaxMessageBytes+1),
			nil,
			http.StatusRequestEntityTooLarge,
			protocol.TransportErrorPayloadTooLarge,
		},
		{
			"oversized body without content length",
			strings.Repeat("x", protocol.MaxMessageBytes+1),
			func(request *http.Request) {
				request.ContentLength = -1
			},
			http.StatusRequestEntityTooLarge,
			protocol.TransportErrorPayloadTooLarge,
		},
		{
			"missing content type",
			validHelloJSON,
			func(request *http.Request) {
				request.Header.Del("Content-Type")
			},
			http.StatusUnsupportedMediaType,
			protocol.TransportErrorUnsupportedMediaType,
		},
		{
			"incorrect content type",
			validHelloJSON,
			func(request *http.Request) {
				request.Header.Set(
					"Content-Type",
					"text/plain",
				)
			},
			http.StatusUnsupportedMediaType,
			protocol.TransportErrorUnsupportedMediaType,
		},
		{
			"duplicate content type",
			validHelloJSON,
			func(request *http.Request) {
				request.Header.Add(
					"Content-Type",
					"application/json",
				)
			},
			http.StatusUnsupportedMediaType,
			protocol.TransportErrorUnsupportedMediaType,
		},
		{
			"unsupported charset",
			validHelloJSON,
			func(request *http.Request) {
				request.Header.Set(
					"Content-Type",
					"application/json; charset=iso-8859-1",
				)
			},
			http.StatusUnsupportedMediaType,
			protocol.TransportErrorUnsupportedMediaType,
		},
		{
			"compressed request",
			validHelloJSON,
			func(request *http.Request) {
				request.Header.Set(
					"Content-Encoding",
					"gzip",
				)
			},
			http.StatusUnsupportedMediaType,
			protocol.TransportErrorUnsupportedMediaType,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequestWithContext(
				t.Context(),
				http.MethodPost,
				protocol.HelloPath,
				strings.NewReader(test.body),
			)

			request.Header.Set(
				"Content-Type",
				"application/json",
			)

			if test.configure != nil {
				test.configure(request)
			}

			recorder := httptest.NewRecorder()

			result, failure := decodeRequest[protocol.HelloRequest](
				recorder,
				request,
			)

			if failure == nil {
				t.Fatal("invalid request was accepted")
			}

			if failure.status != test.status ||
				failure.code != test.code {
				t.Fatalf("unexpected failure: %+v", failure)
			}

			if result.AgentVersion != "" ||
				len(result.SupportedVersions) != 0 {
				t.Fatal("rejected request returned partial data")
			}

			writeHTTPFailure(recorder, failure)

			if recorder.Code != test.status {
				t.Fatalf(
					"unexpected HTTP status: %d",
					recorder.Code,
				)
			}
		})
	}
}

func TestDecodeAgentNestedDuplicateMember(t *testing.T) {
	body := `{
		"session": {
			"version": 1,
			"sessionId": "550e8400-e29b-41d4-a716-446655440000",
			"sessionId": "550e8400-e29b-41d4-a716-446655440001"
		}
	}`

	request := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		protocol.HeartbeatPath,
		strings.NewReader(body),
	)

	request.Header.Set(
		"Content-Type",
		"application/json",
	)

	_, failure := decodeRequest[protocol.HeartbeatRequest](
		httptest.NewRecorder(),
		request,
	)

	if failure == nil ||
		failure.code != protocol.TransportErrorInvalidRequest {
		t.Fatal("nested duplicate member was accepted")
	}
}

func TestAgentHTTPServiceErrors(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status int
		code   protocol.TransportErrorCode
	}{
		{
			"invalid input",
			agents.ErrInvalidInput,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"invalid enrollment token",
			agents.ErrInvalidEnrollmentToken,
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"invalid credential",
			agents.ErrInvalidCredential,
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"revoked agent",
			agents.ErrAgentRevoked,
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"invalid session",
			agents.ErrInvalidSession,
			http.StatusConflict,
			protocol.TransportErrorInvalidSession,
		},
		{
			"pending rotation",
			agents.ErrCredentialRotationPending,
			http.StatusConflict,
			protocol.TransportErrorRotationPending,
		},
		{
			"already enrolled",
			agents.ErrAgentAlreadyEnrolled,
			http.StatusConflict,
			protocol.TransportErrorConflict,
		},
		{
			"service unavailable",
			agents.ErrUnavailable,
			http.StatusServiceUnavailable,
			protocol.TransportErrorUnavailable,
		},
		{
			"context deadline",
			context.DeadlineExceeded,
			http.StatusServiceUnavailable,
			protocol.TransportErrorUnavailable,
		},
		{
			"unexpected internal error",
			errors.New("internal database failure"),
			http.StatusServiceUnavailable,
			protocol.TransportErrorUnavailable,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			wrapped := fmt.Errorf(
				"sensitive-internal-information: %w",
				test.err,
			)

			recorder := httptest.NewRecorder()

			writeHTTPFailure(
				recorder,
				mapServiceError(wrapped),
			)

			if recorder.Code != test.status {
				t.Fatalf(
					"unexpected HTTP status: %d",
					recorder.Code,
				)
			}

			if strings.Contains(
				recorder.Body.String(),
				"sensitive-internal-information",
			) {
				t.Fatal("internal error details were exposed")
			}

			var response protocol.TransportErrorResponse

			err := json.Unmarshal(
				recorder.Body.Bytes(),
				&response,
				json.RejectUnknownMembers(true),
			)
			if err != nil {
				t.Fatal(err)
			}

			if response.Code != test.code {
				t.Fatalf("unexpected error code: %s", response.Code)
			}

			if err := response.Validate(); err != nil {
				t.Fatal(err)
			}

			if recorder.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("error response may be cached")
			}
		})
	}
}

func TestAgentJSONResponse(t *testing.T) {
	recorder := httptest.NewRecorder()

	writeJSON(
		recorder,
		http.StatusOK,
		protocol.CommandResultResponse{
			Accepted: true,
		},
	)

	if recorder.Code != http.StatusOK {
		t.Fatal("unexpected response status")
	}

	if recorder.Header().Get("Content-Type") != "application/json" ||
		recorder.Header().Get("Cache-Control") != "no-store" ||
		recorder.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing response security headers")
	}

	var response protocol.CommandResultResponse

	err := json.Unmarshal(
		recorder.Body.Bytes(),
		&response,
	)
	if err != nil {
		t.Fatal(err)
	}

	if !response.Accepted {
		t.Fatal("response was not decoded")
	}
}

func TestAgentJSONResponseFailure(t *testing.T) {
	tests := []struct {
		name  string
		value any
	}{
		{
			"unsupported JSON value",
			make(chan int),
		},
		{
			"oversized response",
			strings.Repeat("x", protocol.MaxMessageBytes),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()

			writeJSON(
				recorder,
				http.StatusOK,
				test.value,
			)

			if recorder.Code != http.StatusInternalServerError {
				t.Fatal("unexpected encoding failure status")
			}

			var response protocol.TransportErrorResponse

			err := json.Unmarshal(
				recorder.Body.Bytes(),
				&response,
			)
			if err != nil {
				t.Fatal(err)
			}

			if response.Code != protocol.TransportErrorUnavailable {
				t.Fatal("unexpected encoding failure response")
			}
		})
	}
}
