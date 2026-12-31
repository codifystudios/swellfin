package agenthttp_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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

			service := &answeringService{}

			recorder := serveVerified(t, service, request)
			if recorder.Code != http.StatusOK || len(service.hellos) != 1 {
				t.Fatalf("unexpected response: %d %s", recorder.Code, recorder.Body)
			}

			result := service.hellos[0]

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

			service := &answeringService{}

			recorder := serveVerified(t, service, request)

			requireFailure(t, recorder, test.status, test.code)

			if service.calls != 0 {
				t.Fatal("rejected request reached the service")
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

	service := &answeringService{}

	recorder := serveVerified(t, service, request)

	if recorder.Code != http.StatusBadRequest || service.calls != 0 {
		t.Fatal("nested duplicate member was accepted")
	}
}
