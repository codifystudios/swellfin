package agenthttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

func (s *testAgentService) Poll(
	_ context.Context,
	_ *tls.ConnectionState,
	request protocol.PollRequest,
) (protocol.PollResponse, error) {
	s.calls.Add(1)

	if request.Session.SessionID != s.sessionID {
		return protocol.PollResponse{}, agents.ErrInvalidSession
	}

	return protocol.PollResponse{}, nil
}

func (s *testAgentService) SubmitCommandResult(
	_ context.Context,
	_ *tls.ConnectionState,
	_ protocol.CommandResultRequest,
) (protocol.CommandResultResponse, error) {
	s.calls.Add(1)

	return protocol.CommandResultResponse{Accepted: true}, nil
}

func TestAgentHandlerCommandRoutes(t *testing.T) {
	certificate := &x509.Certificate{}

	authenticated := &tls.ConnectionState{
		Version:           tls.VersionTLS13,
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{certificate},
		VerifiedChains:    [][]*x509.Certificate{{certificate}},
	}

	anonymous := &tls.ConnectionState{
		Version:           tls.VersionTLS13,
		HandshakeComplete: true,
	}

	for _, path := range []string{protocol.PollPath, protocol.CommandResultPath} {
		t.Run(path, func(t *testing.T) {
			service := newTestAgentService()

			handler, err := NewHandler(service)
			if err != nil {
				t.Fatal(err)
			}

			post := func(
				connection *tls.ConnectionState,
				body string,
			) *httptest.ResponseRecorder {
				request := httptest.NewRequestWithContext(
					t.Context(),
					http.MethodPost,
					path,
					strings.NewReader(body),
				)
				request.TLS = connection
				request.Header.Set("Content-Type", "application/json")

				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)

				return response
			}

			response := post(anonymous, `{}`)
			requireAgentHTTPError(
				t,
				response.Code,
				response.Body.Bytes(),
				http.StatusUnauthorized,
				protocol.TransportErrorUnauthorized,
			)

			response = post(authenticated, `{"unknown":true}`)
			requireAgentHTTPError(
				t,
				response.Code,
				response.Body.Bytes(),
				http.StatusBadRequest,
				protocol.TransportErrorInvalidRequest,
			)

			if calls := service.calls.Load(); calls != 0 {
				t.Fatalf("rejected requests reached the service %d times", calls)
			}
		})
	}
}

func TestAgentCommandErrorMapping(t *testing.T) {
	tests := []struct {
		err    error
		status int
		code   protocol.TransportErrorCode
	}{
		{agents.ErrCommandNotFound, http.StatusNotFound, protocol.TransportErrorNotFound},
		{agents.ErrCommandConflict, http.StatusConflict, protocol.TransportErrorConflict},
		{agents.ErrInvalidSession, http.StatusConflict, protocol.TransportErrorInvalidSession},
		{errors.New(uuid.NewString()), http.StatusServiceUnavailable, protocol.TransportErrorUnavailable},
	}

	for _, test := range tests {
		failure := mapServiceError(test.err)

		if failure.status != test.status || failure.code != test.code {
			t.Errorf("%v: got %d %s", test.err, failure.status, failure.code)
		}
	}
}
