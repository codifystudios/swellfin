package agenthttp_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/agents/agenthttp"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

// answeringService answers with what a test put into it.
type answeringService struct {
	agenthttp.AgentService

	calls     int
	err       error
	hellos    []protocol.HelloRequest
	heartbeat protocol.HeartbeatResponse
	rotation  protocol.RotateCredentialResponse
	result    protocol.CommandResultResponse
}

func (s *answeringService) Hello(
	_ context.Context, _ *tls.ConnectionState, request protocol.HelloRequest,
) (protocol.HelloResponse, error) {
	s.calls++
	s.hellos = append(s.hellos, request)

	return protocol.HelloResponse{}, s.err
}

func (s *answeringService) Heartbeat(
	context.Context, *tls.ConnectionState, protocol.HeartbeatRequest,
) (protocol.HeartbeatResponse, error) {
	s.calls++

	return s.heartbeat, s.err
}

func (s *answeringService) RotateCredential(
	context.Context, *tls.ConnectionState, protocol.RotateCredentialRequest,
) (protocol.RotateCredentialResponse, error) {
	s.calls++

	return s.rotation, s.err
}

func (s *answeringService) SubmitCommandResult(
	context.Context, *tls.ConnectionState, protocol.CommandResultRequest,
) (protocol.CommandResultResponse, error) {
	s.calls++

	return s.result, s.err
}

func jsonRequest(t *testing.T, path, body string) *http.Request {
	t.Helper()

	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")

	return request
}

// serveVerified sends the request as an agent whose certificate was verified.
func serveVerified(t *testing.T, service agenthttp.AgentService, request *http.Request) *httptest.ResponseRecorder {
	t.Helper()

	handler, err := agenthttp.NewHandler(service)
	if err != nil {
		t.Fatal(err)
	}

	certificate := &x509.Certificate{}
	request.TLS = &tls.ConnectionState{
		Version:           tls.VersionTLS13,
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{certificate},
		VerifiedChains:    [][]*x509.Certificate{{certificate}},
	}

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	return recorder
}

// serveError answers a request whose service call fails with err.
func serveError(t *testing.T, err error) *httptest.ResponseRecorder {
	t.Helper()

	return serveVerified(t, &answeringService{err: err}, jsonRequest(t, protocol.HelloPath, "{}"))
}

func requireFailure(t *testing.T, recorder *httptest.ResponseRecorder, status int, code protocol.TransportErrorCode) {
	t.Helper()

	var response protocol.TransportErrorResponse

	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}

	if recorder.Code != status || response.Code != code {
		t.Errorf("got %d %s, want %d %s", recorder.Code, response.Code, status, code)
	}
}
