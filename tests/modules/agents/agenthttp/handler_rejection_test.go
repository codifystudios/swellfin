package agenthttp_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/agents/agenthttp"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

func TestAgentHandlerRejections(t *testing.T) {
	service := newTestAgentService()

	handler, err := agenthttp.NewHandler(service)
	if err != nil {
		t.Fatal(err)
	}

	unauthenticated := &tls.ConnectionState{
		Version:           tls.VersionTLS13,
		HandshakeComplete: true,
	}

	certificate := &x509.Certificate{}

	authenticated := &tls.ConnectionState{
		Version:           tls.VersionTLS13,
		HandshakeComplete: true,
		PeerCertificates: []*x509.Certificate{
			certificate,
		},
		VerifiedChains: [][]*x509.Certificate{
			{certificate},
		},
	}

	tests := []struct {
		name      string
		path      string
		configure func(*http.Request)
		status    int
		code      protocol.TransportErrorCode
	}{
		{
			"plaintext HTTP",
			protocol.HelloPath,
			func(r *http.Request) {
				r.TLS = nil
			},
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"TLS 1.2",
			protocol.HelloPath,
			func(r *http.Request) {
				r.TLS = &tls.ConnectionState{
					Version:           tls.VersionTLS12,
					HandshakeComplete: true,
				}
			},
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"incomplete handshake",
			protocol.HelloPath,
			func(r *http.Request) {
				r.TLS = &tls.ConnectionState{
					Version: tls.VersionTLS13,
				}
			},
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"resumed connection",
			protocol.HelloPath,
			func(r *http.Request) {
				r.TLS = &tls.ConnectionState{
					Version:           tls.VersionTLS13,
					HandshakeComplete: true,
					DidResume:         true,
				}
			},
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"unknown route",
			"/agent/v1/unknown",
			nil,
			http.StatusNotFound,
			protocol.TransportErrorNotFound,
		},
		{
			"unsupported method",
			protocol.HelloPath,
			func(r *http.Request) {
				r.Method = http.MethodGet
			},
			http.StatusMethodNotAllowed,
			protocol.TransportErrorMethodNotAllowed,
		},
		{
			"query parameters",
			protocol.EnrollmentPath + "?token=invalid",
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"encoded route",
			"/agent/v1/%68ello",
			nil,
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
		{
			"hello without client certificate",
			protocol.HelloPath,
			nil,
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"heartbeat without client certificate",
			protocol.HeartbeatPath,
			nil,
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"rotation without client certificate",
			protocol.RotateCredentialPath,
			nil,
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"spoofed proxy certificate header",
			protocol.HelloPath,
			func(r *http.Request) {
				r.Header.Set(
					"X-Forwarded-Client-Cert",
					"forged-certificate",
				)
			},
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"unverified certificate",
			protocol.HelloPath,
			func(r *http.Request) {
				r.TLS = &tls.ConnectionState{
					Version:           tls.VersionTLS13,
					HandshakeComplete: true,
					PeerCertificates: []*x509.Certificate{
						certificate,
					},
				}
			},
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"bearer token on authenticated route",
			protocol.HelloPath,
			func(r *http.Request) {
				r.TLS = authenticated

				r.Header.Set(
					"Authorization",
					"Bearer "+service.token,
				)
			},
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"enrollment with existing certificate",
			protocol.EnrollmentPath,
			func(r *http.Request) {
				r.TLS = authenticated
			},
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"missing enrollment token",
			protocol.EnrollmentPath,
			nil,
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"invalid enrollment token",
			protocol.EnrollmentPath,
			func(r *http.Request) {
				r.Header.Set(
					"Authorization",
					"Bearer invalid-token",
				)
			},
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"duplicate authorization headers",
			protocol.EnrollmentPath,
			func(r *http.Request) {
				r.Header.Add(
					"Authorization",
					"Bearer "+service.token,
				)
				r.Header.Add(
					"Authorization",
					"Bearer "+service.token,
				)
			},
			http.StatusUnauthorized,
			protocol.TransportErrorUnauthorized,
		},
		{
			"invalid enrollment payload",
			protocol.EnrollmentPath,
			func(r *http.Request) {
				r.Header.Set(
					"Authorization",
					"Bearer "+service.token,
				)
			},
			http.StatusBadRequest,
			protocol.TransportErrorInvalidRequest,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequestWithContext(
				t.Context(),
				http.MethodPost,
				test.path,
				strings.NewReader(`{"unknown":"value"}`),
			)

			request.TLS = unauthenticated

			request.Header.Set(
				"Content-Type",
				"application/json",
			)

			if test.configure != nil {
				test.configure(request)
			}

			recorder := httptest.NewRecorder()

			handler.ServeHTTP(recorder, request)

			if recorder.Code != test.status {
				t.Fatalf(
					"expected %d, got %d",
					test.status,
					recorder.Code,
				)
			}

			var response protocol.TransportErrorResponse

			err := json.Unmarshal(
				recorder.Body.Bytes(),
				&response,
			)
			if err != nil {
				t.Fatal(err)
			}

			if response.Code != test.code {
				t.Fatalf("unexpected error code: %s", response.Code)
			}

			if service.calls.Load() != 0 {
				t.Fatal("rejected request called agent service")
			}
		})
	}
}

func postAgentTestRequest(
	t *testing.T,
	client *http.Client,
	serverURL string,
	path string,
	token string,
	value any,
) (int, []byte) {
	t.Helper()

	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}

	request, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		serverURL+path,
		bytes.NewReader(data),
	)
	if err != nil {
		t.Fatal(err)
	}

	request.Header.Set(
		"Content-Type",
		"application/json",
	)

	if token != "" {
		request.Header.Set(
			"Authorization",
			"Bearer "+token,
		)
	}

	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if response.Header.Get("X-Request-ID") == "" {
		t.Fatal("missing server request ID")
	}

	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}

	return response.StatusCode, body
}
