package agenthttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

type testAgentService struct {
	calls atomic.Int32

	token      string
	identity   protocol.Identity
	credential protocol.Credential
	sessionID  uuid.UUID
}

func newTestAgentService() *testAgentService {
	token, _ := security.GenerateEnrollmentToken()

	return &testAgentService{
		token: token.Reveal(),
		identity: protocol.Identity{
			AgentID:     uuid.New(),
			WorkspaceID: uuid.New(),
			TargetID:    uuid.New(),
		},
		credential: protocol.Credential{
			ID: uuid.New(),
			CertificateChain: [][]byte{
				[]byte("test certificate"),
			},
			ExpiresAt: time.Now().Add(time.Hour),
		},
		sessionID: uuid.New(),
	}
}

func (s *testAgentService) Enroll(
	ctx context.Context,
	token string,
	request protocol.EnrollmentRequest,
) (protocol.EnrollmentResponse, error) {
	s.calls.Add(1)

	if logging.RequestID(ctx) == uuid.Nil {
		return protocol.EnrollmentResponse{}, agents.ErrUnavailable
	}

	if token != s.token {
		return protocol.EnrollmentResponse{}, agents.ErrInvalidEnrollmentToken
	}

	if err := request.Validate(); err != nil {
		return protocol.EnrollmentResponse{}, agents.ErrInvalidInput
	}

	return protocol.EnrollmentResponse{
		Version:    protocol.CurrentVersion,
		Identity:   s.identity,
		Credential: s.credential,
	}, nil
}

func (s *testAgentService) Hello(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.HelloRequest,
) (protocol.HelloResponse, error) {
	s.calls.Add(1)

	if logging.RequestID(ctx) == uuid.Nil ||
		!hasVerifiedClientCertificate(connection) {
		return protocol.HelloResponse{}, agents.ErrInvalidCredential
	}

	if err := request.Validate(); err != nil {
		return protocol.HelloResponse{}, agents.ErrInvalidInput
	}

	return protocol.HelloResponse{
		Version:   protocol.CurrentVersion,
		SessionID: s.sessionID,
		Identity:  s.identity,
		HeartbeatIntervalSeconds: int(
			protocol.HeartbeatInterval.Seconds(),
		),
	}, nil
}

func (s *testAgentService) Heartbeat(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.HeartbeatRequest,
) (protocol.HeartbeatResponse, error) {
	s.calls.Add(1)

	if logging.RequestID(ctx) == uuid.Nil ||
		!hasVerifiedClientCertificate(connection) {
		return protocol.HeartbeatResponse{}, agents.ErrInvalidCredential
	}

	if err := request.Validate(); err != nil {
		return protocol.HeartbeatResponse{}, agents.ErrInvalidInput
	}

	if request.Session.SessionID != s.sessionID {
		return protocol.HeartbeatResponse{}, agents.ErrInvalidSession
	}

	return protocol.HeartbeatResponse{
		ServerTime: time.Now().UTC(),
	}, nil
}

func (s *testAgentService) RotateCredential(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.RotateCredentialRequest,
) (protocol.RotateCredentialResponse, error) {
	s.calls.Add(1)

	if logging.RequestID(ctx) == uuid.Nil ||
		!hasVerifiedClientCertificate(connection) {
		return protocol.RotateCredentialResponse{}, agents.ErrInvalidCredential
	}

	if err := request.Validate(); err != nil {
		return protocol.RotateCredentialResponse{}, agents.ErrInvalidInput
	}

	if request.Session.SessionID != s.sessionID {
		return protocol.RotateCredentialResponse{}, agents.ErrInvalidSession
	}

	return protocol.RotateCredentialResponse{
		Credential: s.credential,
	}, nil
}

func TestAgentHandlerRejections(t *testing.T) {
	service := newTestAgentService()

	handler, err := NewHandler(service)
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

func TestAgentHandlerTLSDispatch(t *testing.T) {
	authority, err := agentpki.GenerateAuthority()
	if err != nil {
		t.Fatal(err)
	}

	service := newTestAgentService()

	handler, err := NewHandler(service)
	if err != nil {
		t.Fatal(err)
	}

	certificate := newTestServerCertificate(t, nil)

	config, err := NewTLSConfig(
		certificate,
		authority,
	)
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewUnstartedServer(handler)

	server.TLS = config

	server.StartTLS()
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(certificate.Leaf)

	bootstrapTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    roots,
		},
	}
	defer bootstrapTransport.CloseIdleConnections()

	bootstrapClient := &http.Client{
		Transport: bootstrapTransport,
		Timeout:   5 * time.Second,
	}

	agentTransport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    roots,
			Certificates: []tls.Certificate{
				newTestClientCertificate(
					t,
					authority,
				),
			},
		},
	}
	defer agentTransport.CloseIdleConnections()

	agentClient := &http.Client{
		Transport: agentTransport,
		Timeout:   5 * time.Second,
	}

	hello := protocol.HelloRequest{
		SupportedVersions: protocol.SupportedVersions(),
		AgentVersion:      "test",
	}

	t.Log("rejecting anonymous hello over valid TLS")

	status, _ := postAgentTestRequest(
		t,
		bootstrapClient,
		server.URL,
		protocol.HelloPath,
		"",
		hello,
	)

	if status != http.StatusUnauthorized ||
		service.calls.Load() != 0 {
		t.Fatal("anonymous client reached agent service")
	}

	t.Log("dispatching enrollment request")

	status, data := postAgentTestRequest(
		t,
		bootstrapClient,
		server.URL,
		protocol.EnrollmentPath,
		service.token,
		protocol.EnrollmentRequest{
			SupportedVersions: protocol.SupportedVersions(),
			CSR:               []byte{1},
		},
	)

	if status != http.StatusOK {
		t.Fatalf("unexpected enrollment status: %d", status)
	}

	var enrollment protocol.EnrollmentResponse

	if err := json.Unmarshal(data, &enrollment); err != nil {
		t.Fatal(err)
	}

	if enrollment.Identity != service.identity {
		t.Fatal("unexpected enrollment response")
	}

	t.Log("dispatching authenticated hello")

	status, data = postAgentTestRequest(
		t,
		agentClient,
		server.URL,
		protocol.HelloPath,
		"",
		hello,
	)

	if status != http.StatusOK {
		t.Fatalf("unexpected hello status: %d", status)
	}

	var session protocol.HelloResponse

	if err := json.Unmarshal(data, &session); err != nil {
		t.Fatal(err)
	}

	if session.SessionID != service.sessionID {
		t.Fatal("unexpected session response")
	}

	sessionRef := protocol.SessionRef{
		Version:   session.Version,
		SessionID: session.SessionID,
	}

	t.Log("dispatching authenticated heartbeat")

	status, _ = postAgentTestRequest(
		t,
		agentClient,
		server.URL,
		protocol.HeartbeatPath,
		"",
		protocol.HeartbeatRequest{
			Session: sessionRef,
		},
	)

	if status != http.StatusOK {
		t.Fatalf("unexpected heartbeat status: %d", status)
	}

	t.Log("dispatching credential rotation")

	status, _ = postAgentTestRequest(
		t,
		agentClient,
		server.URL,
		protocol.RotateCredentialPath,
		"",
		protocol.RotateCredentialRequest{
			Session: sessionRef,
			CSR:     []byte{1},
		},
	)

	if status != http.StatusOK {
		t.Fatalf("unexpected rotation status: %d", status)
	}

	if service.calls.Load() != 4 {
		t.Fatalf(
			"expected four service calls, got %d",
			service.calls.Load(),
		)
	}
}

func TestAgentHandlerEnrollmentLimit(t *testing.T) {
	service := newTestAgentService()

	handler, err := NewHandler(service)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < maxConcurrentEnrollments; i++ {
		handler.enrollmentSlots <- struct{}{}
	}

	request := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		protocol.EnrollmentPath,
		strings.NewReader(
			`{"supportedVersions":[1],"csr":"AQ=="}`,
		),
	)

	request.TLS = &tls.ConnectionState{
		Version:           tls.VersionTLS13,
		HandshakeComplete: true,
	}

	request.Header.Set(
		"Content-Type",
		"application/json",
	)
	request.Header.Set(
		"Authorization",
		"Bearer "+service.token,
	)

	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusTooManyRequests ||
		recorder.Header().Get("Retry-After") != "1" {
		t.Fatal("enrollment limit was not enforced")
	}

	if service.calls.Load() != 0 {
		t.Fatal("limited request called agent service")
	}
}
