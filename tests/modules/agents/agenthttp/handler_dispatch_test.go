package agenthttp_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/modules/agents/agenthttp"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

func TestAgentHandlerTLSDispatch(t *testing.T) {
	authority, err := agentpki.GenerateAuthority()
	if err != nil {
		t.Fatal(err)
	}

	service := newTestAgentService()

	handler, err := agenthttp.NewHandler(service)
	if err != nil {
		t.Fatal(err)
	}

	certificate := newTestServerCertificate(t, nil)

	config, err := agenthttp.NewTLSConfig(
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
