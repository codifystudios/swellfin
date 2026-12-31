package agenthttp_test

import (
	"crypto/tls"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/agents/agenthttp"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

func TestAgentHTTPIntegration(t *testing.T) {
	f := newAgentHTTPFixture(t)

	serverCertificate := newTestServerCertificate(t, nil)

	config, err := agenthttp.NewTLSConfig(
		serverCertificate,
		f.authority,
	)
	if err != nil {
		t.Fatal(err)
	}

	handler, err := agenthttp.NewHandler(f.service)
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewUnstartedServer(handler)

	server.TLS = config

	server.StartTLS()
	defer server.Close()

	bootstrapClient := newAgentHTTPTestClient(
		t,
		serverCertificate.Leaf,
	)

	token, err := f.service.CreateEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		agents.DefaultEnrollmentTokenTTL,
	)
	if err != nil {
		t.Fatal(err)
	}

	privateKey, csr, err := agentpki.GenerateKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}

	enrollmentRequest := protocol.EnrollmentRequest{
		SupportedVersions: protocol.SupportedVersions(),
		CSR:               csr,
	}

	t.Log("enrolling agent through trusted HTTPS connection")

	status, data := postAgentTestRequest(
		t,
		bootstrapClient,
		server.URL,
		protocol.EnrollmentPath,
		token.Token.Reveal(),
		enrollmentRequest,
	)

	if status != http.StatusOK {
		t.Fatalf("unexpected enrollment status: %d", status)
	}

	var enrollment protocol.EnrollmentResponse

	err = json.Unmarshal(
		data,
		&enrollment,
		json.RejectUnknownMembers(true),
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := enrollment.Validate(); err != nil {
		t.Fatal(err)
	}

	if enrollment.Identity.WorkspaceID != f.workspaceID ||
		enrollment.Identity.TargetID != f.targetID {
		t.Fatal("unexpected enrollment identity")
	}

	t.Log("rejecting enrollment token replay")

	status, data = postAgentTestRequest(
		t,
		bootstrapClient,
		server.URL,
		protocol.EnrollmentPath,
		token.Token.Reveal(),
		enrollmentRequest,
	)

	requireAgentHTTPError(
		t,
		status,
		data,
		http.StatusUnauthorized,
		protocol.TransportErrorUnauthorized,
	)

	agentClient := newAgentHTTPTestClient(
		t,
		serverCertificate.Leaf,
		tls.Certificate{
			Certificate: enrollment.Credential.CertificateChain,
			PrivateKey:  privateKey,
		},
	)

	helloRequest := protocol.HelloRequest{
		SupportedVersions: protocol.SupportedVersions(),
		AgentVersion:      "integration-test",
	}

	t.Log("establishing authenticated agent session")

	status, data = postAgentTestRequest(
		t,
		agentClient,
		server.URL,
		protocol.HelloPath,
		"",
		helloRequest,
	)

	if status != http.StatusOK {
		t.Fatalf("unexpected hello status: %d", status)
	}

	var hello protocol.HelloResponse

	if err := json.Unmarshal(data, &hello); err != nil {
		t.Fatal(err)
	}

	if err := hello.Validate(); err != nil {
		t.Fatal(err)
	}

	if hello.Identity != enrollment.Identity ||
		hello.Transport.TLSVersion != tls.VersionTLS13 ||
		hello.Transport.KeyExchangeGroup != uint16(tls.X25519MLKEM768) ||
		!hello.Transport.HybridKeyExchange {
		t.Fatal("unexpected authenticated transport identity")
	}

	session := protocol.SessionRef{
		Version:   hello.Version,
		SessionID: hello.SessionID,
	}

	heartbeat := protocol.HeartbeatRequest{
		Session: session,
	}

	t.Log("sending heartbeat through authenticated transport")

	status, data = postAgentTestRequest(
		t,
		agentClient,
		server.URL,
		protocol.HeartbeatPath,
		"",
		heartbeat,
	)

	if status != http.StatusOK {
		t.Fatalf("unexpected heartbeat status: %d", status)
	}

	var heartbeatResponse protocol.HeartbeatResponse

	if err := json.Unmarshal(data, &heartbeatResponse); err != nil {
		t.Fatal(err)
	}

	if err := heartbeatResponse.Validate(); err != nil {
		t.Fatal(err)
	}

	t.Log("rejecting CA-signed but unregistered agent")

	unregisteredClient := newAgentHTTPTestClient(
		t,
		serverCertificate.Leaf,
		newTestClientCertificate(t, f.authority),
	)

	status, data = postAgentTestRequest(
		t,
		unregisteredClient,
		server.URL,
		protocol.HelloPath,
		"",
		helloRequest,
	)

	requireAgentHTTPError(
		t,
		status,
		data,
		http.StatusUnauthorized,
		protocol.TransportErrorUnauthorized,
	)

	t.Log("rotating agent credential through HTTPS")

	nextKey, nextCSR, err := agentpki.GenerateKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}

	rotationRequest := protocol.RotateCredentialRequest{
		Session: session,
		CSR:     nextCSR,
	}

	status, data = postAgentTestRequest(
		t,
		agentClient,
		server.URL,
		protocol.RotateCredentialPath,
		"",
		rotationRequest,
	)

	if status != http.StatusOK {
		t.Fatalf("unexpected rotation status: %d", status)
	}

	var rotation protocol.RotateCredentialResponse

	if err := json.Unmarshal(data, &rotation); err != nil {
		t.Fatal(err)
	}

	if err := rotation.Validate(); err != nil {
		t.Fatal(err)
	}

	if rotation.Credential.ID == enrollment.Credential.ID {
		t.Fatal("rotation reused existing credential")
	}

	replacementClient := newAgentHTTPTestClient(
		t,
		serverCertificate.Leaf,
		tls.Certificate{
			Certificate: rotation.Credential.CertificateChain,
			PrivateKey:  nextKey,
		},
	)

	t.Log("activating replacement credential")

	status, data = postAgentTestRequest(
		t,
		replacementClient,
		server.URL,
		protocol.HelloPath,
		"",
		helloRequest,
	)

	if status != http.StatusOK {
		t.Fatalf("unexpected activation status: %d", status)
	}

	var reconnected protocol.HelloResponse

	if err := json.Unmarshal(data, &reconnected); err != nil {
		t.Fatal(err)
	}

	if reconnected.Identity != enrollment.Identity ||
		reconnected.SessionID == hello.SessionID {
		t.Fatal("unexpected replacement session")
	}

	t.Log("rejecting revoked previous credential")

	status, data = postAgentTestRequest(
		t,
		agentClient,
		server.URL,
		protocol.HeartbeatPath,
		"",
		heartbeat,
	)

	requireAgentHTTPError(
		t,
		status,
		data,
		http.StatusUnauthorized,
		protocol.TransportErrorUnauthorized,
	)

	t.Log("rejecting previous session with new credential")

	status, data = postAgentTestRequest(
		t,
		replacementClient,
		server.URL,
		protocol.HeartbeatPath,
		"",
		heartbeat,
	)

	requireAgentHTTPError(
		t,
		status,
		data,
		http.StatusConflict,
		protocol.TransportErrorInvalidSession,
	)

	heartbeat.Session = protocol.SessionRef{
		Version:   reconnected.Version,
		SessionID: reconnected.SessionID,
	}

	t.Log("accepting replacement credential and new session")

	status, _ = postAgentTestRequest(
		t,
		replacementClient,
		server.URL,
		protocol.HeartbeatPath,
		"",
		heartbeat,
	)

	if status != http.StatusOK {
		t.Fatal("replacement credential rejected")
	}

	t.Log("revoking agent through management service")

	_, err = f.service.RevokeAgent(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		enrollment.Identity.AgentID,
	)
	if err != nil {
		t.Fatal(err)
	}

	status, data = postAgentTestRequest(
		t,
		replacementClient,
		server.URL,
		protocol.HeartbeatPath,
		"",
		heartbeat,
	)

	requireAgentHTTPError(
		t,
		status,
		data,
		http.StatusUnauthorized,
		protocol.TransportErrorUnauthorized,
	)
}
