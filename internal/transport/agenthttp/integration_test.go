package agenthttp

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcommand"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcredential"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentenrollmenttoken"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/deploymenttarget"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

type agentHTTPFixture struct {
	ctx         context.Context
	store       *database.Store
	service     *agents.Service
	authority   *agentpki.Authority
	ownerID     uuid.UUID
	workspaceID uuid.UUID
	targetID    uuid.UUID
}

func newAgentHTTPFixture(t *testing.T) agentHTTPFixture {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")

	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsedURL, err := url.Parse(databaseURL)
	if err != nil || parsedURL.Path != "/swellfin_test" {
		t.Fatal("agent HTTP tests require swellfin_test database")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		90*time.Second,
	)
	t.Cleanup(cancel)

	store, err := database.Open(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	var databaseName string

	err = store.SQLDB().
		QueryRowContext(ctx, "SELECT current_database()").
		Scan(&databaseName)
	if err != nil {
		t.Fatal(err)
	}

	if databaseName != "swellfin_test" {
		t.Fatal("unexpected test database")
	}

	authority, err := agentpki.GenerateAuthority()
	if err != nil {
		t.Fatal(err)
	}

	f := agentHTTPFixture{
		ctx:         ctx,
		store:       store,
		service:     agents.NewService(store.Client, authority),
		authority:   authority,
		ownerID:     uuid.New(),
		workspaceID: uuid.New(),
		targetID:    uuid.New(),
	}

	t.Cleanup(func() {
		cleanupAgentHTTPFixture(t, f)
	})

	hash, err := security.HashPassword(
		"integration-test-password",
	)
	if err != nil {
		t.Fatal(err)
	}

	err = database.WithTx(
		ctx,
		store.Client,
		func(client *ent.Client) error {
			err := client.User.
				Create().
				SetID(f.ownerID).
				SetEmail(f.ownerID.String() + "@example.com").
				SetDisplayName("Agent HTTP Integration Test").
				SetPasswordHash(hash).
				Exec(ctx)
			if err != nil {
				return err
			}

			err = client.Workspace.
				Create().
				SetID(f.workspaceID).
				SetName("Agent HTTP Integration Test").
				SetSlug("test-" + f.workspaceID.String()).
				Exec(ctx)
			if err != nil {
				return err
			}

			err = client.WorkspaceMembership.
				Create().
				SetUserID(f.ownerID).
				SetWorkspaceID(f.workspaceID).
				SetRole(workspacemembership.RoleOwner).
				Exec(ctx)
			if err != nil {
				return err
			}

			return client.DeploymentTarget.
				Create().
				SetID(f.targetID).
				SetWorkspaceID(f.workspaceID).
				SetName("Agent HTTP Test Target").
				SetSlug("target-" + f.targetID.String()).
				SetProvider(deploymenttarget.ProviderDocker).
				Exec(ctx)
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	return f
}

func cleanupAgentHTTPFixture(
	t *testing.T,
	f agentHTTPFixture,
) {
	t.Helper()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)
	defer cancel()

	client := f.store.Client

	steps := []struct {
		name string
		run  func() error
	}{
		{
			"commands",
			func() error {
				_, err := client.AgentCommand.
					Delete().
					Where(
						agentcommand.HasAgentWith(
							agent.TargetIDEQ(f.targetID),
						),
					).
					Exec(ctx)

				return err
			},
		},
		{
			"credentials",
			func() error {
				_, err := client.AgentCredential.
					Delete().
					Where(
						agentcredential.HasAgentWith(
							agent.TargetIDEQ(f.targetID),
						),
					).
					Exec(ctx)

				return err
			},
		},
		{
			"agents",
			func() error {
				_, err := client.Agent.
					Delete().
					Where(agent.TargetIDEQ(f.targetID)).
					Exec(ctx)

				return err
			},
		},
		{
			"enrollment tokens",
			func() error {
				_, err := client.AgentEnrollmentToken.
					Delete().
					Where(
						agentenrollmenttoken.TargetIDEQ(f.targetID),
					).
					Exec(ctx)

				return err
			},
		},
		{
			"target",
			func() error {
				return client.DeploymentTarget.
					DeleteOneID(f.targetID).
					Exec(ctx)
			},
		},
		{
			"audit events",
			func() error {
				_, err := client.AuditEvent.
					Delete().
					Where(
						auditevent.WorkspaceIDEQ(f.workspaceID),
					).
					Exec(ctx)

				return err
			},
		},
		{
			"memberships",
			func() error {
				_, err := client.WorkspaceMembership.
					Delete().
					Where(
						workspacemembership.WorkspaceIDEQ(
							f.workspaceID,
						),
					).
					Exec(ctx)

				return err
			},
		},
		{
			"workspace",
			func() error {
				return client.Workspace.
					DeleteOneID(f.workspaceID).
					Exec(ctx)
			},
		},
		{
			"owner",
			func() error {
				return client.User.
					DeleteOneID(f.ownerID).
					Exec(ctx)
			},
		},
	}

	for _, step := range steps {
		err := step.run()

		if err != nil && !ent.IsNotFound(err) {
			t.Errorf(
				"cleanup %s: %v",
				step.name,
				err,
			)
		}
	}
}

func newAgentHTTPTestClient(
	t *testing.T,
	serverCertificate *x509.Certificate,
	certificates ...tls.Certificate,
) *http.Client {
	t.Helper()

	roots := x509.NewCertPool()
	roots.AddCert(serverCertificate)

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			RootCAs:      roots,
			Certificates: certificates,
			CurvePreferences: []tls.CurveID{
				tls.X25519MLKEM768,
			},
		},
	}

	t.Cleanup(transport.CloseIdleConnections)

	return &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
	}
}

func requireAgentHTTPError(
	t *testing.T,
	status int,
	data []byte,
	expectedStatus int,
	expectedCode protocol.TransportErrorCode,
) {
	t.Helper()

	if status != expectedStatus {
		t.Fatalf(
			"expected HTTP %d, got %d",
			expectedStatus,
			status,
		)
	}

	var response protocol.TransportErrorResponse

	err := json.Unmarshal(
		data,
		&response,
		json.RejectUnknownMembers(true),
	)
	if err != nil {
		t.Fatal(err)
	}

	if response.Code != expectedCode {
		t.Fatalf(
			"expected %s, got %s",
			expectedCode,
			response.Code,
		)
	}
}

func TestAgentHTTPIntegration(t *testing.T) {
	f := newAgentHTTPFixture(t)

	serverCertificate := newTestServerCertificate(t, nil)

	config, err := NewTLSConfig(
		serverCertificate,
		f.authority,
	)
	if err != nil {
		t.Fatal(err)
	}

	handler, err := NewHandler(f.service)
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
	defer clear(privateKey)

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
	defer clear(nextKey)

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
			PrivateKey:  ed25519.PrivateKey(nextKey),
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
