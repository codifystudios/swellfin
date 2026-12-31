package agenthttp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
	"github.com/codify-studios/swellfin/tests/dbq"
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
		service:     agents.NewService(store, authority),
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

	err = store.InTx(ctx, nil, func(tx database.Tx) error {
		client := tx.ORM

		err := dbq.Insert(ctx, client, &model.User{
			ID:           f.ownerID,
			Email:        f.ownerID.String() + "@example.com",
			DisplayName:  "Agent HTTP Integration Test",
			PasswordHash: hash,
			IsActive:     true,
		})
		if err != nil {
			return err
		}

		err = dbq.Insert(ctx, client, &model.Workspace{
			ID:   f.workspaceID,
			Name: "Agent HTTP Integration Test",
			Slug: "test-" + f.workspaceID.String(),
		})
		if err != nil {
			return err
		}

		err = dbq.Insert(ctx, client, &model.WorkspaceMembership{
			UserID:      f.ownerID,
			WorkspaceID: f.workspaceID,
			Role:        model.RoleOwner,
			ID:          uuid.New(),
		})
		if err != nil {
			return err
		}

		return dbq.Insert(ctx, client, &model.DeploymentTarget{
			ID:          f.targetID,
			WorkspaceID: f.workspaceID,
			Name:        "Agent HTTP Test Target",
			Slug:        "target-" + f.targetID.String(),
			Provider:    model.ProviderDocker,
		})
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

	client := f.store.Session().ORM

	steps := []struct {
		name string
		run  func() error
	}{
		{
			"commands",
			func() error {
				_, err := dbq.Delete[model.AgentCommand](client.WithContext(ctx).
					Where("agent_id IN (SELECT id FROM agents WHERE target_id = ?)", f.targetID))

				return err
			},
		},
		{
			"credentials",
			func() error {
				_, err := dbq.Delete[model.AgentCredential](client.WithContext(ctx).
					Where("agent_id IN (SELECT id FROM agents WHERE target_id = ?)", f.targetID))

				return err
			},
		},
		{
			"agents",
			func() error {
				_, err := dbq.Delete[model.Agent](client.WithContext(ctx).Where("target_id = ?", f.targetID))

				return err
			},
		},
		{
			"enrollment tokens",
			func() error {
				_, err := dbq.Delete[model.AgentEnrollmentToken](client.WithContext(ctx).Where("target_id = ?", f.targetID))

				return err
			},
		},
		{
			"target",
			func() error {
				return dbq.DeleteByID[model.DeploymentTarget](ctx, client, f.targetID)
			},
		},
		{
			"audit events",
			func() error {
				_, err := dbq.Delete[model.AuditEvent](client.WithContext(ctx).Where("workspace_id = ?", f.workspaceID))

				return err
			},
		},
		{
			"memberships",
			func() error {
				_, err := dbq.Delete[model.WorkspaceMembership](client.WithContext(ctx).Where("workspace_id = ?", f.workspaceID))

				return err
			},
		},
		{
			"workspace",
			func() error {
				return dbq.DeleteByID[model.Workspace](ctx, client, f.workspaceID)
			},
		},
		{
			"owner",
			func() error {
				return dbq.DeleteByID[model.User](ctx, client, f.ownerID)
			},
		},
	}

	for _, step := range steps {
		err := step.run()

		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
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
