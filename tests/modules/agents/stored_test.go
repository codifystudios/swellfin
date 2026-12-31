package agents_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
	"github.com/codify-studios/swellfin/tests/apitest"
	"github.com/codify-studios/swellfin/tests/rowlock"
)

type fixture struct {
	*apitest.Env
	service   *agents.Service
	authority *agentpki.Authority
	targetID  uuid.UUID
}

func newFixture(t *testing.T) fixture {
	t.Helper()

	env := apitest.New(t, func(huma.API, *database.Store, *apitest.Events) {})

	authority, err := agentpki.GenerateAuthority()
	if err != nil {
		t.Fatal(err)
	}

	f := fixture{Env: env, service: agents.NewService(env.Store, authority), authority: authority, targetID: uuid.New()}

	err = env.Store.Session().ORM.WithContext(t.Context()).Create(&model.DeploymentTarget{
		ID: f.targetID, WorkspaceID: env.WorkspaceID, Name: "Stored", Slug: "stored", Provider: model.ProviderDocker,
	}).Error
	if err != nil {
		t.Fatal(err)
	}

	// Agents and their credentials keep the target from being deleted.
	t.Cleanup(func() {
		for _, statement := range []string{
			`DELETE FROM agent_commands WHERE agent_id IN (SELECT id FROM agents WHERE target_id = $1)`,
			`DELETE FROM agent_credentials WHERE agent_id IN (SELECT id FROM agents WHERE target_id = $1)`,
			`DELETE FROM agents WHERE target_id = $1`,
		} {
			if _, err := env.Store.SQLDB().ExecContext(context.Background(), statement, f.targetID); err != nil {
				t.Error(err)
			}
		}
	})

	return f
}

func (f fixture) token(t *testing.T, userID uuid.UUID) (agents.CreateEnrollmentTokenResult, error) {
	t.Helper()

	return f.service.CreateEnrollmentToken(t.Context(), userID, f.WorkspaceID, f.targetID, 0)
}

// connection is what the TLS server reports after it verified the certificate.
func (f fixture) connection(t *testing.T, credential protocol.Credential) *tls.ConnectionState {
	t.Helper()

	chain := make([]*x509.Certificate, len(credential.CertificateChain))
	for i, der := range credential.CertificateChain {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}

		chain[i] = certificate
	}

	return &tls.ConnectionState{
		HandshakeComplete: true,
		Version:           tls.VersionTLS13,
		PeerCertificates:  chain[:1],
		VerifiedChains:    [][]*x509.Certificate{chain},
	}
}

func enrollmentRequest(t *testing.T) protocol.EnrollmentRequest {
	t.Helper()

	_, csr, err := agentpki.GenerateKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}

	return protocol.EnrollmentRequest{SupportedVersions: protocol.SupportedVersions(), CSR: csr}
}

// waits fails unless the operation waits in a locking read of the table while
// another transaction holds the row.
func (f fixture) waits(t *testing.T, step, table, column string, id uuid.UUID, operation func() error) {
	t.Helper()

	// Updates of columns outside the keys pass a key share.
	err := rowlock.Run(t, f.Store.SQLDB(), rowlock.Contention{
		Hold:    "SELECT 1 FROM " + table + " WHERE " + column + " = $1 FOR KEY SHARE",
		Waiting: `SELECT % FROM "` + table + `"%FOR UPDATE`,
	}, id, operation)
	if err != nil {
		t.Fatalf("%s: %v", step, err)
	}
}

// The steps build on each other: every one locks what the one before stored.
func TestAgentChangesLockTheirRows(t *testing.T) {
	f := newFixture(t)

	var token agents.CreateEnrollmentTokenResult

	create := func(userID uuid.UUID) func() error {
		return func() error {
			var err error
			token, err = f.token(t, userID)

			return err
		}
	}

	f.waits(t, "creating a token locks the target", "deployment_targets", "id", f.targetID, create(f.OwnerID))
	f.waits(t, "creating a token locks the membership", "workspace_memberships", "user_id", f.AdminID, create(f.AdminID))
	f.waits(t, "replacing locks the open token", "agent_enrollment_tokens", "id", token.Metadata.ID, create(f.OwnerID))
	f.waits(t, "revoking locks the token", "agent_enrollment_tokens", "id", token.Metadata.ID, func() error {
		_, err := f.service.RevokeEnrollmentToken(t.Context(), f.OwnerID, f.WorkspaceID, f.targetID, token.Metadata.ID)

		return err
	})

	if err := create(f.OwnerID)(); err != nil {
		t.Fatal(err)
	}

	var enrolled protocol.EnrollmentResponse

	f.waits(t, "enrolling locks the token", "agent_enrollment_tokens", "id", token.Metadata.ID, func() error {
		var err error
		enrolled, err = f.service.Enroll(t.Context(), token.Token.Reveal(), enrollmentRequest(t))

		return err
	})

	connection := f.connection(t, enrolled.Credential)

	var session protocol.SessionRef

	hello := func(connection *tls.ConnectionState) func() error {
		return func() error {
			response, err := f.service.Hello(t.Context(), connection,
				protocol.HelloRequest{SupportedVersions: protocol.SupportedVersions(), AgentVersion: "test"})
			session = protocol.SessionRef{Version: response.Version, SessionID: response.SessionID}

			return err
		}
	}

	f.waits(t, "authenticating locks the agent", "agents", "id", enrolled.Identity.AgentID, hello(connection))
	f.waits(t, "authenticating locks the credential", "agent_credentials", "id", enrolled.Credential.ID, func() error {
		_, err := f.service.Heartbeat(t.Context(), connection, protocol.HeartbeatRequest{Session: session})

		return err
	})

	csr := enrollmentRequest(t).CSR

	var rotated protocol.RotateCredentialResponse

	rotate := func() error {
		var err error
		rotated, err = f.service.RotateCredential(t.Context(), connection,
			protocol.RotateCredentialRequest{Session: session, CSR: csr})

		return err
	}

	if err := rotate(); err != nil {
		t.Fatal(err)
	}

	f.waits(t, "rotating locks the pending credential", "agent_credentials", "id", rotated.Credential.ID, rotate)
	f.waits(t, "activating locks the active credential", "agent_credentials", "id", enrolled.Credential.ID,
		hello(f.connection(t, rotated.Credential)))

	revoke := func() error {
		_, err := f.service.RevokeAgent(t.Context(), f.OwnerID, f.WorkspaceID, f.targetID, enrolled.Identity.AgentID)

		return err
	}

	f.waits(t, "revoking locks the credentials", "agent_credentials", "id", rotated.Credential.ID, revoke)
}

func TestAgentRevocationAnswersWhatIsStored(t *testing.T) {
	f := newFixture(t)

	token, err := f.token(t, f.OwnerID)
	if err != nil {
		t.Fatal(err)
	}

	enrolled, err := f.service.Enroll(t.Context(), token.Token.Reveal(), enrollmentRequest(t))
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.service.Hello(t.Context(), f.connection(t, enrolled.Credential),
		protocol.HelloRequest{SupportedVersions: protocol.SupportedVersions(), AgentVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}

	summary, err := f.service.RevokeAgent(t.Context(), f.OwnerID, f.WorkspaceID, f.targetID, enrolled.Identity.AgentID)
	if err != nil {
		t.Fatal(err)
	}

	var stored model.Agent

	err = f.Store.Session().ORM.WithContext(t.Context()).Where("id = ?", enrolled.Identity.AgentID).Take(&stored).Error
	if err != nil {
		t.Fatal(err)
	}

	if stored.RevokedAt == nil || stored.SessionID != nil || stored.ProtocolVersion != nil || stored.SessionStartedAt != nil {
		t.Errorf("revoked agent keeps its session: %+v", stored)
	}

	if summary.ProtocolVersion != nil || summary.SessionStartedAt != nil || summary.AgentVersion != stored.AgentVersion ||
		summary.RevokedAt == nil || !summary.RevokedAt.Equal(*stored.RevokedAt) || !summary.UpdatedAt.Equal(stored.UpdatedAt) {
		t.Errorf("revocation answered %+v, stored is %+v", summary, stored)
	}
}

func TestAgentRotationReplacesAnExpiredCredential(t *testing.T) {
	f := newFixture(t)

	token, err := f.token(t, f.OwnerID)
	if err != nil {
		t.Fatal(err)
	}

	enrolled, err := f.service.Enroll(t.Context(), token.Token.Reveal(), enrollmentRequest(t))
	if err != nil {
		t.Fatal(err)
	}

	connection := f.connection(t, enrolled.Credential)

	hello, err := f.service.Hello(t.Context(), connection,
		protocol.HelloRequest{SupportedVersions: protocol.SupportedVersions(), AgentVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}

	rotate := func() uuid.UUID {
		t.Helper()

		response, err := f.service.RotateCredential(t.Context(), connection, protocol.RotateCredentialRequest{
			Session: protocol.SessionRef{Version: hello.Version, SessionID: hello.SessionID},
			CSR:     enrollmentRequest(t).CSR,
		})
		if err != nil {
			t.Fatal(err)
		}

		return response.Credential.ID
	}

	expired := rotate()
	past := time.Now().Add(-2 * time.Hour)

	_, err = f.Store.SQLDB().ExecContext(t.Context(),
		"UPDATE agent_credentials SET not_before = $1, created_at = $1, expires_at = $2 WHERE id = $3",
		past, past.Add(time.Hour), expired)
	if err != nil {
		t.Fatal(err)
	}

	replacement := rotate()

	for id, want := range map[uuid.UUID]model.CredentialState{
		expired: model.CredentialStateRevoked, replacement: model.CredentialStatePending,
	} {
		var stored model.AgentCredential

		if err := f.Store.Session().ORM.WithContext(t.Context()).Where("id = ?", id).Take(&stored).Error; err != nil {
			t.Fatal(err)
		}

		if stored.State != want {
			t.Errorf("credential is %s, want %s", stored.State, want)
		}
	}
}
