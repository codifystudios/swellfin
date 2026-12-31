package agents_test

import (
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func helloTestAgent(
	t *testing.T,
	f agentFixture,
	connection *tls.ConnectionState,
) protocol.HelloResponse {
	t.Helper()

	response, err := f.service.Hello(
		f.ctx,
		connection,
		protocol.HelloRequest{
			SupportedVersions: protocol.SupportedVersions(),
			AgentVersion:      "test",
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	return response
}

func testSessionRef(
	response protocol.HelloResponse,
) protocol.SessionRef {
	return protocol.SessionRef{
		Version:   response.Version,
		SessionID: response.SessionID,
	}
}

func createTestPendingConnection(
	t *testing.T,
	f agentFixture,
	identity protocol.Identity,
) (uuid.UUID, *tls.ConnectionState) {
	t.Helper()

	privateKey, request := newEnrollmentRequest(t)

	credentialID := uuid.New()
	now := time.Now().UTC().Truncate(time.Microsecond)

	issued, err := f.authority.Issue(
		request.CSR,
		agentpki.CertificateIdentity{
			Identity:     identity,
			CredentialID: credentialID,
		},
		now,
	)
	if err != nil {
		t.Fatal(err)
	}

	err = dbq.Insert(f.ctx, f.store.Session().ORM, &model.AgentCredential{
		ID:                   credentialID,
		AgentID:              identity.AgentID,
		State:                model.CredentialStatePending,
		CertificateDER:       issued.CertificateDER,
		Fingerprint:          issued.Fingerprint[:],
		PublicKeyFingerprint: issued.PublicKeyFingerprint[:],
		IssuerFingerprint:    issued.IssuerFingerprint[:],
		NotBefore:            issued.NotBefore,
		ExpiresAt:            issued.ExpiresAt,
		CreatedAt:            now,
	})
	if err != nil {
		t.Fatal(err)
	}

	connection := testAgentTLSConnection(
		t,
		f,
		privateKey,
		protocol.Credential{
			ID: credentialID,
			CertificateChain: [][]byte{
				issued.CertificateDER,
				f.authority.CertificateDER(),
			},
			ExpiresAt: issued.ExpiresAt,
		},
	)

	return credentialID, connection
}

func requireHeartbeatRejected(
	t *testing.T,
	f agentFixture,
	connection *tls.ConnectionState,
	session protocol.SessionRef,
	expectedErr error,
) {
	t.Helper()

	response, err := f.service.Heartbeat(
		f.ctx,
		connection,
		protocol.HeartbeatRequest{
			Session: session,
		},
	)

	if !errors.Is(err, expectedErr) {
		t.Fatalf(
			"expected %v, got %v",
			expectedErr,
			err,
		)
	}

	if !response.ServerTime.IsZero() {
		t.Fatal("rejected heartbeat returned server time")
	}
}

func TestAgentSessionLifecycle(t *testing.T) {
	f := newAgentFixture(t)

	enrollment, connection := createAuthenticatedTestAgent(t, f)

	now := time.Now().UTC().Truncate(time.Microsecond)

	f.guard.Now = func() time.Time {
		return now
	}

	t.Log("rejecting heartbeat before session establishment")

	requireHeartbeatRejected(
		t,
		f,
		connection,
		protocol.SessionRef{
			Version:   protocol.CurrentVersion,
			SessionID: uuid.New(),
		},
		agents.ErrInvalidSession,
	)

	t.Log("establishing agent session")

	first := helloTestAgent(t, f, connection)

	if first.SessionID == uuid.Nil ||
		first.Version != protocol.CurrentVersion ||
		first.Identity != enrollment.Identity {
		t.Fatal("unexpected hello response")
	}

	if first.HeartbeatIntervalSeconds != int(
		protocol.HeartbeatInterval.Seconds(),
	) {
		t.Fatal("unexpected heartbeat interval")
	}

	if first.Transport.TLSVersion != tls.VersionTLS13 ||
		first.Transport.KeyExchangeGroup != uint16(connection.CurveID) {
		t.Fatal("unexpected negotiated transport")
	}

	record, err := dbq.Get[model.Agent](f.ctx, f.store.Session().ORM, enrollment.Identity.AgentID)
	if err != nil {
		t.Fatal(err)
	}

	if record.SessionID == nil ||
		*record.SessionID != first.SessionID ||
		record.ProtocolVersion == nil ||
		*record.ProtocolVersion != int(first.Version) ||
		record.AgentVersion != "test" ||
		record.SessionStartedAt == nil ||
		!record.SessionStartedAt.Equal(now) ||
		record.LastSeenAt == nil ||
		!record.LastSeenAt.Equal(now) {
		t.Fatal("unexpected persisted session state")
	}

	t.Log("updating heartbeat timestamp")

	now = now.Add(protocol.HeartbeatInterval)

	heartbeat, err := f.service.Heartbeat(
		f.ctx,
		connection,
		protocol.HeartbeatRequest{
			Session: testSessionRef(first),
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	if !heartbeat.ServerTime.Equal(now) {
		t.Fatal("unexpected heartbeat server time")
	}

	record, err = dbq.Get[model.Agent](f.ctx, f.store.Session().ORM, enrollment.Identity.AgentID)
	if err != nil {
		t.Fatal(err)
	}

	if record.LastSeenAt == nil ||
		!record.LastSeenAt.Equal(now) {
		t.Fatal("last seen timestamp was not updated")
	}

	t.Log("reconnecting agent")

	second := helloTestAgent(t, f, connection)

	if second.SessionID == first.SessionID {
		t.Fatal("reconnect reused previous session")
	}

	requireHeartbeatRejected(
		t,
		f,
		connection,
		testSessionRef(first),
		agents.ErrInvalidSession,
	)

	t.Log("rejecting unknown session identifiers")

	requireHeartbeatRejected(
		t,
		f,
		connection,
		protocol.SessionRef{
			Version:   protocol.CurrentVersion,
			SessionID: uuid.New(),
		},
		agents.ErrInvalidSession,
	)

	t.Log("rejecting expired session at timeout boundary")

	now = now.Add(agents.SessionIdleTimeout)

	requireHeartbeatRejected(
		t,
		f,
		connection,
		testSessionRef(second),
		agents.ErrInvalidSession,
	)

	t.Log("reconnecting after session expiration")

	third := helloTestAgent(t, f, connection)

	if third.SessionID == second.SessionID {
		t.Fatal("expired session was reused")
	}

	_, err = f.service.Heartbeat(
		f.ctx,
		connection,
		protocol.HeartbeatRequest{
			Session: testSessionRef(third),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
}

func TestAgentSessionIsolation(t *testing.T) {
	f := newAgentFixture(t)

	_, firstConnection := createAuthenticatedTestAgent(t, f)

	first := helloTestAgent(t, f, firstConnection)

	token := createTestEnrollmentToken(
		t,
		f,
		f.outsiderID,
		f.foreignWorkspaceID,
		f.foreignTargetID,
		agents.DefaultEnrollmentTokenTTL,
	)

	privateKey, request := newEnrollmentRequest(t)

	enrolled, err := f.service.Enroll(
		f.ctx,
		token.Token.Reveal(),
		request,
	)
	if err != nil {
		t.Fatal(err)
	}

	secondConnection := testAgentTLSConnection(
		t,
		f,
		privateKey,
		enrolled.Credential,
	)

	second := helloTestAgent(t, f, secondConnection)

	t.Log("rejecting session from another workspace")

	requireHeartbeatRejected(
		t,
		f,
		firstConnection,
		testSessionRef(second),
		agents.ErrInvalidSession,
	)

	requireHeartbeatRejected(
		t,
		f,
		secondConnection,
		testSessionRef(first),
		agents.ErrInvalidSession,
	)
}
