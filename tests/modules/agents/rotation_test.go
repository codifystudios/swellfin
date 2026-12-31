package agents_test

import (
	"bytes"
	"crypto/tls"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func requireRotationRejected(
	t *testing.T,
	f agentFixture,
	connection *tls.ConnectionState,
	request protocol.RotateCredentialRequest,
	expectedErr error,
) {
	t.Helper()

	response, err := f.service.RotateCredential(
		f.ctx,
		connection,
		request,
	)

	if !errors.Is(err, expectedErr) {
		t.Fatalf(
			"expected %v, got %v",
			expectedErr,
			err,
		)
	}

	if response.Credential.ID != uuid.Nil ||
		len(response.Credential.CertificateChain) != 0 {
		t.Fatal("rejected rotation returned a credential")
	}
}

func TestAgentRotationIntegration(t *testing.T) {
	f := newAgentFixture(t)

	token := createTestEnrollmentToken(
		t,
		f,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		agents.DefaultEnrollmentTokenTTL,
	)

	oldKey, enrollmentRequest := newEnrollmentRequest(t)

	enrollment, err := f.service.Enroll(
		f.ctx,
		token.Token.Reveal(),
		enrollmentRequest,
	)
	if err != nil {
		t.Fatal(err)
	}

	activeConnection := testAgentTLSConnection(
		t,
		f,
		oldKey,
		enrollment.Credential,
	)

	first := helloTestAgent(t, f, activeConnection)

	newKey, nextRequest := newEnrollmentRequest(t)

	request := protocol.RotateCredentialRequest{
		Session: testSessionRef(first),
		CSR:     nextRequest.CSR,
	}

	t.Log("rejecting invalid rotation session")

	invalidSession := request
	invalidSession.Session.SessionID = uuid.New()

	requireRotationRejected(
		t,
		f,
		activeConnection,
		invalidSession,
		agents.ErrInvalidSession,
	)

	t.Log("rejecting reuse of active public key")

	reusedKey := request
	reusedKey.CSR = enrollmentRequest.CSR

	requireRotationRejected(
		t,
		f,
		activeConnection,
		reusedKey,
		agents.ErrInvalidCredential,
	)

	t.Log("rejecting malformed CSR")

	invalidCSR := request
	invalidCSR.CSR = []byte("invalid CSR")

	requireRotationRejected(
		t,
		f,
		activeConnection,
		invalidCSR,
		agents.ErrInvalidCredential,
	)

	t.Log("issuing pending replacement credential")

	rotated, err := f.service.RotateCredential(
		f.ctx,
		activeConnection,
		request,
	)
	if err != nil {
		t.Fatal(err)
	}

	if rotated.Credential.ID == uuid.Nil ||
		rotated.Credential.ID == enrollment.Credential.ID {
		t.Fatal("unexpected replacement credential ID")
	}

	pending, err := dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, rotated.Credential.ID)
	if err != nil {
		t.Fatal(err)
	}

	if pending.AgentID != enrollment.Identity.AgentID ||
		pending.State != model.CredentialStatePending ||
		pending.ActivatedAt != nil ||
		pending.RevokedAt != nil {
		t.Fatal("unexpected pending credential state")
	}

	previous, err := dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, enrollment.Credential.ID)
	if err != nil {
		t.Fatal(err)
	}

	if previous.State != model.CredentialStateActive ||
		previous.RevokedAt != nil {
		t.Fatal("previous credential was revoked too early")
	}

	t.Log("verifying existing session remains usable")

	_, err = f.service.Heartbeat(
		f.ctx,
		activeConnection,
		protocol.HeartbeatRequest{
			Session: testSessionRef(first),
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Log("retrying rotation after reconnect")

	reconnected := helloTestAgent(t, f, activeConnection)

	request.Session = testSessionRef(reconnected)

	repeated, err := f.service.RotateCredential(
		f.ctx,
		activeConnection,
		request,
	)
	if err != nil {
		t.Fatal(err)
	}

	if repeated.Credential.ID != rotated.Credential.ID ||
		!repeated.Credential.ExpiresAt.Equal(
			rotated.Credential.ExpiresAt,
		) {
		t.Fatal("rotation retry returned a different credential")
	}

	if len(repeated.Credential.CertificateChain) !=
		len(rotated.Credential.CertificateChain) {
		t.Fatal("rotation retry changed certificate chain")
	}

	for i := range rotated.Credential.CertificateChain {
		if !bytes.Equal(
			rotated.Credential.CertificateChain[i],
			repeated.Credential.CertificateChain[i],
		) {
			t.Fatal("rotation retry changed certificate bytes")
		}
	}

	t.Log("rejecting another rotation while pending")

	_, competingRequest := newEnrollmentRequest(t)

	requireRotationRejected(
		t,
		f,
		activeConnection,
		protocol.RotateCredentialRequest{
			Session: request.Session,
			CSR:     competingRequest.CSR,
		},
		agents.ErrCredentialRotationPending,
	)

	count, err := dbq.Count[model.AgentCredential](f.store.Session().ORM.WithContext(f.ctx).Where("agent_id = ? AND state = ?", enrollment.Identity.AgentID, model.CredentialStatePending))
	if err != nil {
		t.Fatal(err)
	}

	if count != 1 {
		t.Fatalf("expected one pending credential, got %d", count)
	}

	auditCount, err := dbq.Count[model.AuditEvent](f.store.Session().ORM.WithContext(f.ctx).Where("workspace_id = ? AND resource_id = ? AND action = ?", f.workspaceID, rotated.Credential.ID, string(audit.ActionAgentCredentialIssued)))
	if err != nil {
		t.Fatal(err)
	}

	if auditCount != 1 {
		t.Fatal("rotation issued duplicate audit events")
	}

	t.Log("authenticating with replacement certificate")

	replacementConnection := testAgentTLSConnection(
		t,
		f,
		newKey,
		rotated.Credential,
	)

	requireHeartbeatRejected(
		t,
		f,
		replacementConnection,
		request.Session,
		agents.ErrInvalidCredential,
	)

	t.Log("activating rotated credential")

	activated := helloTestAgent(t, f, replacementConnection)

	if activated.Identity != enrollment.Identity ||
		activated.SessionID == reconnected.SessionID {
		t.Fatal("unexpected rotated session")
	}

	previous, err = dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, enrollment.Credential.ID)
	if err != nil {
		t.Fatal(err)
	}

	if previous.State != model.CredentialStateRevoked ||
		previous.RevokedAt == nil {
		t.Fatal("old credential was not revoked")
	}

	current, err := dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, rotated.Credential.ID)
	if err != nil {
		t.Fatal(err)
	}

	if current.State != model.CredentialStateActive ||
		current.ActivatedAt == nil {
		t.Fatal("replacement credential was not activated")
	}

	requireRotationRejected(
		t,
		f,
		activeConnection,
		request,
		agents.ErrInvalidCredential,
	)

	_, err = f.service.Heartbeat(
		f.ctx,
		replacementConnection,
		protocol.HeartbeatRequest{
			Session: testSessionRef(activated),
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Log("rejecting reuse of historical revoked key")

	requireRotationRejected(
		t,
		f,
		replacementConnection,
		protocol.RotateCredentialRequest{
			Session: testSessionRef(activated),
			CSR:     enrollmentRequest.CSR,
		},
		agents.ErrInvalidCredential,
	)
}
