package agents_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/agents/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func createPendingTestCredential(
	t *testing.T,
	f agentFixture,
	identity protocol.Identity,
) uuid.UUID {
	t.Helper()

	_, request := newEnrollmentRequest(t)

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

	return credentialID
}

func TestAgentRevocationAuthorization(t *testing.T) {
	f := newAgentFixture(t)

	response, connection := createAuthenticatedTestAgent(t, f)

	tests := []struct {
		name        string
		userID      uuid.UUID
		workspaceID uuid.UUID
		targetID    uuid.UUID
		agentID     uuid.UUID
		expectedErr error
	}{
		{
			"member",
			f.memberID,
			f.workspaceID,
			f.targetID,
			response.Identity.AgentID,
			agents.ErrAccessDenied,
		},
		{
			"viewer",
			f.viewerID,
			f.workspaceID,
			f.targetID,
			response.Identity.AgentID,
			agents.ErrAccessDenied,
		},
		{
			"outsider",
			f.outsiderID,
			f.workspaceID,
			f.targetID,
			response.Identity.AgentID,
			agents.ErrAccessDenied,
		},
		{
			"foreign workspace",
			f.ownerID,
			f.foreignWorkspaceID,
			f.targetID,
			response.Identity.AgentID,
			agents.ErrTargetNotFound,
		},
		{
			"foreign target",
			f.ownerID,
			f.foreignWorkspaceID,
			f.foreignTargetID,
			response.Identity.AgentID,
			agents.ErrAgentNotFound,
		},
		{
			"unknown agent",
			f.ownerID,
			f.workspaceID,
			f.targetID,
			uuid.New(),
			agents.ErrAgentNotFound,
		},
		{
			"missing agent",
			f.ownerID,
			f.workspaceID,
			f.targetID,
			uuid.Nil,
			agents.ErrInvalidInput,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := f.service.RevokeAgent(
				f.ctx,
				test.userID,
				test.workspaceID,
				test.targetID,
				test.agentID,
			)

			if !errors.Is(err, test.expectedErr) {
				t.Fatalf(
					"expected %v, got %v",
					test.expectedErr,
					err,
				)
			}

			if result.Identity.AgentID != uuid.Nil {
				t.Fatal("unauthorized response contained an agent")
			}
		})
	}

	t.Log("verifying that rejected revocations changed nothing")

	err := f.guard.WithAuthenticatedAgent(
		f.ctx,
		connection,
		false,
		func(
			_ database.Tx,
			_ access.Authenticated,
		) error {
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
}

func TestAgentRevocationIntegration(t *testing.T) {
	f := newAgentFixture(t)

	response, connection := createAuthenticatedTestAgent(t, f)

	pendingID := createPendingTestCredential(
		t,
		f,
		response.Identity,
	)

	setTestAgentSession(t, f, response.Identity.AgentID)

	t.Log("revoking agent and all credentials as admin")

	result, err := f.service.RevokeAgent(
		f.ctx,
		f.adminID,
		f.workspaceID,
		f.targetID,
		response.Identity.AgentID,
	)
	if err != nil {
		t.Fatal(err)
	}

	if result.RevokedAt == nil {
		t.Fatal("agent was not revoked")
	}

	if result.ProtocolVersion != nil ||
		result.SessionStartedAt != nil {
		t.Fatal("agent session was not cleared")
	}

	record, err := dbq.Get[model.Agent](f.ctx, f.store.Session().ORM, response.Identity.AgentID)
	if err != nil {
		t.Fatal(err)
	}

	if record.SessionID != nil ||
		record.ProtocolVersion != nil ||
		record.SessionStartedAt != nil ||
		record.RevokedAt == nil {
		t.Fatal("unexpected persisted agent state")
	}

	if record.LastSeenAt == nil {
		t.Fatal("historical last seen timestamp was removed")
	}

	for _, id := range []uuid.UUID{
		response.Credential.ID,
		pendingID,
	} {
		credential, err := dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, id)
		if err != nil {
			t.Fatal(err)
		}

		if credential.State != model.CredentialStateRevoked ||
			credential.RevokedAt == nil {
			t.Fatal("credential was not revoked")
		}

		if !credential.RevokedAt.Equal(*result.RevokedAt) {
			t.Fatal("unexpected credential revocation timestamp")
		}
	}

	requireAgentAuthenticationRejected(
		t,
		f,
		connection,
		false,
		agents.ErrAgentRevoked,
	)

	events, err := dbq.All[model.AuditEvent](f.store.Session().ORM.WithContext(f.ctx).Where("workspace_id = ? AND action IN ?", f.workspaceID, []any{string(audit.ActionAgentRevoked), string(audit.ActionAgentCredentialRevoked)}))
	if err != nil {
		t.Fatal(err)
	}

	if len(events) != 3 {
		t.Fatalf("expected 3 audit events, got %d", len(events))
	}

	var requestID uuid.UUID

	resourceIDs := make(map[uuid.UUID]bool)

	for _, event := range events {
		if event.ActorType != model.ActorTypeUser ||
			event.ActorID == nil ||
			*event.ActorID != f.adminID ||
			event.Outcome != model.OutcomeSuccess ||
			event.RequestID == nil ||
			*event.RequestID == uuid.Nil ||
			event.ResourceID == nil {
			t.Fatal("unexpected revocation audit event")
		}

		if requestID == uuid.Nil {
			requestID = *event.RequestID
		}

		if *event.RequestID != requestID {
			t.Fatal("revocation audit events are not correlated")
		}

		resourceIDs[*event.ResourceID] = true
	}

	for _, id := range []uuid.UUID{
		response.Identity.AgentID,
		response.Credential.ID,
		pendingID,
	} {
		if !resourceIDs[id] {
			t.Fatal("missing resource audit event")
		}
	}

	t.Log("creating a replacement enrollment token")

	replacement := createTestEnrollmentToken(
		t,
		f,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		agents.DefaultEnrollmentTokenTTL,
	)

	t.Log("verifying idempotent revocation")

	repeated, err := f.service.RevokeAgent(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		response.Identity.AgentID,
	)
	if err != nil {
		t.Fatal(err)
	}

	if repeated.RevokedAt == nil ||
		!repeated.RevokedAt.Equal(*result.RevokedAt) {
		t.Fatal("repeated revocation changed the timestamp")
	}

	count, err := dbq.Count[model.AuditEvent](f.store.Session().ORM.WithContext(f.ctx).Where("workspace_id = ? AND action IN ?", f.workspaceID, []any{string(audit.ActionAgentRevoked), string(audit.ActionAgentCredentialRevoked)}))
	if err != nil {
		t.Fatal(err)
	}

	if count != 3 {
		t.Fatal("repeated revocation created new audit events")
	}

	token, err := dbq.Get[model.AgentEnrollmentToken](f.ctx, f.store.Session().ORM, replacement.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}

	if token.RevokedAt != nil || token.ConsumedAt != nil {
		t.Fatal("replacement enrollment token was invalidated")
	}

	t.Log("enrolling and authenticating the replacement agent")

	privateKey, request := newEnrollmentRequest(t)

	enrolled, err := f.service.Enroll(
		f.ctx,
		replacement.Token.Reveal(),
		request,
	)
	if err != nil {
		t.Fatal(err)
	}

	if enrolled.Identity.AgentID == response.Identity.AgentID {
		t.Fatal("replacement reused revoked agent identity")
	}

	replacementConnection := testAgentTLSConnection(
		t,
		f,
		privateKey,
		enrolled.Credential,
	)

	err = f.guard.WithAuthenticatedAgent(
		f.ctx,
		replacementConnection,
		false,
		func(
			_ database.Tx,
			auth access.Authenticated,
		) error {
			if auth.Agent.ID != enrolled.Identity.AgentID {
				t.Fatal("unexpected replacement agent")
			}

			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	requireAgentAuthenticationRejected(
		t,
		f,
		connection,
		false,
		agents.ErrAgentRevoked,
	)
}
