package agents_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func TestEnrollmentTokenAuthorization(t *testing.T) {
	f := newAgentFixture(t)

	tests := []struct {
		name        string
		userID      uuid.UUID
		workspaceID uuid.UUID
		targetID    uuid.UUID
		ttl         time.Duration
		expectedErr error
	}{
		{
			"member",
			f.memberID,
			f.workspaceID,
			f.targetID,
			0,
			agents.ErrAccessDenied,
		},
		{
			"viewer",
			f.viewerID,
			f.workspaceID,
			f.targetID,
			0,
			agents.ErrAccessDenied,
		},
		{
			"outsider",
			f.outsiderID,
			f.workspaceID,
			f.targetID,
			0,
			agents.ErrAccessDenied,
		},
		{
			"foreign_target",
			f.ownerID,
			f.workspaceID,
			f.foreignTargetID,
			0,
			agents.ErrTargetNotFound,
		},
		{
			"archived_target",
			f.ownerID,
			f.workspaceID,
			f.archivedTargetID,
			0,
			agents.ErrTargetArchived,
		},
		{
			"missing_target",
			f.ownerID,
			f.workspaceID,
			uuid.Nil,
			0,
			agents.ErrInvalidInput,
		},
		{
			"negative_ttl",
			f.ownerID,
			f.workspaceID,
			f.targetID,
			-time.Minute,
			agents.ErrInvalidInput,
		},
		{
			"short_ttl",
			f.ownerID,
			f.workspaceID,
			f.targetID,
			time.Millisecond,
			agents.ErrInvalidInput,
		},
		{
			"oversized_ttl",
			f.ownerID,
			f.workspaceID,
			f.targetID,
			16 * time.Minute,
			agents.ErrInvalidInput,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := f.service.CreateEnrollmentToken(
				f.ctx,
				test.userID,
				test.workspaceID,
				test.targetID,
				test.ttl,
			)

			if !errors.Is(err, test.expectedErr) {
				t.Fatalf(
					"expected %v, got %v",
					test.expectedErr,
					err,
				)
			}

			if result.Metadata.ID != uuid.Nil ||
				result.Token.Reveal() != "" {
				t.Fatal("failed request returned token data")
			}
		})
	}

	count, err := dbq.Count[model.AgentEnrollmentToken](f.store.Session().ORM.WithContext(f.ctx).Where("target_id IN ?", []any{f.targetID, f.foreignTargetID, f.archivedTargetID}))
	if err != nil {
		t.Fatal(err)
	}

	if count != 0 {
		t.Fatal("unauthorized requests persisted tokens")
	}
}

func TestEnrollmentTokenLifecycle(t *testing.T) {
	f := newAgentFixture(t)

	t.Log("creating enrollment token")

	first, err := f.service.CreateEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}

	if first.Metadata.ID == uuid.Nil ||
		first.Metadata.WorkspaceID != f.workspaceID ||
		first.Metadata.TargetID != f.targetID ||
		first.Metadata.CreatedBy != f.ownerID {
		t.Fatal("unexpected enrollment token metadata")
	}

	if first.Metadata.ExpiresAt.Sub(
		first.Metadata.CreatedAt,
	) != agents.DefaultEnrollmentTokenTTL {
		t.Fatal("unexpected default token lifetime")
	}

	t.Log("verifying persisted token hash")

	record, err := dbq.Get[model.AgentEnrollmentToken](f.ctx, f.store.Session().ORM, first.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}

	digest, err := security.HashEnrollmentToken(
		first.Token.Reveal(),
	)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(record.TokenHash, digest[:]) {
		t.Fatal("stored token hash does not match")
	}

	t.Log("verifying JSON token redaction")

	payload, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(
		payload,
		[]byte(first.Token.Reveal()),
	) || bytes.Contains(payload, []byte(`"token":`)) {
		t.Fatal("enrollment token leaked into JSON")
	}

	createdEvent := findTokenAuditEvent(
		t,
		f,
		first.Metadata.ID,
		audit.ActionAgentEnrollmentTokenCreated,
	)

	if createdEvent.ActorID == nil ||
		*createdEvent.ActorID != f.ownerID {
		t.Fatal("unexpected audit actor")
	}

	t.Log("rejecting unauthorized token revocation")

	_, err = f.service.RevokeEnrollmentToken(
		f.ctx,
		f.memberID,
		f.workspaceID,
		f.targetID,
		first.Metadata.ID,
	)

	if !errors.Is(err, agents.ErrAccessDenied) {
		t.Fatalf("expected access denied, got %v", err)
	}

	t.Log("rejecting cross-workspace token revocation")

	_, err = f.service.RevokeEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.foreignWorkspaceID,
		f.foreignTargetID,
		first.Metadata.ID,
	)

	if !errors.Is(err, agents.ErrInvalidEnrollmentToken) {
		t.Fatalf("expected invalid token, got %v", err)
	}

	t.Log("replacing token as workspace admin")

	second, err := f.service.CreateEnrollmentToken(
		f.ctx,
		f.adminID,
		f.workspaceID,
		f.targetID,
		agents.MaxEnrollmentTokenTTL,
	)
	if err != nil {
		t.Fatal(err)
	}

	if first.Metadata.ID == second.Metadata.ID ||
		first.Token.Reveal() == second.Token.Reveal() {
		t.Fatal("token replacement reused a credential")
	}

	if second.Metadata.ExpiresAt.Sub(
		second.Metadata.CreatedAt,
	) != agents.MaxEnrollmentTokenTTL {
		t.Fatal("unexpected maximum token lifetime")
	}

	previous, err := dbq.Get[model.AgentEnrollmentToken](f.ctx, f.store.Session().ORM, first.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}

	if previous.RevokedAt == nil ||
		previous.ConsumedAt != nil {
		t.Fatal("previous token was not revoked")
	}

	revokedEvent := findTokenAuditEvent(
		t,
		f,
		first.Metadata.ID,
		audit.ActionAgentEnrollmentTokenRevoked,
	)

	replacementEvent := findTokenAuditEvent(
		t,
		f,
		second.Metadata.ID,
		audit.ActionAgentEnrollmentTokenCreated,
	)

	if revokedEvent.RequestID == nil ||
		replacementEvent.RequestID == nil ||
		*revokedEvent.RequestID != *replacementEvent.RequestID {
		t.Fatal("replacement audit events have different request IDs")
	}

	t.Log("revoking active enrollment token")

	revoked, err := f.service.RevokeEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		second.Metadata.ID,
	)
	if err != nil {
		t.Fatal(err)
	}

	if revoked.RevokedAt == nil ||
		revoked.ConsumedAt != nil {
		t.Fatal("token was not revoked")
	}

	t.Log("verifying idempotent revocation")

	repeated, err := f.service.RevokeEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		second.Metadata.ID,
	)
	if err != nil {
		t.Fatal(err)
	}

	if repeated.RevokedAt == nil ||
		!repeated.RevokedAt.Equal(*revoked.RevokedAt) {
		t.Fatal("repeated revocation changed the timestamp")
	}

	// Only() also verifies that exactly one revocation
	// audit event exists for the second token.
	findTokenAuditEvent(
		t,
		f,
		second.Metadata.ID,
		audit.ActionAgentEnrollmentTokenRevoked,
	)

	remaining, err := dbq.Count[model.AgentEnrollmentToken](f.store.Session().ORM.WithContext(f.ctx).Where("target_id = ? AND consumed_at IS NULL AND revoked_at IS NULL", f.targetID))
	if err != nil {
		t.Fatal(err)
	}

	if remaining != 0 {
		t.Fatal("unrevoked enrollment tokens remain")
	}
}

func TestEnrollmentTokenExpiredReplacement(t *testing.T) {
	f := newAgentFixture(t)

	now := time.Now().UTC().Truncate(time.Microsecond)

	f.guard.Now = func() time.Time {
		return now
	}

	first, err := f.service.CreateEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}

	now = now.Add(2 * time.Minute)

	second, err := f.service.CreateEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}

	if second.Metadata.ID == first.Metadata.ID {
		t.Fatal("expired token was reused")
	}

	previous, err := dbq.Get[model.AgentEnrollmentToken](f.ctx, f.store.Session().ORM, first.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}

	if previous.RevokedAt == nil {
		t.Fatal("expired token was not revoked")
	}
}

func TestEnrollmentTokenConsumedRevocation(t *testing.T) {
	f := newAgentFixture(t)

	token, err := f.service.CreateEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate token consumption until the enrollment
	// service itself has been implemented.
	err = dbq.Set[model.AgentEnrollmentToken](f.ctx, f.store.Session().ORM, token.Metadata.ID, map[string]any{
		"consumed_at": token.Metadata.CreatedAt,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.service.RevokeEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		token.Metadata.ID,
	)

	if !errors.Is(err, agents.ErrInvalidEnrollmentToken) {
		t.Fatalf("expected invalid token, got %v", err)
	}
}

func TestEnrollmentTokenAlreadyEnrolledTarget(t *testing.T) {
	f := newAgentFixture(t)

	err := dbq.Insert(f.ctx, f.store.Session().ORM, &model.Agent{
		TargetID: f.targetID,
		ID:       uuid.New(),
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = f.service.CreateEnrollmentToken(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		0,
	)

	if !errors.Is(err, agents.ErrAgentAlreadyEnrolled) {
		t.Fatalf("expected enrolled target error, got %v", err)
	}
}

func findTokenAuditEvent(
	t *testing.T,
	f agentFixture,
	tokenID uuid.UUID,
	action audit.Action,
) *model.AuditEvent {
	t.Helper()

	event, err := dbq.Only[model.AuditEvent](f.store.Session().ORM.WithContext(f.ctx).Where("workspace_id = ? AND resource_id = ? AND action = ? AND resource_type = ?", f.workspaceID, tokenID, string(action), string(audit.ResourceAgentEnrollmentToken)))
	if err != nil {
		t.Fatal(err)
	}

	if event.RequestID == nil ||
		*event.RequestID == uuid.Nil {
		t.Fatal("audit event is missing request ID")
	}

	return event
}
