package agents_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func enrollCommandTestAgent(
	t *testing.T,
	f agentFixture,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
) protocol.EnrollmentResponse {
	t.Helper()

	token := createTestEnrollmentToken(
		t,
		f,
		userID,
		workspaceID,
		targetID,
		agents.DefaultEnrollmentTokenTTL,
	)

	_, request := newEnrollmentRequest(t)

	response, err := f.service.Enroll(
		f.ctx,
		token.Token.Reveal(),
		request,
	)
	if err != nil {
		t.Fatal(err)
	}

	return response
}

func TestAgentCommandEnqueueAuthorization(t *testing.T) {
	f := newAgentFixture(t)

	enrollment := enrollCommandTestAgent(
		t,
		f,
		f.ownerID,
		f.workspaceID,
		f.targetID,
	)

	foreignEnrollment := enrollCommandTestAgent(
		t,
		f,
		f.outsiderID,
		f.foreignWorkspaceID,
		f.foreignTargetID,
	)

	agentID := enrollment.Identity.AgentID

	tests := []struct {
		name        string
		userID      uuid.UUID
		workspaceID uuid.UUID
		targetID    uuid.UUID
		agentID     uuid.UUID
		want        error
	}{
		{
			"member",
			f.memberID,
			f.workspaceID,
			f.targetID,
			agentID,
			agents.ErrAccessDenied,
		},
		{
			"viewer",
			f.viewerID,
			f.workspaceID,
			f.targetID,
			agentID,
			agents.ErrAccessDenied,
		},
		{
			"outsider",
			f.outsiderID,
			f.workspaceID,
			f.targetID,
			agentID,
			agents.ErrAccessDenied,
		},
		{
			"foreign workspace",
			f.ownerID,
			f.foreignWorkspaceID,
			f.targetID,
			agentID,
			agents.ErrTargetNotFound,
		},
		{
			"foreign agent",
			f.ownerID,
			f.workspaceID,
			f.targetID,
			foreignEnrollment.Identity.AgentID,
			agents.ErrAgentNotFound,
		},
		{
			"foreign target",
			f.ownerID,
			f.foreignWorkspaceID,
			f.foreignTargetID,
			agentID,
			agents.ErrAgentNotFound,
		},
		{
			"archived target",
			f.ownerID,
			f.workspaceID,
			f.archivedTargetID,
			agentID,
			agents.ErrTargetArchived,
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
		{
			"missing actor",
			uuid.Nil,
			f.workspaceID,
			f.targetID,
			agentID,
			agents.ErrInvalidInput,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := f.service.EnqueueCommand(
				f.ctx,
				test.userID,
				test.workspaceID,
				test.targetID,
				test.agentID,
				commands.EnqueueCommandInput{
					Kind: protocol.CommandNoop,
				},
			)

			if !errors.Is(err, test.want) {
				t.Fatalf(
					"expected %v, got %v",
					test.want,
					err,
				)
			}

			if result.ID != uuid.Nil {
				t.Fatal("rejected command returned an ID")
			}
		})
	}

	t.Log("rejecting commands for revoked agents")

	if _, err := f.service.RevokeAgent(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		agentID,
	); err != nil {
		t.Fatal(err)
	}

	_, err := f.service.EnqueueCommand(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		agentID,
		commands.EnqueueCommandInput{
			Kind: protocol.CommandNoop,
		},
	)
	if !errors.Is(err, agents.ErrAgentRevoked) {
		t.Fatalf("expected revoked agent error, got %v", err)
	}

	count, err := dbq.Count[model.AgentCommand](f.store.Session().ORM.WithContext(f.ctx).Where("agent_id IN ?", []any{agentID, foreignEnrollment.Identity.AgentID}))
	if err != nil {
		t.Fatal(err)
	}

	if count != 0 {
		t.Fatalf("expected no persisted commands, got %d", count)
	}
}

func TestAgentCommandEnqueueIntegration(t *testing.T) {
	f := newAgentFixture(t)

	enrollment := enrollCommandTestAgent(
		t,
		f,
		f.ownerID,
		f.workspaceID,
		f.targetID,
	)

	requestID := uuid.New()

	ctx := logging.WithRequestID(
		f.ctx,
		requestID,
	)

	t.Log("enqueueing command as workspace admin")

	result, err := f.service.EnqueueCommand(
		ctx,
		f.adminID,
		f.workspaceID,
		f.targetID,
		enrollment.Identity.AgentID,
		commands.EnqueueCommandInput{
			Kind: protocol.CommandNoop,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	if result.ID == uuid.Nil ||
		result.Identity != enrollment.Identity ||
		result.RequestedBy != f.adminID ||
		result.Kind != protocol.CommandNoop ||
		result.State != commands.CommandQueued {
		t.Fatalf("unexpected command summary: %+v", result)
	}

	if result.AttemptCount != 0 ||
		result.MaxAttempts != commands.DefaultCommandMaxAttempts ||
		result.ErrorCode != "" ||
		result.LeaseExpiresAt != nil ||
		result.FinishedAt != nil {
		t.Fatalf("unexpected initial command state: %+v", result)
	}

	if result.ExpiresAt.Sub(result.CreatedAt) != commands.DefaultCommandTTL {
		t.Fatal("unexpected command expiration")
	}

	t.Log("verifying persisted command")

	record, err := dbq.Get[model.AgentCommand](f.ctx, f.store.Session().ORM, result.ID)
	if err != nil {
		t.Fatal(err)
	}

	if record.AgentID != enrollment.Identity.AgentID ||
		record.RequestedBy != f.adminID ||
		record.Kind != model.CommandKindNoop ||
		record.State != model.CommandStateQueued ||
		record.AttemptCount != 0 ||
		record.MaxAttempts != commands.DefaultCommandMaxAttempts ||
		record.DeliveryID != nil ||
		record.DeliverySessionID != nil ||
		record.LeaseExpiresAt != nil ||
		record.FinishedAt != nil ||
		record.ErrorCode != "" {
		t.Fatalf("unexpected persisted command: %+v", record)
	}

	if !record.CreatedAt.Equal(result.CreatedAt) ||
		!record.UpdatedAt.Equal(result.UpdatedAt) ||
		!record.ExpiresAt.Equal(result.ExpiresAt) {
		t.Fatal("persisted timestamps do not match summary")
	}

	t.Log("verifying transactional audit event")

	event, err := dbq.Only[model.AuditEvent](f.store.Session().ORM.WithContext(f.ctx).Where("workspace_id = ? AND resource_id = ? AND resource_type = ? AND action = ?", f.workspaceID, result.ID, string(audit.ResourceAgentCommand), string(audit.ActionAgentCommandQueued)))
	if err != nil {
		t.Fatal(err)
	}

	if event.ActorType != model.ActorTypeUser ||
		event.ActorID == nil ||
		*event.ActorID != f.adminID ||
		event.RequestID == nil ||
		*event.RequestID != requestID ||
		event.Outcome != model.OutcomeSuccess {
		t.Fatal("unexpected command audit event")
	}
}

func TestAgentCommandEnqueueReconciliation(t *testing.T) {
	f := newAgentFixture(t)

	enrollment := enrollCommandTestAgent(
		t,
		f,
		f.ownerID,
		f.workspaceID,
		f.targetID,
	)

	agentID := enrollment.Identity.AgentID

	now := time.Now().UTC().Truncate(time.Microsecond)

	f.guard.Now = func() time.Time {
		return now
	}

	enqueue := func(
		ttl time.Duration,
		maxAttempts int,
	) commands.CommandSummary {
		t.Helper()

		result, err := f.service.EnqueueCommand(
			f.ctx,
			f.ownerID,
			f.workspaceID,
			f.targetID,
			agentID,
			commands.EnqueueCommandInput{
				Kind:        protocol.CommandNoop,
				TTL:         ttl,
				MaxAttempts: maxAttempts,
			},
		)
		if err != nil {
			t.Fatal(err)
		}

		return result
	}

	expiring := enqueue(time.Second, 3)

	exhausted := enqueue(
		commands.DefaultCommandTTL,
		1,
	)

	t.Log("simulating an exhausted delivery lease")

	if err := dbq.Set[model.AgentCommand](f.ctx, f.store.Session().ORM, exhausted.ID, map[string]any{
		"state":               model.CommandStateLeased,
		"attempt_count":       1,
		"delivery_id":         uuid.New(),
		"delivery_session_id": uuid.New(),
		"lease_expires_at":    now.Add(time.Second),
		"updated_at":          now,
	}); err != nil {
		t.Fatal(err)
	}

	now = now.Add(2 * time.Second)

	t.Log("reconciling previous commands during enqueue")

	replacement := enqueue(commands.DefaultCommandTTL, 3)

	if replacement.State != commands.CommandQueued {
		t.Fatal("replacement command is not queued")
	}

	tests := []struct {
		id        uuid.UUID
		state     model.CommandState
		errorCode string
		action    audit.Action
	}{
		{
			expiring.ID,
			model.CommandStateExpired,
			string(protocol.CommandErrorExpired),
			audit.ActionAgentCommandExpired,
		},
		{
			exhausted.ID,
			model.CommandStateFailed,
			commands.CommandErrorDeliveryExhausted,
			audit.ActionAgentCommandFailed,
		},
	}

	for _, test := range tests {
		record, err := dbq.Get[model.AgentCommand](f.ctx, f.store.Session().ORM, test.id)
		if err != nil {
			t.Fatal(err)
		}

		if record.State != test.state ||
			record.ErrorCode != test.errorCode ||
			record.FinishedAt == nil ||
			!record.FinishedAt.Equal(now) {
			t.Fatalf("unexpected reconciled command: %+v", record)
		}

		event, err := dbq.Only[model.AuditEvent](f.store.Session().ORM.WithContext(f.ctx).Where("workspace_id = ? AND resource_id = ? AND resource_type = ? AND action = ?", f.workspaceID, test.id, string(audit.ResourceAgentCommand), string(test.action)))
		if err != nil {
			t.Fatal(err)
		}

		if event.ActorType != model.ActorTypeSystem ||
			event.ActorID != nil ||
			event.RequestID == nil ||
			event.Outcome != model.OutcomeSuccess {
			t.Fatal("unexpected reconciliation audit event")
		}
	}

	count, err := dbq.Count[model.AgentCommand](f.store.Session().ORM.WithContext(f.ctx).Where("agent_id = ? AND state IN ?", agentID, []any{model.CommandStateQueued, model.CommandStateLeased}))
	if err != nil {
		t.Fatal(err)
	}

	if count != 1 {
		t.Fatalf("expected one open command, got %d", count)
	}
}
