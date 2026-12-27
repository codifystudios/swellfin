package agents

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcommand"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
)

func TestAgentCommandEnqueueAuditRollback(t *testing.T) {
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

	f.service.guard.Now = func() time.Time {
		return now
	}

	first, err := f.service.EnqueueCommand(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		agentID,
		commands.EnqueueCommandInput{
			Kind: protocol.CommandNoop,
			TTL:  time.Second,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	now = now.Add(2 * time.Second)

	injectedErr := errors.New(
		"injected command audit persistence failure",
	)

	failAction := audit.ActionAgentCommandQueued

	failures := 0

	f.store.Client.AuditEvent.Use(
		func(next ent.Mutator) ent.Mutator {
			return ent.MutateFunc(
				func(
					ctx context.Context,
					mutation ent.Mutation,
				) (ent.Value, error) {
					event, ok := mutation.(*ent.AuditEventMutation)

					if ok && event.Op() == ent.OpCreate {
						action, exists := event.Action()

						if exists &&
							failAction != "" &&
							action == string(failAction) {
							failures++

							return nil, injectedErr
						}
					}

					return next.Mutate(ctx, mutation)
				},
			)
		},
	)

	enqueue := func() (commands.CommandSummary, error) {
		return f.service.EnqueueCommand(
			f.ctx,
			f.adminID,
			f.workspaceID,
			f.targetID,
			agentID,
			commands.EnqueueCommandInput{
				Kind: protocol.CommandNoop,
			},
		)
	}

	t.Log("failing enqueue audit after command reconciliation")

	result, err := enqueue()

	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected service unavailable, got %v", err)
	}

	if errors.Is(err, injectedErr) {
		t.Fatal("internal audit error was exposed")
	}

	if result.ID != uuid.Nil {
		t.Fatal("failed transaction returned command data")
	}

	if failures != 1 {
		t.Fatalf("expected one injected failure, got %d", failures)
	}

	requireOriginalCommandUnchanged(
		t,
		f,
		first,
	)

	requireCommandAuditCount(
		t,
		f,
		audit.ActionAgentCommandQueued,
		1,
	)

	requireCommandAuditCount(
		t,
		f,
		audit.ActionAgentCommandExpired,
		0,
	)

	t.Log("failing command reconciliation audit")

	failAction = audit.ActionAgentCommandExpired

	result, err = enqueue()

	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected service unavailable, got %v", err)
	}

	if result.ID != uuid.Nil {
		t.Fatal("failed reconciliation returned command data")
	}

	if failures != 2 {
		t.Fatalf("expected two injected failures, got %d", failures)
	}

	requireOriginalCommandUnchanged(
		t,
		f,
		first,
	)

	requireCommandAuditCount(
		t,
		f,
		audit.ActionAgentCommandQueued,
		1,
	)

	requireCommandAuditCount(
		t,
		f,
		audit.ActionAgentCommandExpired,
		0,
	)

	t.Log("retrying enqueue after restoring audit persistence")

	failAction = ""

	replacement, err := enqueue()
	if err != nil {
		t.Fatal(err)
	}

	if replacement.ID == uuid.Nil ||
		replacement.ID == first.ID ||
		replacement.State != commands.CommandQueued {
		t.Fatal("unexpected replacement command")
	}

	previous, err := f.store.Client.AgentCommand.Get(
		f.ctx,
		first.ID,
	)
	if err != nil {
		t.Fatal(err)
	}

	if previous.State != agentcommand.StateExpired ||
		previous.FinishedAt == nil ||
		!previous.FinishedAt.Equal(now) ||
		previous.ErrorCode != string(protocol.CommandErrorExpired) {
		t.Fatal("original command was not reconciled")
	}

	requireOpenCommandCount(
		t,
		f,
		agentID,
		1,
	)

	requireCommandAuditCount(
		t,
		f,
		audit.ActionAgentCommandQueued,
		2,
	)

	requireCommandAuditCount(
		t,
		f,
		audit.ActionAgentCommandExpired,
		1,
	)
}

func requireOriginalCommandUnchanged(
	t *testing.T,
	f agentFixture,
	original commands.CommandSummary,
) {
	t.Helper()

	records, err := f.store.Client.AgentCommand.
		Query().
		Where(
			agentcommand.AgentIDEQ(original.Identity.AgentID),
		).
		All(f.ctx)
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 1 {
		t.Fatalf(
			"expected one command after rollback, got %d",
			len(records),
		)
	}

	record := records[0]

	if record.ID != original.ID ||
		record.State != agentcommand.StateQueued ||
		record.AttemptCount != 0 ||
		record.DeliveryID != nil ||
		record.DeliverySessionID != nil ||
		record.LeaseExpiresAt != nil ||
		record.FinishedAt != nil ||
		record.ErrorCode != "" ||
		!record.UpdatedAt.Equal(original.UpdatedAt) ||
		!record.ExpiresAt.Equal(original.ExpiresAt) {
		t.Fatal("original command changed despite rollback")
	}
}

func requireCommandAuditCount(
	t *testing.T,
	f agentFixture,
	action audit.Action,
	expected int,
) {
	t.Helper()

	count, err := f.store.Client.AuditEvent.
		Query().
		Where(
			auditevent.WorkspaceIDEQ(f.workspaceID),
			auditevent.ActionEQ(string(action)),
			auditevent.ResourceTypeEQ(
				string(audit.ResourceAgentCommand),
			),
		).
		Count(f.ctx)
	if err != nil {
		t.Fatal(err)
	}

	if count != expected {
		t.Fatalf(
			"expected %d audit events for %s, got %d",
			expected,
			action,
			count,
		)
	}
}
