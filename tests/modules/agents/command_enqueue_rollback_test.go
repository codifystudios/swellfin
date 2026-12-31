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
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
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

	f.guard.Now = func() time.Time {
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

	f.faults.FailAudit(func(row faultdb.AuditRow) error {
		if failAction != "" && row.Action == string(failAction) {
			failures++
			return injectedErr
		}

		return nil
	})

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

	if !errors.Is(err, agents.ErrUnavailable) {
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

	if !errors.Is(err, agents.ErrUnavailable) {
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

	previous, err := dbq.Get[model.AgentCommand](f.ctx, f.store.Session().ORM, first.ID)
	if err != nil {
		t.Fatal(err)
	}

	if previous.State != model.CommandStateExpired ||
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

	records, err := dbq.All[model.AgentCommand](f.store.Session().ORM.WithContext(f.ctx).Where("agent_id = ?", original.Identity.AgentID))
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
		record.State != model.CommandStateQueued ||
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

	count, err := dbq.Count[model.AuditEvent](f.store.Session().ORM.WithContext(f.ctx).Where("workspace_id = ? AND action = ? AND resource_type = ?", f.workspaceID, string(action), string(audit.ResourceAgentCommand)))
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
