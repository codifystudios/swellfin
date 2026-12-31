package agents_test

import (
	"errors"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

func (f commandResultFixture) revoke(t *testing.T) error {
	t.Helper()

	_, err := f.service.RevokeAgent(
		f.ctx,
		f.adminID,
		f.workspaceID,
		f.targetID,
		f.identity.AgentID,
	)

	return err
}

func (f commandResultFixture) enqueue(
	t *testing.T,
	ttl time.Duration,
) commands.CommandSummary {
	t.Helper()

	*f.now = f.now.Add(time.Microsecond)

	return enqueueTestAgentCommand(
		t,
		f.agentFixture,
		f.identity,
		commands.EnqueueCommandInput{Kind: protocol.CommandNoop, TTL: ttl},
	)
}

func TestAgentCommandCancelOnRevocation(t *testing.T) {
	f := newCommandResultFixture(t)

	finished := f.deliver(t, commands.EnqueueCommandInput{})
	f.submit(t, f.result(finished, protocol.CommandErrorNone), nil)

	*f.now = f.now.Add(time.Microsecond)
	leased := f.deliver(t, commands.EnqueueCommandInput{})
	queued := f.enqueue(t, 0)
	expired := f.enqueue(t, time.Second)

	*f.now = f.now.Add(2 * time.Second)

	if err := f.revoke(t); err != nil {
		t.Fatal(err)
	}

	for _, id := range []struct {
		record    *model.AgentCommand
		state     model.CommandState
		errorCode string
	}{
		{f.record(t, finished.ID), model.CommandStateSucceeded, ""},
		{f.record(t, leased.ID), model.CommandStateCanceled, commands.CommandErrorAgentRevoked},
		{f.record(t, queued.ID), model.CommandStateCanceled, commands.CommandErrorAgentRevoked},
		{f.record(t, expired.ID), model.CommandStateExpired, string(protocol.CommandErrorExpired)},
	} {
		if id.record.State != id.state ||
			id.record.ErrorCode != id.errorCode ||
			id.record.FinishedAt == nil {
			t.Fatalf("unexpected command after revocation: %+v", id.record)
		}
	}

	t.Log("repeating the revocation")

	if err := f.revoke(t); err != nil {
		t.Fatal(err)
	}

	requireCommandAuditCount(t, f.agentFixture, audit.ActionAgentCommandCanceled, 2)
	requireCommandAuditCount(t, f.agentFixture, audit.ActionAgentCommandExpired, 1)

	byRevoker, err := dbq.Count[model.AuditEvent](f.store.Session().ORM.WithContext(f.ctx).Where("workspace_id = ? AND action = ? AND actor_type = ? AND actor_id = ?", f.workspaceID, string(audit.ActionAgentCommandCanceled), model.ActorTypeUser, f.adminID))
	if err != nil {
		t.Fatal(err)
	}

	if byRevoker != 2 {
		t.Fatalf("expected the revoking user as actor, got %d events", byRevoker)
	}

	f.submit(t, f.result(leased, protocol.CommandErrorNone), agents.ErrAgentRevoked)
}

func TestAgentCommandCancelAuditRollback(t *testing.T) {
	f := newCommandResultFixture(t)
	leased := f.deliver(t, commands.EnqueueCommandInput{})
	queued := f.enqueue(t, 0)

	failing := true

	f.faults.FailAudit(func(row faultdb.AuditRow) error {
		if failing && row.Action == string(audit.ActionAgentCommandCanceled) {
			return errors.New("injected cancel audit failure")
		}

		return nil
	})

	if err := f.revoke(t); !errors.Is(err, agents.ErrUnavailable) {
		t.Fatalf("expected service unavailable, got %v", err)
	}

	if f.record(t, leased.ID).State != model.CommandStateLeased ||
		f.record(t, queued.ID).State != model.CommandStateQueued {
		t.Fatal("commands changed despite rollback")
	}

	record, err := dbq.Get[model.Agent](f.ctx, f.store.Session().ORM, f.identity.AgentID)
	if err != nil {
		t.Fatal(err)
	}

	if record.RevokedAt != nil {
		t.Fatal("agent revoked despite rollback")
	}

	failing = false

	if err := f.revoke(t); err != nil {
		t.Fatal(err)
	}

	requireOpenCommandCount(t, f.agentFixture, f.identity.AgentID, 0)
}

func TestAgentCommandCancelConcurrentEnqueue(t *testing.T) {
	f := newCommandResultFixture(t)

	const workers = 8

	start := make(chan struct{})
	results := make(chan error, workers+1)

	for range workers {
		service := agents.NewService(f.store, f.authority)

		go func() {
			<-start

			_, err := service.EnqueueCommand(
				f.ctx,
				f.ownerID,
				f.workspaceID,
				f.targetID,
				f.identity.AgentID,
				commands.EnqueueCommandInput{Kind: protocol.CommandNoop},
			)

			results <- err
		}()
	}

	revoker := agents.NewService(f.store, f.authority)

	go func() {
		<-start

		_, err := revoker.RevokeAgent(
			f.ctx,
			f.adminID,
			f.workspaceID,
			f.targetID,
			f.identity.AgentID,
		)

		results <- err
	}()

	close(start)

	for range workers + 1 {
		if err := <-results; err != nil && !errors.Is(err, agents.ErrAgentRevoked) {
			t.Errorf("unexpected error: %v", err)
		}
	}

	requireOpenCommandCount(t, f.agentFixture, f.identity.AgentID, 0)
}
