package agents

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcommand"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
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
		record    *ent.AgentCommand
		state     agentcommand.State
		errorCode string
	}{
		{f.record(t, finished.ID), agentcommand.StateSucceeded, ""},
		{f.record(t, leased.ID), agentcommand.StateCanceled, commands.CommandErrorAgentRevoked},
		{f.record(t, queued.ID), agentcommand.StateCanceled, commands.CommandErrorAgentRevoked},
		{f.record(t, expired.ID), agentcommand.StateExpired, string(protocol.CommandErrorExpired)},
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

	byRevoker, err := f.store.Client.AuditEvent.
		Query().
		Where(
			auditevent.WorkspaceIDEQ(f.workspaceID),
			auditevent.ActionEQ(string(audit.ActionAgentCommandCanceled)),
			auditevent.ActorTypeEQ(auditevent.ActorTypeUser),
			auditevent.ActorIDEQ(f.adminID),
		).
		Count(f.ctx)
	if err != nil {
		t.Fatal(err)
	}

	if byRevoker != 2 {
		t.Fatalf("expected the revoking user as actor, got %d events", byRevoker)
	}

	f.submit(t, f.result(leased, protocol.CommandErrorNone), ErrAgentRevoked)
}

func TestAgentCommandCancelAuditRollback(t *testing.T) {
	f := newCommandResultFixture(t)
	leased := f.deliver(t, commands.EnqueueCommandInput{})
	queued := f.enqueue(t, 0)

	failing := true

	f.store.Client.AuditEvent.Use(
		func(next ent.Mutator) ent.Mutator {
			return ent.MutateFunc(
				func(
					ctx context.Context,
					mutation ent.Mutation,
				) (ent.Value, error) {
					event, ok := mutation.(*ent.AuditEventMutation)

					if ok && failing {
						action, exists := event.Action()

						if exists &&
							action == string(audit.ActionAgentCommandCanceled) {
							return nil, errors.New("injected cancel audit failure")
						}
					}

					return next.Mutate(ctx, mutation)
				},
			)
		},
	)

	if err := f.revoke(t); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected service unavailable, got %v", err)
	}

	if f.record(t, leased.ID).State != agentcommand.StateLeased ||
		f.record(t, queued.ID).State != agentcommand.StateQueued {
		t.Fatal("commands changed despite rollback")
	}

	record, err := f.store.Client.Agent.Get(f.ctx, f.identity.AgentID)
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
		service := NewService(f.store.Client, f.authority)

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

	revoker := NewService(f.store.Client, f.authority)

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
		if err := <-results; err != nil && !errors.Is(err, ErrAgentRevoked) {
			t.Errorf("unexpected error: %v", err)
		}
	}

	requireOpenCommandCount(t, f.agentFixture, f.identity.AgentID, 0)
}
