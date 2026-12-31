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
	"github.com/codify-studios/swellfin/tests/faultdb"
)

func newTestCommandReconciler(
	f commandResultFixture,
) *commands.Reconciler {
	reconciler := commands.NewReconciler(f.store)
	reconciler.Now = f.guard.Now

	return reconciler
}

func reconcileAllTestCommands(
	t *testing.T,
	f commandResultFixture,
	reconciler *commands.Reconciler,
	limit int,
) error {
	t.Helper()

	var failure error

	cursor := uuid.Nil

	for {
		result, err := reconciler.ReconcileBatch(f.ctx, cursor, limit)
		if err != nil && failure == nil {
			failure = err
		}

		if !result.HasMore {
			return failure
		}

		cursor = result.NextCursor
	}
}

func (f commandResultFixture) enqueueForeign(
	t *testing.T,
	ttl time.Duration,
) commands.CommandSummary {
	t.Helper()

	foreign := enrollCommandTestAgent(
		t,
		f.agentFixture,
		f.outsiderID,
		f.foreignWorkspaceID,
		f.foreignTargetID,
	)

	command, err := f.service.EnqueueCommand(
		f.ctx,
		f.outsiderID,
		f.foreignWorkspaceID,
		f.foreignTargetID,
		foreign.Identity.AgentID,
		commands.EnqueueCommandInput{Kind: protocol.CommandNoop, TTL: ttl},
	)
	if err != nil {
		t.Fatal(err)
	}

	return command
}

func TestAgentCommandReconciliationOfflineAgents(t *testing.T) {
	f := newCommandResultFixture(t)

	exhausted := f.deliver(t, commands.EnqueueCommandInput{MaxAttempts: 1})
	expiring := f.enqueue(t, time.Second)
	fresh := f.enqueue(t, 0)
	foreign := f.enqueueForeign(t, time.Second)

	reconciler := newTestCommandReconciler(f)

	// The agent is gone: no polls or heartbeats from here on.
	*f.now = f.now.Add(protocol.CommandLease)

	for range 2 {
		if err := reconcileAllTestCommands(t, f, reconciler, 1); err != nil {
			t.Fatal(err)
		}
	}

	for id, state := range map[uuid.UUID]model.CommandState{
		exhausted.ID: model.CommandStateFailed,
		expiring.ID:  model.CommandStateExpired,
		fresh.ID:     model.CommandStateQueued,
		foreign.ID:   model.CommandStateExpired,
	} {
		if actual := f.record(t, id).State; actual != state {
			t.Errorf("expected %s, got %s", state, actual)
		}
	}

	requireCommandAuditCount(t, f.agentFixture, audit.ActionAgentCommandFailed, 1)
	requireCommandAuditCount(t, f.agentFixture, audit.ActionAgentCommandExpired, 1)
}

func TestAgentCommandReconciliationKeepsRetryableLease(t *testing.T) {
	f := newCommandResultFixture(t)
	leased := f.deliver(t, commands.EnqueueCommandInput{})

	*f.now = leased.LeaseExpiresAt

	result, err := newTestCommandReconciler(f).ReconcileBatch(
		f.ctx,
		uuid.Nil,
		commands.CommandReconciliationBatch,
	)
	if err != nil {
		t.Fatal(err)
	}

	if result.Changed != 0 ||
		f.record(t, leased.ID).State != model.CommandStateLeased {
		t.Fatalf("retryable lease was finished: %+v", result)
	}
}

func TestAgentCommandReconciliationConcurrent(t *testing.T) {
	f := newCommandResultFixture(t)
	command := f.enqueue(t, time.Second)

	*f.now = f.now.Add(2 * time.Second)

	const workers = 8

	start := make(chan struct{})
	results := make(chan error, workers)

	for range workers {
		reconciler := newTestCommandReconciler(f)

		go func() {
			<-start

			_, err := reconciler.ReconcileBatch(
				f.ctx,
				uuid.Nil,
				commands.CommandReconciliationBatch,
			)

			results <- err
		}()
	}

	close(start)

	for range workers {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}

	if state := f.record(t, command.ID).State; state != model.CommandStateExpired {
		t.Fatalf("expected expired command, got %s", state)
	}

	requireCommandAuditCount(t, f.agentFixture, audit.ActionAgentCommandExpired, 1)
}

func TestAgentCommandReconciliationFailureIsIsolated(t *testing.T) {
	f := newCommandResultFixture(t)
	own := f.enqueue(t, time.Second)
	foreign := f.enqueueForeign(t, time.Second)

	*f.now = f.now.Add(2 * time.Second)

	// Fail whichever agent comes first, so the other one proves progress.
	failing, healthy := own, foreign
	if foreign.Identity.AgentID.String() < own.Identity.AgentID.String() {
		failing, healthy = foreign, own
	}

	f.faults.FailAudit(func(row faultdb.AuditRow) error {
		if row.WorkspaceID == failing.Identity.WorkspaceID {
			return errors.New("injected audit failure")
		}

		return nil
	})

	err := reconcileAllTestCommands(
		t,
		f,
		newTestCommandReconciler(f),
		commands.CommandReconciliationBatch,
	)

	if !errors.Is(err, agents.ErrUnavailable) {
		t.Fatalf("expected service unavailable, got %v", err)
	}

	if state := f.record(t, failing.ID).State; state != model.CommandStateQueued {
		t.Fatalf("failed reconciliation changed the command to %s", state)
	}

	if state := f.record(t, healthy.ID).State; state != model.CommandStateExpired {
		t.Fatalf("other agent was not reconciled: %s", state)
	}
}
