package agents

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcommand"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func TestAgentCommandEnqueueConcurrent(t *testing.T) {
	f := newAgentFixture(t)

	enrollment := enrollCommandTestAgent(
		t,
		f,
		f.ownerID,
		f.workspaceID,
		f.targetID,
	)

	agentID := enrollment.Identity.AgentID

	initialNow := time.Now().UTC().Truncate(time.Microsecond)
	now := initialNow

	f.service.guard.Now = func() time.Time {
		return now
	}

	enqueue := func(ttl time.Duration) commands.CommandSummary {
		t.Helper()

		result, err := f.service.EnqueueCommand(
			f.ctx,
			f.ownerID,
			f.workspaceID,
			f.targetID,
			agentID,
			commands.EnqueueCommandInput{
				Kind: protocol.CommandNoop,
				TTL:  ttl,
			},
		)
		if err != nil {
			t.Fatal(err)
		}

		return result
	}

	t.Log("filling the queue except for one available slot")

	expiring := enqueue(time.Second)

	for i := 1; i < commands.MaxPendingCommandsPerAgent-1; i++ {
		enqueue(commands.DefaultCommandTTL)
	}

	const workers = 8

	type enqueueResult struct {
		command commands.CommandSummary
		err     error
	}

	start := make(chan struct{})
	results := make(chan enqueueResult, workers)

	t.Log("concurrently enqueueing commands through separate services")

	for i := 0; i < workers; i++ {
		go func() {
			service := NewService(
				f.store.Client,
				f.authority,
			)

			service.guard.Now = func() time.Time {
				return initialNow
			}

			<-start

			command, err := service.EnqueueCommand(
				f.ctx,
				f.adminID,
				f.workspaceID,
				f.targetID,
				agentID,
				commands.EnqueueCommandInput{
					Kind: protocol.CommandNoop,
				},
			)

			results <- enqueueResult{
				command: command,
				err:     err,
			}
		}()
	}

	close(start)

	successes := 0
	rejections := 0
	var unexpected []error

	for i := 0; i < workers; i++ {
		result := <-results

		switch {
		case result.err == nil:
			successes++

			if result.command.ID == uuid.Nil ||
				result.command.State != commands.CommandQueued {
				t.Error("successful enqueue returned invalid command")
			}

		case errors.Is(
			result.err,
			ErrCommandQueueFull,
		):
			rejections++

			if result.command.ID != uuid.Nil {
				t.Error("rejected enqueue returned command ID")
			}

		default:
			unexpected = append(
				unexpected,
				result.err,
			)
		}
	}

	if len(unexpected) != 0 {
		t.Fatalf("unexpected enqueue errors: %v", unexpected)
	}

	if successes != 1 || rejections != workers-1 {
		t.Fatalf(
			"expected one success and %d rejections, got %d successes and %d rejections",
			workers-1,
			successes,
			rejections,
		)
	}

	requireOpenCommandCount(
		t,
		f,
		agentID,
		commands.MaxPendingCommandsPerAgent,
	)

	t.Log("rejecting new commands while the queue is full")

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
	if !errors.Is(err, ErrCommandQueueFull) {
		t.Fatalf("expected full queue error, got %v", err)
	}

	t.Log("recovering queue capacity after command expiration")

	now = now.Add(2 * time.Second)

	replacement := enqueue(commands.DefaultCommandTTL)

	if replacement.ID == expiring.ID {
		t.Fatal("replacement reused expired command ID")
	}

	expired, err := f.store.Client.AgentCommand.Get(
		f.ctx,
		expiring.ID,
	)
	if err != nil {
		t.Fatal(err)
	}

	if expired.State != model.CommandStateExpired ||
		expired.FinishedAt == nil ||
		expired.ErrorCode != string(protocol.CommandErrorExpired) {
		t.Fatalf("unexpected expired command: %+v", expired)
	}

	requireOpenCommandCount(
		t,
		f,
		agentID,
		commands.MaxPendingCommandsPerAgent,
	)

	t.Log("verifying audit entries for committed commands only")

	count, err := f.store.Client.AuditEvent.
		Query().
		Where(
			auditevent.WorkspaceIDEQ(f.workspaceID),
			auditevent.ResourceTypeEQ(
				string(audit.ResourceAgentCommand),
			),
			auditevent.ActionEQ(
				string(audit.ActionAgentCommandQueued),
			),
		).
		Count(f.ctx)
	if err != nil {
		t.Fatal(err)
	}

	expected := commands.MaxPendingCommandsPerAgent + 1

	if count != expected {
		t.Fatalf(
			"expected %d enqueue audit events, got %d",
			expected,
			count,
		)
	}

	count, err = f.store.Client.AuditEvent.
		Query().
		Where(
			auditevent.WorkspaceIDEQ(f.workspaceID),
			auditevent.ResourceIDEQ(expiring.ID),
			auditevent.ActionEQ(
				string(audit.ActionAgentCommandExpired),
			),
		).
		Count(f.ctx)
	if err != nil {
		t.Fatal(err)
	}

	if count != 1 {
		t.Fatalf("expected one expiration audit event, got %d", count)
	}
}

func requireOpenCommandCount(
	t *testing.T,
	f agentFixture,
	agentID uuid.UUID,
	expected int,
) {
	t.Helper()

	count, err := f.store.Client.AgentCommand.
		Query().
		Where(
			agentcommand.AgentIDEQ(agentID),
			agentcommand.StateIn(
				model.CommandStateQueued,
				model.CommandStateLeased,
			),
		).
		Count(f.ctx)
	if err != nil {
		t.Fatal(err)
	}

	if count != expected {
		t.Fatalf(
			"expected %d open commands, got %d",
			expected,
			count,
		)
	}
}
