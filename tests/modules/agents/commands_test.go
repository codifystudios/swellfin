package agents_test

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

// enrolledAgent returns an agent with a session.
func (f fixture) enrolledAgent(t *testing.T) (uuid.UUID, *tls.ConnectionState, protocol.SessionRef) {
	t.Helper()

	token, err := f.token(t, f.OwnerID)
	if err != nil {
		t.Fatal(err)
	}

	enrolled, err := f.service.Enroll(t.Context(), token.Token.Reveal(), enrollmentRequest(t))
	if err != nil {
		t.Fatal(err)
	}

	connection := f.connection(t, enrolled.Credential)

	hello, err := f.service.Hello(t.Context(), connection,
		protocol.HelloRequest{SupportedVersions: protocol.SupportedVersions(), AgentVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}

	return enrolled.Identity.AgentID, connection, protocol.SessionRef{Version: hello.Version, SessionID: hello.SessionID}
}

func (f fixture) enqueue(t *testing.T, agentID uuid.UUID) (commands.CommandSummary, error) {
	t.Helper()

	return f.service.EnqueueCommand(t.Context(), f.OwnerID, f.WorkspaceID, f.targetID, agentID,
		commands.EnqueueCommandInput{Kind: protocol.CommandNoop})
}

// expireCommands puts the commands of the agent in the past.
func (f fixture) expireCommands(t *testing.T, agentID uuid.UUID) {
	t.Helper()

	past := time.Now().Add(-time.Hour)

	_, err := f.Store.SQLDB().ExecContext(t.Context(),
		"UPDATE agent_commands SET created_at = $1, updated_at = $1, expires_at = $2 WHERE agent_id = $3 AND state = 'queued'",
		past, past.Add(time.Minute), agentID)
	if err != nil {
		t.Fatal(err)
	}
}

// before is the cursor that makes the agent the next one of a batch.
func before(id uuid.UUID) uuid.UUID {
	for i := len(id) - 1; i >= 0; i-- {
		id[i]--
		if id[i] != 0xff {
			break
		}
	}

	return id
}

func TestAgentCommandChangesLockTheirRows(t *testing.T) {
	f := newFixture(t)
	agentID, connection, session := f.enrolledAgent(t)

	var queued commands.CommandSummary

	f.waits(t, "enqueueing locks the agent", "agents", "id", agentID, func() error {
		var err error
		queued, err = f.enqueue(t, agentID)

		return err
	})

	var delivered protocol.PollResponse

	f.waits(t, "polling locks the open commands", "agent_commands", "id", queued.ID, func() error {
		var err error
		delivered, err = f.service.Poll(t.Context(), connection, protocol.PollRequest{Session: session})

		return err
	})

	if delivered.Command == nil || delivered.Command.ID != queued.ID {
		t.Fatalf("delivered %+v, want command %s", delivered.Command, queued.ID)
	}

	f.waits(t, "a result locks the command", "agent_commands", "id", queued.ID, func() error {
		_, err := f.service.SubmitCommandResult(t.Context(), connection, protocol.CommandResultRequest{
			Session: session, CommandID: queued.ID, DeliveryID: delivered.Command.DeliveryID,
			Outcome: protocol.CommandSucceeded,
		})

		return err
	})

	if _, err := f.enqueue(t, agentID); err != nil {
		t.Fatal(err)
	}

	f.expireCommands(t, agentID)

	f.waits(t, "reconciling locks the agent", "agents", "id", agentID, func() error {
		_, err := commands.NewReconciler(f.Store).ReconcileBatch(t.Context(), before(agentID), 1)

		return err
	})
}

func TestAgentCommandReconciliationCountsAnAgentOnce(t *testing.T) {
	f := newFixture(t)
	agentID, _, _ := f.enrolledAgent(t)

	ids := make([]uuid.UUID, 2)
	for i := range ids {
		command, err := f.enqueue(t, agentID)
		if err != nil {
			t.Fatal(err)
		}

		ids[i] = command.ID
	}

	f.expireCommands(t, agentID)

	result, err := commands.NewReconciler(f.Store).ReconcileBatch(t.Context(), before(agentID), 2)
	if err != nil {
		t.Fatal(err)
	}

	// The second place of the batch belongs to another agent or stays empty.
	if result.Scanned == 2 && result.NextCursor == agentID {
		t.Errorf("one agent took both places: %+v", result)
	}

	for _, id := range ids {
		var stored model.AgentCommand

		if err := f.Store.Session().ORM.WithContext(t.Context()).Where("id = ?", id).Take(&stored).Error; err != nil {
			t.Fatal(err)
		}

		if stored.State != model.CommandStateExpired || stored.FinishedAt == nil {
			t.Errorf("command is %s, want expired", stored.State)
		}
	}
}
