package agents_test

import (
	"crypto/tls"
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
)

type commandResultFixture struct {
	agentFixture

	identity   protocol.Identity
	connection *tls.ConnectionState
	session    protocol.SessionRef
	now        *time.Time
}

func newCommandResultFixture(t *testing.T) commandResultFixture {
	t.Helper()

	f := newAgentFixture(t)

	enrollment, connection := createAuthenticatedTestAgent(t, f)

	now := time.Now().UTC().Truncate(time.Microsecond)

	f.guard.Now = func() time.Time {
		return now
	}

	return commandResultFixture{
		agentFixture: f,
		identity:     enrollment.Identity,
		connection:   connection,
		session:      testSessionRef(helloTestAgent(t, f, connection)),
		now:          &now,
	}
}

func (f commandResultFixture) deliver(
	t *testing.T,
	input commands.EnqueueCommandInput,
) *protocol.Command {
	t.Helper()

	input.Kind = protocol.CommandNoop

	enqueueTestAgentCommand(t, f.agentFixture, f.identity, input)

	delivery := pollTestAgentOnce(t, f.agentFixture, f.connection, f.session)
	if delivery == nil {
		t.Fatal("expected command delivery")
	}

	return delivery
}

// advance moves the clock in steps that keep the session alive.
func (f commandResultFixture) advance(t *testing.T, duration time.Duration) {
	t.Helper()

	target := f.now.Add(duration)

	for target.Sub(*f.now) >= agents.SessionIdleTimeout {
		*f.now = f.now.Add(protocol.HeartbeatInterval)

		if _, err := f.service.Heartbeat(
			f.ctx,
			f.connection,
			protocol.HeartbeatRequest{Session: f.session},
		); err != nil {
			t.Fatal(err)
		}
	}

	*f.now = target
}

func (f commandResultFixture) result(
	delivery *protocol.Command,
	code protocol.CommandErrorCode,
) protocol.CommandResultRequest {
	outcome := protocol.CommandSucceeded
	if code != protocol.CommandErrorNone {
		outcome = protocol.CommandFailed
	}

	return protocol.CommandResultRequest{
		Session:    f.session,
		CommandID:  delivery.ID,
		DeliveryID: delivery.DeliveryID,
		Outcome:    outcome,
		ErrorCode:  code,
	}
}

func (f commandResultFixture) submit(
	t *testing.T,
	request protocol.CommandResultRequest,
	want error,
) {
	t.Helper()

	response, err := f.service.SubmitCommandResult(
		f.ctx,
		f.connection,
		request,
	)

	if !errors.Is(err, want) {
		t.Fatalf("expected error %v, got %v", want, err)
	}

	if response.Accepted != (want == nil) {
		t.Fatalf("unexpected acknowledgement: %+v", response)
	}
}

func (f commandResultFixture) record(
	t *testing.T,
	commandID uuid.UUID,
) *model.AgentCommand {
	t.Helper()

	record, err := dbq.Get[model.AgentCommand](f.ctx, f.store.Session().ORM, commandID)
	if err != nil {
		t.Fatal(err)
	}

	return record
}

func (f commandResultFixture) requireResultAudits(
	t *testing.T,
	succeeded int,
	failed int,
) {
	t.Helper()

	requireCommandAuditCount(
		t,
		f.agentFixture,
		audit.ActionAgentCommandSucceeded,
		succeeded,
	)

	requireCommandAuditCount(
		t,
		f.agentFixture,
		audit.ActionAgentCommandFailed,
		failed,
	)
}

func TestAgentCommandResultOutcomes(t *testing.T) {
	tests := []struct {
		name  string
		code  protocol.CommandErrorCode
		state model.CommandState
	}{
		{"succeeded", protocol.CommandErrorNone, model.CommandStateSucceeded},
		{"execution failed", protocol.CommandErrorExecutionFailed, model.CommandStateFailed},
		{"unsupported", protocol.CommandErrorUnsupported, model.CommandStateFailed},
		{"expired on agent", protocol.CommandErrorExpired, model.CommandStateFailed},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newCommandResultFixture(t)
			delivery := f.deliver(t, commands.EnqueueCommandInput{})

			*f.now = f.now.Add(time.Microsecond)

			next := enqueueTestAgentCommand(
				t,
				f.agentFixture,
				f.identity,
				commands.EnqueueCommandInput{Kind: protocol.CommandNoop},
			)

			f.submit(t, f.result(delivery, test.code), nil)

			record := f.record(t, delivery.ID)

			if record.State != test.state ||
				record.ErrorCode != string(test.code) ||
				record.FinishedAt == nil ||
				!record.FinishedAt.Equal(*f.now) ||
				!record.UpdatedAt.Equal(*f.now) {
				t.Fatalf("unexpected finished command: %+v", record)
			}

			if test.state == model.CommandStateSucceeded {
				f.requireResultAudits(t, 1, 0)
			} else {
				f.requireResultAudits(t, 0, 1)
			}

			following := pollTestAgentOnce(
				t,
				f.agentFixture,
				f.connection,
				f.session,
			)

			if following == nil || following.ID != next.ID {
				t.Fatalf("expected next command, got %+v", following)
			}
		})
	}
}

func TestAgentCommandResultReplay(t *testing.T) {
	f := newCommandResultFixture(t)
	delivery := f.deliver(t, commands.EnqueueCommandInput{})
	accepted := f.result(delivery, protocol.CommandErrorExecutionFailed)

	f.submit(t, accepted, nil)

	original := f.record(t, delivery.ID)

	t.Log("replaying the identical result")

	f.submit(t, accepted, nil)

	t.Log("replaying after the lease ran out")

	f.advance(t, 2*protocol.CommandLease)
	f.submit(t, accepted, nil)

	t.Log("replaying from a new session")

	previousSession := f.session
	f.session = testSessionRef(
		helloTestAgent(t, f.agentFixture, f.connection),
	)

	replay := accepted
	replay.Session = f.session
	f.submit(t, replay, nil)

	stale := accepted
	stale.Session = previousSession
	f.submit(t, stale, agents.ErrInvalidSession)

	t.Log("rejecting differing results")

	f.submit(
		t,
		f.result(delivery, protocol.CommandErrorNone),
		agents.ErrCommandConflict,
	)
	f.submit(
		t,
		f.result(delivery, protocol.CommandErrorUnsupported),
		agents.ErrCommandConflict,
	)

	record := f.record(t, delivery.ID)

	if record.State != original.State ||
		record.ErrorCode != original.ErrorCode ||
		!record.UpdatedAt.Equal(original.UpdatedAt) {
		t.Fatalf("replay changed the command: %+v", record)
	}

	f.requireResultAudits(t, 0, 1)
}

func TestAgentCommandResultStaleDelivery(t *testing.T) {
	f := newCommandResultFixture(t)
	first := f.deliver(t, commands.EnqueueCommandInput{})

	t.Log("rejecting an unknown delivery")

	unknown := f.result(first, protocol.CommandErrorNone)
	unknown.DeliveryID = uuid.New()
	f.submit(t, unknown, agents.ErrCommandConflict)

	t.Log("rejecting a first result from a new session")

	f.session = testSessionRef(
		helloTestAgent(t, f.agentFixture, f.connection),
	)
	f.submit(
		t,
		f.result(first, protocol.CommandErrorNone),
		agents.ErrCommandConflict,
	)

	t.Log("rejecting a result at the lease boundary")

	f.advance(t, protocol.CommandLease)
	f.submit(
		t,
		f.result(first, protocol.CommandErrorNone),
		agents.ErrCommandConflict,
	)

	t.Log("rejecting the previous delivery after redelivery")

	second := pollTestAgentOnce(t, f.agentFixture, f.connection, f.session)
	if second == nil || second.DeliveryID == first.DeliveryID {
		t.Fatalf("expected a new delivery, got %+v", second)
	}

	f.submit(
		t,
		f.result(first, protocol.CommandErrorNone),
		agents.ErrCommandConflict,
	)
	f.requireResultAudits(t, 0, 0)
	f.submit(t, f.result(second, protocol.CommandErrorNone), nil)
}

func TestAgentCommandResultExpiredCommand(t *testing.T) {
	f := newCommandResultFixture(t)
	delivery := f.deliver(t, commands.EnqueueCommandInput{TTL: time.Second})
	request := f.result(delivery, protocol.CommandErrorExpired)

	*f.now = delivery.LeaseExpiresAt

	t.Log("rejecting a result before reconciliation")

	f.submit(t, request, agents.ErrCommandConflict)

	if state := f.record(t, delivery.ID).State; state != model.CommandStateLeased {
		t.Fatalf("rejected result changed state to %s", state)
	}

	t.Log("rejecting a result after the server expired the command")

	pollTestAgentOnce(t, f.agentFixture, f.connection, f.session)
	f.submit(t, request, agents.ErrCommandConflict)

	if state := f.record(t, delivery.ID).State; state != model.CommandStateExpired {
		t.Fatalf("expected expired command, got %s", state)
	}

	f.requireResultAudits(t, 0, 0)
}

func TestAgentCommandResultIsolation(t *testing.T) {
	f := newCommandResultFixture(t)

	foreign := enrollCommandTestAgent(
		t,
		f.agentFixture,
		f.outsiderID,
		f.foreignWorkspaceID,
		f.foreignTargetID,
	)

	foreignCommand := enqueueTestAgentCommand(
		t,
		f.agentFixture,
		foreign.Identity,
		commands.EnqueueCommandInput{Kind: protocol.CommandNoop},
	)

	own := f.deliver(t, commands.EnqueueCommandInput{})

	request := f.result(own, protocol.CommandErrorNone)
	request.CommandID = foreignCommand.ID
	f.submit(t, request, agents.ErrCommandNotFound)

	request.CommandID = uuid.New()
	f.submit(t, request, agents.ErrCommandNotFound)

	if state := f.record(t, foreignCommand.ID).State; state != model.CommandStateQueued {
		t.Fatalf("foreign command changed to %s", state)
	}

	if state := f.record(t, own.ID).State; state != model.CommandStateLeased {
		t.Fatalf("own command changed to %s", state)
	}

	f.requireResultAudits(t, 0, 0)
}
