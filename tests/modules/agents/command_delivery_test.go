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

func enqueueTestAgentCommand(
	t *testing.T,
	f agentFixture,
	identity protocol.Identity,
	input commands.EnqueueCommandInput,
) commands.CommandSummary {
	t.Helper()

	result, err := f.service.EnqueueCommand(
		f.ctx,
		f.ownerID,
		identity.WorkspaceID,
		identity.TargetID,
		identity.AgentID,
		input,
	)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func pollTestAgentOnce(
	t *testing.T,
	f agentFixture,
	connection *tls.ConnectionState,
	session protocol.SessionRef,
) *protocol.Command {
	t.Helper()

	response, err := f.commands.PollOnce(
		f.ctx,
		connection,
		session,
	)
	if err != nil {
		t.Fatal(err)
	}

	return response.Command
}

func requireLeasedTestCommand(
	t *testing.T,
	f agentFixture,
	command *protocol.Command,
	sessionID uuid.UUID,
	attempt int,
) {
	t.Helper()

	if command == nil {
		t.Fatal("expected command delivery")
	}

	record, err := dbq.Get[model.AgentCommand](f.ctx, f.store.Session().ORM, command.ID)
	if err != nil {
		t.Fatal(err)
	}

	if record.State != model.CommandStateLeased ||
		record.AttemptCount != attempt ||
		record.DeliveryID == nil ||
		*record.DeliveryID != command.DeliveryID ||
		record.DeliverySessionID == nil ||
		*record.DeliverySessionID != sessionID ||
		record.LeaseExpiresAt == nil ||
		!record.LeaseExpiresAt.Equal(command.LeaseExpiresAt) ||
		record.FinishedAt != nil ||
		record.ErrorCode != "" {
		t.Fatalf("unexpected leased command: %+v", record)
	}
}

func TestAgentCommandDeliveryLifecycle(t *testing.T) {
	f := newAgentFixture(t)

	enrollment, connection := createAuthenticatedTestAgent(
		t,
		f,
	)

	now := time.Now().UTC().Truncate(time.Microsecond)

	f.guard.Now = func() time.Time {
		return now
	}

	hello := helloTestAgent(t, f, connection)
	session := testSessionRef(hello)

	t.Log("polling empty queue")

	if command := pollTestAgentOnce(
		t,
		f,
		connection,
		session,
	); command != nil {
		t.Fatal("empty queue returned a command")
	}

	first := enqueueTestAgentCommand(
		t,
		f,
		enrollment.Identity,
		commands.EnqueueCommandInput{
			Kind:        protocol.CommandNoop,
			MaxAttempts: 2,
		},
	)

	now = now.Add(time.Microsecond)

	second := enqueueTestAgentCommand(
		t,
		f,
		enrollment.Identity,
		commands.EnqueueCommandInput{
			Kind: protocol.CommandNoop,
		},
	)

	t.Log("delivering oldest queued command")

	delivery := pollTestAgentOnce(
		t,
		f,
		connection,
		session,
	)

	if delivery == nil ||
		delivery.ID != first.ID ||
		delivery.DeliveryID == uuid.Nil ||
		delivery.Kind != protocol.CommandNoop ||
		!delivery.LeaseExpiresAt.Equal(
			now.Add(protocol.CommandLease),
		) {
		t.Fatalf("unexpected initial delivery: %+v", delivery)
	}

	requireLeasedTestCommand(
		t,
		f,
		delivery,
		session.SessionID,
		1,
	)

	t.Log("repeating poll without consuming another attempt")

	duplicate := pollTestAgentOnce(
		t,
		f,
		connection,
		session,
	)

	if duplicate == nil ||
		duplicate.ID != delivery.ID ||
		duplicate.DeliveryID != delivery.DeliveryID ||
		!duplicate.LeaseExpiresAt.Equal(
			delivery.LeaseExpiresAt,
		) {
		t.Fatalf("unexpected repeated delivery: %+v", duplicate)
	}

	requireLeasedTestCommand(
		t,
		f,
		duplicate,
		session.SessionID,
		1,
	)

	t.Log("reconnecting while previous delivery remains leased")

	now = now.Add(protocol.CommandLease / 2)

	reconnected := helloTestAgent(
		t,
		f,
		connection,
	)

	nextSession := testSessionRef(reconnected)

	if nextSession.SessionID == session.SessionID {
		t.Fatal("reconnect reused previous session ID")
	}

	_, err := f.commands.PollOnce(
		f.ctx,
		connection,
		session,
	)
	if !errors.Is(err, agents.ErrInvalidSession) {
		t.Fatalf("expected invalid previous session, got %v", err)
	}

	if command := pollTestAgentOnce(
		t,
		f,
		connection,
		nextSession,
	); command != nil {
		t.Fatal("new session received command before lease expiration")
	}

	t.Log("redelivering command after lease expiration")

	now = delivery.LeaseExpiresAt

	retry := pollTestAgentOnce(
		t,
		f,
		connection,
		nextSession,
	)

	if retry == nil ||
		retry.ID != first.ID ||
		retry.DeliveryID == delivery.DeliveryID ||
		!retry.LeaseExpiresAt.Equal(
			now.Add(protocol.CommandLease),
		) {
		t.Fatalf("unexpected retried delivery: %+v", retry)
	}

	requireLeasedTestCommand(
		t,
		f,
		retry,
		nextSession.SessionID,
		2,
	)

	t.Log("verifying next queued command remains blocked")

	record, err := dbq.Get[model.AgentCommand](f.ctx, f.store.Session().ORM, second.ID)
	if err != nil {
		t.Fatal(err)
	}

	if record.State != model.CommandStateQueued ||
		record.AttemptCount != 0 ||
		record.DeliveryID != nil {
		t.Fatal("second command was delivered concurrently")
	}

	t.Log("exhausting final lease and advancing queue")

	now = now.Add(protocol.CommandLease / 2)

	finalHello := helloTestAgent(
		t,
		f,
		connection,
	)

	finalSession := testSessionRef(finalHello)

	now = retry.LeaseExpiresAt

	next := pollTestAgentOnce(
		t,
		f,
		connection,
		finalSession,
	)

	if next == nil || next.ID != second.ID {
		t.Fatalf("expected second queued command, got %+v", next)
	}

	requireLeasedTestCommand(
		t,
		f,
		next,
		finalSession.SessionID,
		1,
	)

	exhausted, err := dbq.Get[model.AgentCommand](f.ctx, f.store.Session().ORM, first.ID)
	if err != nil {
		t.Fatal(err)
	}

	if exhausted.State != model.CommandStateFailed ||
		exhausted.AttemptCount != 2 ||
		exhausted.ErrorCode != commands.CommandErrorDeliveryExhausted ||
		exhausted.FinishedAt == nil ||
		!exhausted.FinishedAt.Equal(now) {
		t.Fatalf("unexpected exhausted command: %+v", exhausted)
	}

	requireCommandAuditCount(
		t,
		f,
		audit.ActionAgentCommandFailed,
		1,
	)
}

func TestAgentCommandDeliveryExpiration(t *testing.T) {
	f := newAgentFixture(t)

	enrollment, connection := createAuthenticatedTestAgent(
		t,
		f,
	)

	now := time.Now().UTC().Truncate(time.Microsecond)

	f.guard.Now = func() time.Time {
		return now
	}

	hello := helloTestAgent(t, f, connection)
	session := testSessionRef(hello)

	command := enqueueTestAgentCommand(
		t,
		f,
		enrollment.Identity,
		commands.EnqueueCommandInput{
			Kind: protocol.CommandNoop,
			TTL:  time.Second,
		},
	)

	t.Log("clamping lease to command expiration")

	delivery := pollTestAgentOnce(
		t,
		f,
		connection,
		session,
	)

	if delivery == nil ||
		delivery.ID != command.ID ||
		!delivery.LeaseExpiresAt.Equal(command.ExpiresAt) {
		t.Fatalf("unexpected bounded lease: %+v", delivery)
	}

	now = command.ExpiresAt

	t.Log("rejecting redelivery at expiration boundary")

	if next := pollTestAgentOnce(
		t,
		f,
		connection,
		session,
	); next != nil {
		t.Fatal("expired command was redelivered")
	}

	record, err := dbq.Get[model.AgentCommand](f.ctx, f.store.Session().ORM, command.ID)
	if err != nil {
		t.Fatal(err)
	}

	if record.State != model.CommandStateExpired ||
		record.AttemptCount != 1 ||
		record.FinishedAt == nil ||
		!record.FinishedAt.Equal(now) ||
		record.ErrorCode != string(protocol.CommandErrorExpired) {
		t.Fatalf("unexpected expired command: %+v", record)
	}

	requireCommandAuditCount(
		t,
		f,
		audit.ActionAgentCommandExpired,
		1,
	)
}

func TestAgentCommandDeliveryIsolation(t *testing.T) {
	f := newAgentFixture(t)

	enrollment, connection := createAuthenticatedTestAgent(
		t,
		f,
	)

	foreign := enrollCommandTestAgent(
		t,
		f,
		f.outsiderID,
		f.foreignWorkspaceID,
		f.foreignTargetID,
	)

	hello := helloTestAgent(t, f, connection)
	session := testSessionRef(hello)

	foreignCommand := enqueueTestAgentCommand(
		t,
		f,
		foreign.Identity,
		commands.EnqueueCommandInput{
			Kind: protocol.CommandNoop,
		},
	)

	t.Log("rejecting delivery of foreign workspace commands")

	if command := pollTestAgentOnce(
		t,
		f,
		connection,
		session,
	); command != nil {
		t.Fatal("agent received a foreign command")
	}

	ownCommand := enqueueTestAgentCommand(
		t,
		f,
		enrollment.Identity,
		commands.EnqueueCommandInput{
			Kind: protocol.CommandNoop,
		},
	)

	delivery := pollTestAgentOnce(
		t,
		f,
		connection,
		session,
	)

	if delivery == nil || delivery.ID != ownCommand.ID {
		t.Fatalf("expected own command, got %+v", delivery)
	}

	record, err := dbq.Get[model.AgentCommand](f.ctx, f.store.Session().ORM, foreignCommand.ID)
	if err != nil {
		t.Fatal(err)
	}

	if record.State != model.CommandStateQueued ||
		record.AttemptCount != 0 ||
		record.DeliveryID != nil {
		t.Fatal("foreign command state changed")
	}
}
