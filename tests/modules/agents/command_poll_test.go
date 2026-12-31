package agents_test

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/agents/access"
	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

type testCommandPollResult struct {
	response protocol.PollResponse
	err      error
}

func TestAgentCommandDeliveryConcurrent(t *testing.T) {
	f := newAgentFixture(t)

	enrollment, connection := createAuthenticatedTestAgent(
		t,
		f,
	)

	hello := helloTestAgent(t, f, connection)
	session := testSessionRef(hello)

	command := enqueueTestAgentCommand(
		t,
		f,
		enrollment.Identity,
		commands.EnqueueCommandInput{
			Kind: protocol.CommandNoop,
		},
	)

	const workers = 8

	start := make(chan struct{})
	results := make(chan testCommandPollResult, workers)

	t.Log("concurrently polling through separate service instances")

	for i := 0; i < workers; i++ {
		go func() {
			service := commands.NewService(access.NewGuard(f.store, f.authority))

			<-start

			response, err := service.PollOnce(
				f.ctx,
				connection,
				session,
			)

			results <- testCommandPollResult{
				response: response,
				err:      err,
			}
		}()
	}

	close(start)

	collected := make([]testCommandPollResult, 0, workers)

	for i := 0; i < workers; i++ {
		collected = append(collected, <-results)
	}

	var first *protocol.Command

	for _, result := range collected {
		if result.err != nil {
			t.Fatal(result.err)
		}

		delivery := result.response.Command

		if delivery == nil || delivery.ID != command.ID {
			t.Fatalf("unexpected delivery: %+v", delivery)
		}

		if first == nil {
			first = delivery
			continue
		}

		if delivery.DeliveryID != first.DeliveryID ||
			!delivery.LeaseExpiresAt.Equal(
				first.LeaseExpiresAt,
			) {
			t.Fatal("concurrent polls received different leases")
		}
	}

	requireLeasedTestCommand(
		t,
		f,
		first,
		session.SessionID,
		1,
	)

	count, err := dbq.Count[model.AgentCommand](f.store.Session().ORM.WithContext(f.ctx).Where("agent_id = ? AND state = ?", enrollment.Identity.AgentID, model.CommandStateLeased))
	if err != nil {
		t.Fatal(err)
	}

	if count != 1 {
		t.Fatalf("expected one active lease, got %d", count)
	}
}

func startTestCommandPoll(
	ctx context.Context,
	service *agents.Service,
	connection *tls.ConnectionState,
	session protocol.SessionRef,
) <-chan testCommandPollResult {
	result := make(chan testCommandPollResult, 1)

	go func() {
		response, err := service.Poll(
			ctx,
			connection,
			protocol.PollRequest{
				Session: session,
			},
		)

		result <- testCommandPollResult{
			response: response,
			err:      err,
		}
	}()

	return result
}

func requireCommandPollWaiting(
	t *testing.T,
	result <-chan testCommandPollResult,
) {
	t.Helper()

	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()

	select {
	case response := <-result:
		t.Fatalf(
			"poll completed unexpectedly: %+v, error: %v",
			response.response,
			response.err,
		)

	case <-timer.C:
	}
}

func receiveTestCommandPoll(
	t *testing.T,
	result <-chan testCommandPollResult,
) testCommandPollResult {
	t.Helper()

	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()

	select {
	case response := <-result:
		return response

	case <-timer.C:
		t.Fatal("poll did not complete in time")
		return testCommandPollResult{}
	}
}

func TestAgentCommandDeliveryLongPolling(t *testing.T) {
	f := newAgentFixture(t)

	enrollment, connection := createAuthenticatedTestAgent(
		t,
		f,
	)

	hello := helloTestAgent(t, f, connection)
	session := testSessionRef(hello)

	ctx, cancel := context.WithTimeout(
		f.ctx,
		5*time.Second,
	)
	defer cancel()

	t.Log("starting long poll against empty queue")

	result := startTestCommandPoll(
		ctx,
		f.service,
		connection,
		session,
	)

	requireCommandPollWaiting(t, result)

	t.Log("enqueueing command while poll is waiting")

	command := enqueueTestAgentCommand(
		t,
		f,
		enrollment.Identity,
		commands.EnqueueCommandInput{
			Kind: protocol.CommandNoop,
		},
	)

	response := receiveTestCommandPoll(t, result)

	if response.err != nil {
		t.Fatal(response.err)
	}

	if response.response.Command == nil ||
		response.response.Command.ID != command.ID {
		t.Fatalf("unexpected poll response: %+v", response.response)
	}

	requireLeasedTestCommand(
		t,
		f,
		response.response.Command,
		session.SessionID,
		1,
	)
}

func TestAgentCommandDeliveryPollCancellation(t *testing.T) {
	f := newAgentFixture(t)

	_, connection := createAuthenticatedTestAgent(
		t,
		f,
	)

	hello := helloTestAgent(t, f, connection)
	session := testSessionRef(hello)

	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()

	result := startTestCommandPoll(
		ctx,
		f.service,
		connection,
		session,
	)

	requireCommandPollWaiting(t, result)

	t.Log("canceling pending long poll")

	cancel()

	response := receiveTestCommandPoll(t, result)

	if !errors.Is(response.err, context.Canceled) {
		t.Fatalf("expected context cancellation, got %v", response.err)
	}

	if response.response.Command != nil {
		t.Fatal("canceled poll returned a command")
	}
}

func TestAgentCommandDeliveryPollRevocation(t *testing.T) {
	f := newAgentFixture(t)

	enrollment, connection := createAuthenticatedTestAgent(
		t,
		f,
	)

	hello := helloTestAgent(t, f, connection)
	session := testSessionRef(hello)

	ctx, cancel := context.WithTimeout(
		f.ctx,
		5*time.Second,
	)
	defer cancel()

	result := startTestCommandPoll(
		ctx,
		f.service,
		connection,
		session,
	)

	requireCommandPollWaiting(t, result)

	t.Log("revoking agent while long poll is waiting")

	if _, err := f.service.RevokeAgent(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		enrollment.Identity.AgentID,
	); err != nil {
		t.Fatal(err)
	}

	response := receiveTestCommandPoll(t, result)

	if !errors.Is(response.err, agents.ErrAgentRevoked) &&
		!errors.Is(response.err, agents.ErrInvalidCredential) {
		t.Fatalf(
			"expected revoked agent or credential rejection, got %v",
			response.err,
		)
	}

	if response.response.Command != nil {
		t.Fatal("revoked agent received a command")
	}
}

func TestAgentCommandDeliveryPollTimeout(t *testing.T) {
	f := newAgentFixture(t)

	_, connection := createAuthenticatedTestAgent(
		t,
		f,
	)

	hello := helloTestAgent(t, f, connection)
	session := testSessionRef(hello)

	ctx, cancel := context.WithTimeout(
		f.ctx,
		protocol.MaxPollWait+5*time.Second,
	)
	defer cancel()

	t.Log("waiting for maximum long polling duration")

	started := time.Now()

	response, err := f.service.Poll(
		ctx,
		connection,
		protocol.PollRequest{
			Session: session,
		},
	)

	elapsed := time.Since(started)

	if err != nil {
		t.Fatal(err)
	}

	if response.Command != nil {
		t.Fatal("empty poll returned a command")
	}

	if elapsed < protocol.MaxPollWait ||
		elapsed > protocol.MaxPollWait+5*time.Second {
		t.Fatalf("unexpected long poll duration: %v", elapsed)
	}

	t.Logf("empty poll completed after %v", elapsed)
}
