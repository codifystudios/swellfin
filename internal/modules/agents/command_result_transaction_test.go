package agents

import (
	"context"
	"errors"
	"testing"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcommand"
)

func TestAgentCommandResultConcurrent(t *testing.T) {
	tests := []struct {
		name         string
		codes        []protocol.CommandErrorCode
		wantAccepted int
	}{
		{
			name:         "identical",
			codes:        []protocol.CommandErrorCode{protocol.CommandErrorNone},
			wantAccepted: 8,
		},
		{
			name: "conflicting",
			codes: []protocol.CommandErrorCode{
				protocol.CommandErrorNone,
				protocol.CommandErrorExecutionFailed,
			},
			wantAccepted: 4,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newCommandResultFixture(t)
			delivery := f.deliver(t, commands.EnqueueCommandInput{})

			const workers = 8

			start := make(chan struct{})
			results := make(chan error, workers)

			for i := range workers {
				request := f.result(delivery, test.codes[i%len(test.codes)])

				service := NewService(f.store.Client, f.authority)
				service.guard.Now = f.service.guard.Now

				go func() {
					<-start

					_, err := service.SubmitCommandResult(
						f.ctx,
						f.connection,
						request,
					)

					results <- err
				}()
			}

			close(start)

			accepted := 0

			for range workers {
				switch err := <-results; {
				case err == nil:
					accepted++

				case !errors.Is(err, ErrCommandConflict):
					t.Errorf("unexpected error: %v", err)
				}
			}

			if accepted != test.wantAccepted {
				t.Fatalf(
					"expected %d accepted results, got %d",
					test.wantAccepted,
					accepted,
				)
			}

			switch f.record(t, delivery.ID).State {
			case agentcommand.StateSucceeded:
				f.requireResultAudits(t, 1, 0)

			case agentcommand.StateFailed:
				f.requireResultAudits(t, 0, 1)

			default:
				t.Fatal("command was not finished")
			}
		})
	}
}

func TestAgentCommandResultAuditRollback(t *testing.T) {
	f := newCommandResultFixture(t)
	delivery := f.deliver(t, commands.EnqueueCommandInput{})
	request := f.result(delivery, protocol.CommandErrorNone)

	injectedErr := errors.New("injected result audit failure")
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
							action == string(audit.ActionAgentCommandSucceeded) {
							return nil, injectedErr
						}
					}

					return next.Mutate(ctx, mutation)
				},
			)
		},
	)

	f.submit(t, request, ErrUnavailable)

	record := f.record(t, delivery.ID)

	if record.State != agentcommand.StateLeased ||
		record.FinishedAt != nil ||
		record.ErrorCode != "" {
		t.Fatalf("command changed despite rollback: %+v", record)
	}

	f.requireResultAudits(t, 0, 0)

	failing = false

	f.submit(t, request, nil)
	f.requireResultAudits(t, 1, 0)
}
