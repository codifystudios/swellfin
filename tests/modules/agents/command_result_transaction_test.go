package agents_test

import (
	"errors"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/faultdb"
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

				service := agents.NewService(f.store, f.authority, agents.WithClock(f.guard.Now))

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

				case !errors.Is(err, agents.ErrCommandConflict):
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
			case model.CommandStateSucceeded:
				f.requireResultAudits(t, 1, 0)

			case model.CommandStateFailed:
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

	f.faults.FailAudit(func(row faultdb.AuditRow) error {
		if failing && row.Action == string(audit.ActionAgentCommandSucceeded) {
			return injectedErr
		}

		return nil
	})

	f.submit(t, request, agents.ErrUnavailable)

	record := f.record(t, delivery.ID)

	if record.State != model.CommandStateLeased ||
		record.FinishedAt != nil ||
		record.ErrorCode != "" {
		t.Fatalf("command changed despite rollback: %+v", record)
	}

	f.requireResultAudits(t, 0, 0)

	failing = false

	f.submit(t, request, nil)
	f.requireResultAudits(t, 1, 0)
}
