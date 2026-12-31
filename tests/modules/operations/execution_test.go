package operations_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/operations"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func createExecutionTestOperation(
	t *testing.T,
	f operationFixture,
) *model.Operation {
	t.Helper()

	result, err := f.service.Create(
		f.ctx,
		f.ownerID,
		f.workspaceID,
		operations.CreateInput{
			Kind:           operations.KindNoop,
			IdempotencyKey: "execution-" + uuid.NewString(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	id, err := uuid.Parse(result.Operation.ID)
	if err != nil {
		t.Fatal(err)
	}

	record, err := dbq.Get[model.Operation](f.ctx, f.store.Session().ORM, id)
	if err != nil {
		t.Fatal(err)
	}

	return record
}

func TestOperationExecutionSuccess(t *testing.T) {
	f := newOperationFixture(t)
	record := createExecutionTestOperation(t, f)

	t.Log("rejecting unrelated River job")

	_, err := f.service.BeginExecution(
		f.ctx,
		record.ID,
		record.RiverJobID+1,
		1,
	)
	if !errors.Is(err, operations.ErrStaleExecution) {
		t.Fatalf("expected stale execution, got %v", err)
	}

	t.Log("starting first execution attempt")

	execution, err := f.service.BeginExecution(
		f.ctx,
		record.ID,
		record.RiverJobID,
		1,
	)
	if err != nil {
		t.Fatal(err)
	}

	if !execution.ShouldRun() {
		t.Fatal("expected runnable execution")
	}

	if execution.Timeout != 30*time.Second {
		t.Fatal("unexpected execution timeout")
	}

	t.Log("rejecting duplicate delivery")

	_, err = f.service.BeginExecution(
		f.ctx,
		record.ID,
		record.RiverJobID,
		1,
	)
	if !errors.Is(err, operations.ErrStaleExecution) {
		t.Fatalf("expected stale execution, got %v", err)
	}

	t.Log("completing operation")

	status, err := f.service.FinishExecution(
		f.ctx,
		execution,
		operations.OutcomeSucceeded,
	)
	if err != nil {
		t.Fatal(err)
	}

	if status != operations.StatusSucceeded {
		t.Fatalf("unexpected status: %s", status)
	}

	result, err := dbq.Get[model.Operation](f.ctx, f.store.Session().ORM, record.ID)
	if err != nil {
		t.Fatal(err)
	}

	if result.Status != model.OperationStatusSucceeded ||
		result.AttemptCount != 1 ||
		result.StartedAt == nil ||
		result.FinishedAt == nil ||
		result.RunToken != nil {
		t.Fatal("unexpected completed operation state")
	}

	t.Log("preventing reexecution of completed operation")

	repeated, err := f.service.BeginExecution(
		f.ctx,
		record.ID,
		record.RiverJobID,
		2,
	)
	if err != nil {
		t.Fatal(err)
	}

	if repeated.ShouldRun() ||
		repeated.Status != operations.StatusSucceeded {
		t.Fatal("completed operation became runnable again")
	}
}

func TestOperationExecutionRetries(t *testing.T) {
	f := newOperationFixture(t)
	record := createExecutionTestOperation(t, f)

	var firstStartedAt *time.Time

	for attempt := 1; attempt <= record.MaxAttempts; attempt++ {
		execution, err := f.service.BeginExecution(
			f.ctx,
			record.ID,
			record.RiverJobID,
			attempt,
		)
		if err != nil {
			t.Fatal(err)
		}

		if !execution.ShouldRun() {
			t.Fatal("expected runnable retry")
		}

		status, err := f.service.FinishExecution(
			f.ctx,
			execution,
			operations.OutcomeTimeout,
		)
		if err != nil {
			t.Fatal(err)
		}

		result, err := dbq.Get[model.Operation](f.ctx, f.store.Session().ORM, record.ID)
		if err != nil {
			t.Fatal(err)
		}

		if result.AttemptCount != attempt ||
			result.ErrorCode != operations.ErrorCodeTimeout ||
			result.RunToken != nil ||
			result.StartedAt == nil {
			t.Fatal("unexpected execution attempt state")
		}

		if firstStartedAt == nil {
			firstStartedAt = result.StartedAt
		} else if !firstStartedAt.Equal(*result.StartedAt) {
			t.Fatal("initial start timestamp changed during retry")
		}

		if attempt < record.MaxAttempts {
			if status != operations.StatusRetrying ||
				result.FinishedAt != nil {
				t.Fatal("expected retrying operation")
			}

			continue
		}

		if status != operations.StatusFailed ||
			result.FinishedAt == nil {
			t.Fatal("expected terminal failed operation")
		}
	}
}

func TestOperationExecutionRecovery(t *testing.T) {
	f := newOperationFixture(t)
	record := createExecutionTestOperation(t, f)

	t.Log("starting original worker attempt")

	first, err := f.service.BeginExecution(
		f.ctx,
		record.ID,
		record.RiverJobID,
		1,
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Log("simulating recovery after worker disappearance")

	second, err := f.service.BeginExecution(
		f.ctx,
		record.ID,
		record.RiverJobID,
		2,
	)
	if err != nil {
		t.Fatal(err)
	}

	if first.RunToken == second.RunToken {
		t.Fatal("execution token was reused")
	}

	t.Log("rejecting outdated worker result")

	_, err = f.service.FinishExecution(
		f.ctx,
		first,
		operations.OutcomeSucceeded,
	)
	if !errors.Is(err, operations.ErrStaleExecution) {
		t.Fatalf("expected stale execution, got %v", err)
	}

	t.Log("persisting worker interruption")

	status, err := f.service.FinishExecution(
		f.ctx,
		second,
		operations.OutcomeInterrupted,
	)
	if err != nil {
		t.Fatal(err)
	}

	if status != operations.StatusRetrying {
		t.Fatal("interrupted operation should remain retryable")
	}

	t.Log("resuming interrupted execution attempt")

	resumed, err := f.service.BeginExecution(
		f.ctx,
		record.ID,
		record.RiverJobID,
		2,
	)
	if err != nil {
		t.Fatal(err)
	}

	if !resumed.ShouldRun() ||
		resumed.RunToken == second.RunToken {
		t.Fatal("expected a fresh execution token")
	}

	_, err = f.service.FinishExecution(
		f.ctx,
		second,
		operations.OutcomeFailed,
	)
	if !errors.Is(err, operations.ErrStaleExecution) {
		t.Fatalf("expected stale execution, got %v", err)
	}

	status, err = f.service.FinishExecution(
		f.ctx,
		resumed,
		operations.OutcomeSucceeded,
	)
	if err != nil {
		t.Fatal(err)
	}

	if status != operations.StatusSucceeded {
		t.Fatal("recovered execution did not succeed")
	}
}

func TestOperationConcurrentExecution(t *testing.T) {
	f := newOperationFixture(t)
	record := createExecutionTestOperation(t, f)

	type response struct {
		execution operations.Execution
		err       error
	}

	responses := make(chan response, 2)
	start := make(chan struct{})

	var wg sync.WaitGroup

	for range 2 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			execution, err := f.service.BeginExecution(
				f.ctx,
				record.ID,
				record.RiverJobID,
				1,
			)

			responses <- response{
				execution: execution,
				err:       err,
			}
		}()
	}

	close(start)
	wg.Wait()
	close(responses)

	var winner operations.Execution

	successes := 0
	rejections := 0

	for response := range responses {
		switch {
		case response.err == nil:
			successes++
			winner = response.execution

		case errors.Is(response.err, operations.ErrStaleExecution):
			rejections++

		default:
			t.Fatal(response.err)
		}
	}

	if successes != 1 ||
		rejections != 1 ||
		!winner.ShouldRun() {
		t.Fatal("expected exactly one accepted execution attempt")
	}

	status, err := f.service.FinishExecution(
		f.ctx,
		winner,
		operations.OutcomeSucceeded,
	)
	if err != nil {
		t.Fatal(err)
	}

	if status != operations.StatusSucceeded {
		t.Fatal("winning execution did not succeed")
	}
}

func TestOperationExecutionCancellation(t *testing.T) {
	f := newOperationFixture(t)
	record := createExecutionTestOperation(t, f)

	execution, err := f.service.BeginExecution(
		f.ctx,
		record.ID,
		record.RiverJobID,
		1,
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Log("simulating cancellation request")

	_, err = dbq.Update[model.Operation](f.ctx, f.store.Session().ORM, record.ID, map[string]any{
		"status":              model.OperationStatusCancelRequested,
		"cancel_requested_at": time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Log("acknowledging canceled execution")

	status, err := f.service.FinishExecution(
		f.ctx,
		execution,
		operations.OutcomeSucceeded,
	)
	if err != nil {
		t.Fatal(err)
	}

	if status != operations.StatusCanceled {
		t.Fatalf("unexpected cancellation status: %s", status)
	}

	result, err := dbq.Get[model.Operation](f.ctx, f.store.Session().ORM, record.ID)
	if err != nil {
		t.Fatal(err)
	}

	if result.Status != model.OperationStatusCanceled ||
		result.FinishedAt == nil ||
		result.CancelRequestedAt == nil ||
		result.RunToken != nil {
		t.Fatal("unexpected canceled operation state")
	}
}
