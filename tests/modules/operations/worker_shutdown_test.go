package operations_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverdatabasesql"
	"github.com/riverqueue/river/rivertype"

	"github.com/codify-studios/swellfin/internal/modules/operations"
	"github.com/codify-studios/swellfin/internal/platform/jobs"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func TestOperationWorkerGracefulShutdown(t *testing.T) {
	f := newOperationFixture(t)

	worker, err := operations.NewWorker(f.service)
	if err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{}, 1)
	release := make(chan struct{})

	worker.Execute = func(
		ctx context.Context,
		_ operations.Execution,
	) error {
		started <- struct{}{}

		select {
		case <-release:
			return nil

		case <-ctx.Done():
			return ctx.Err()
		}
	}

	client := newTestWorkerClient(t, f, worker)

	record := createExecutionTestOperation(t, f)

	select {
	case <-started:
	case <-time.After(15 * time.Second):
		t.Fatal("worker did not start")
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}

	t.Log("requesting graceful worker shutdown")

	stopCtx, cancel := context.WithTimeout(
		context.Background(),
		200*time.Millisecond,
	)
	defer cancel()

	err = client.Stop(stopCtx)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf(
			"expected graceful shutdown to wait for active job, got %v",
			err,
		)
	}

	t.Log("allowing active operation to complete")

	close(release)

	select {
	case <-client.Stopped():
	case <-time.After(15 * time.Second):
		t.Fatal("worker did not stop gracefully")
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}

	waitForWorkerResult(
		t,
		f,
		client,
		record.ID,
		record.RiverJobID,
		operations.StatusSucceeded,
		rivertype.JobStateCompleted,
		1,
	)
}

func TestOperationWorkerInterruptedShutdown(t *testing.T) {
	f := newOperationFixture(t)

	worker, err := operations.NewWorker(f.service)
	if err != nil {
		t.Fatal(err)
	}

	started := make(chan operations.Execution, 1)

	worker.Execute = func(
		ctx context.Context,
		execution operations.Execution,
	) error {
		started <- execution

		<-ctx.Done()

		return ctx.Err()
	}

	client := newTestWorkerClient(t, f, worker)

	record := createExecutionTestOperation(t, f)

	var original operations.Execution

	select {
	case original = <-started:
	case <-time.After(15 * time.Second):
		t.Fatal("worker did not start")
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}

	t.Log("interrupting a running worker")

	stopCtx, cancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)
	defer cancel()

	if err := client.StopAndCancel(stopCtx); err != nil {
		t.Fatal(err)
	}

	t.Log("checking interrupted operation and retry budget")

	waitForWorkerResult(
		t,
		f,
		client,
		record.ID,
		record.RiverJobID,
		operations.StatusRetrying,
		rivertype.JobStateAvailable,
		0,
	)

	current, err := dbq.Get[model.Operation](f.ctx, f.store.Session().ORM, record.ID)
	if err != nil {
		t.Fatal(err)
	}

	if current.ErrorCode != operations.ErrorCodeWorkerInterrupted {
		t.Fatalf(
			"unexpected error code: %s",
			current.ErrorCode,
		)
	}

	if current.RunToken != nil {
		t.Fatal("interrupted execution token was not cleared")
	}

	job, err := client.JobGet(
		f.ctx,
		record.RiverJobID,
	)
	if err != nil {
		t.Fatal(err)
	}

	if job.MaxAttempts != jobs.OperationMaxAttempts {
		t.Fatal("worker interruption changed maximum attempts")
	}

	t.Log("starting replacement worker")

	replacement, err := operations.NewWorker(f.service)
	if err != nil {
		t.Fatal(err)
	}

	resumed := make(chan operations.Execution, 1)

	run := replacement.Execute
	replacement.Execute = func(
		ctx context.Context,
		execution operations.Execution,
	) error {
		resumed <- execution

		return run(ctx, execution)
	}

	replacementClient := startReplacementTestWorker(
		t,
		f,
		job.Queue,
		replacement,
	)

	waitForWorkerResult(
		t,
		f,
		replacementClient,
		record.ID,
		record.RiverJobID,
		operations.StatusSucceeded,
		rivertype.JobStateCompleted,
		1,
	)

	select {
	case execution := <-resumed:
		if execution.Attempt != original.Attempt {
			t.Fatal("interruption consumed a retry attempt")
		}

		if execution.RunToken == original.RunToken {
			t.Fatal("replacement worker reused stale execution token")
		}

	default:
		t.Fatal("replacement worker did not execute operation")
	}

	current, err = dbq.Get[model.Operation](f.ctx, f.store.Session().ORM, record.ID)
	if err != nil {
		t.Fatal(err)
	}

	if current.AttemptCount != 1 {
		t.Fatalf(
			"unexpected attempt count: %d",
			current.AttemptCount,
		)
	}

	if current.ErrorCode != "" {
		t.Fatal("successful recovery did not clear error code")
	}
}

func startReplacementTestWorker(
	t *testing.T,
	f operationFixture,
	queue string,
	worker *operations.Worker,
) *river.Client[*sql.Tx] {
	t.Helper()

	workers := river.NewWorkers()

	if err := river.AddWorkerSafely[jobs.OperationArgs](
		workers,
		worker,
	); err != nil {
		t.Fatal(err)
	}

	client, err := river.NewClient(
		riverdatabasesql.New(f.store.SQLDB()),
		&river.Config{
			Schema:                 "public",
			PollOnly:               true,
			FetchOnlyKnownKinds:    true,
			LeaderElectionDisabled: true,
			FetchPollInterval:      time.Second,
			JobTimeout:             time.Minute,

			Queues: map[string]river.QueueConfig{
				queue: {
					MaxWorkers: 1,
				},
			},

			Workers: workers,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := client.Start(f.ctx); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(
			context.Background(),
			15*time.Second,
		)
		defer cancel()

		if err := client.StopAndCancel(ctx); err != nil {
			t.Errorf("stop replacement worker: %v", err)
		}
	})

	return client
}
