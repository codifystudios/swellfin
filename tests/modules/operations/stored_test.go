package operations_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/operations"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/jobs"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/apitest"
	"github.com/codify-studios/swellfin/tests/rowlock"
)

type fixture struct {
	*apitest.Env
	service *operations.Service
}

func newFixture(t *testing.T) fixture {
	t.Helper()

	env := apitest.New(t, func(huma.API, *database.Store, *apitest.Events) {})

	producer, err := jobs.NewProducer(t.Context(), env.Store.SQLDB())
	if err != nil {
		t.Fatal(err)
	}

	service, err := operations.NewService(env.Store, producer)
	if err != nil {
		t.Fatal(err)
	}

	// Operations keep their workspace from being deleted.
	t.Cleanup(func() {
		for _, statement := range []string{
			`DELETE FROM river_job WHERE id IN (SELECT river_job_id FROM operations WHERE workspace_id = $1)`,
			`DELETE FROM operations WHERE workspace_id = $1`,
		} {
			if _, err := env.Store.SQLDB().ExecContext(context.Background(), statement, env.WorkspaceID); err != nil {
				t.Error(err)
			}
		}
	})

	return fixture{Env: env, service: service}
}

func (f fixture) create(t *testing.T, actorID uuid.UUID) error {
	t.Helper()

	_, err := f.service.Create(t.Context(), actorID, f.WorkspaceID,
		operations.CreateInput{Kind: operations.KindNoop, IdempotencyKey: "stored-" + uuid.NewString()})

	return err
}

func (f fixture) operation(t *testing.T) model.Operation {
	t.Helper()

	result, err := f.service.Create(t.Context(), f.OwnerID, f.WorkspaceID,
		operations.CreateInput{Kind: operations.KindNoop, IdempotencyKey: "stored-" + uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}

	var record model.Operation

	err = f.Store.Session().ORM.WithContext(t.Context()).Where("id = ?", result.Operation.ID).Take(&record).Error
	if err != nil {
		t.Fatal(err)
	}

	return record
}

// Reconciliation picks operations by updated_at, so every change must stamp it.
func TestOperationChangesStampTheUpdate(t *testing.T) {
	f := newFixture(t)
	record := f.operation(t)

	stored := func() operations.Summary {
		t.Helper()

		summary, err := f.service.Get(t.Context(), f.OwnerID, f.WorkspaceID, record.ID)
		if err != nil {
			t.Fatal(err)
		}

		return summary
	}

	last := stored().UpdatedAt
	stamped := func(step string) {
		t.Helper()

		current := stored().UpdatedAt
		if !current.After(last) {
			t.Errorf("%s left updated_at at %v", step, current.Format(time.RFC3339Nano))
		}

		last = current
	}

	execution, err := f.service.BeginExecution(t.Context(), record.ID, record.RiverJobID, 1)
	if err != nil {
		t.Fatal(err)
	}

	stamped("beginning")

	if _, err := f.service.FinishExecution(t.Context(), execution, operations.OutcomeInterrupted); err != nil {
		t.Fatal(err)
	}

	stamped("finishing")

	cancellation, err := f.service.Cancel(t.Context(), f.OwnerID, f.WorkspaceID, record.ID)
	if err != nil {
		t.Fatal(err)
	}

	stamped("canceling")

	answered, err := json.Marshal(cancellation.Operation)
	if err != nil {
		t.Fatal(err)
	}

	read, err := json.Marshal(stored())
	if err != nil {
		t.Fatal(err)
	}

	if string(answered) != string(read) {
		t.Errorf("cancellation answered %s, stored is %s", answered, read)
	}
}

func TestOperationChangesLockTheirRows(t *testing.T) {
	f := newFixture(t)
	record, running, stale := f.operation(t), f.operation(t), f.operation(t)

	execution, err := f.service.BeginExecution(t.Context(), running.ID, running.RiverJobID, 1)
	if err != nil {
		t.Fatal(err)
	}

	// Old enough that reconciling up to the next day sees no other operation.
	longAgo := time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC)

	_, err = f.Store.SQLDB().ExecContext(t.Context(), "UPDATE operations SET updated_at = $1 WHERE id = $2", longAgo, stale.ID)
	if err != nil {
		t.Fatal(err)
	}

	const (
		operationRow  = "SELECT 1 FROM operations WHERE id = $1"
		operationLock = `SELECT % FROM "operations"%FOR UPDATE`
	)

	for _, test := range []struct {
		name, hold, waiting string
		id                  uuid.UUID
		operation           func() error
	}{
		{
			"creating locks the workspace", "SELECT 1 FROM workspaces WHERE id = $1",
			`SELECT % FROM "workspaces"%FOR UPDATE`, f.WorkspaceID,
			func() error { return f.create(t, f.OwnerID) },
		},
		{
			"creating locks the membership", "SELECT 1 FROM workspace_memberships WHERE user_id = $1",
			`SELECT % FROM "workspace_memberships"%FOR UPDATE`, f.AdminID,
			func() error { return f.create(t, f.AdminID) },
		},
		{
			"executing locks the operation", operationRow, operationLock, record.ID,
			func() error {
				_, err := f.service.BeginExecution(t.Context(), record.ID, record.RiverJobID, 1)

				return err
			},
		},
		{
			"canceling locks the operation", operationRow, operationLock, record.ID,
			func() error {
				_, err := f.service.Cancel(t.Context(), f.OwnerID, f.WorkspaceID, record.ID)

				return err
			},
		},
		{
			"finishing locks the operation", operationRow, operationLock, running.ID,
			func() error {
				_, err := f.service.FinishExecution(t.Context(), execution, operations.OutcomeInterrupted)

				return err
			},
		},
		{
			"reconciling locks the operation", operationRow, operationLock, stale.ID,
			func() error {
				_, err := f.service.ReconcileBatch(t.Context(), uuid.Nil, longAgo.AddDate(0, 0, 1), 10)

				return err
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Inserts and updates of other columns pass a key share.
			err := rowlock.Run(t, f.Store.SQLDB(), rowlock.Contention{
				Hold: test.hold + " FOR KEY SHARE", Waiting: test.waiting,
			}, test.id, test.operation)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
