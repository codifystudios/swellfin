package operations_test

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river/rivertype"

	"github.com/codify-studios/swellfin/internal/modules/operations"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/jobs"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/tests/dbq"
)

type trackingEnqueuer struct {
	producer *jobs.Producer
	mu       sync.Mutex
	ids      []uuid.UUID
}

func (p *trackingEnqueuer) EnqueueOperationTx(
	ctx context.Context,
	tx *sql.Tx,
	operationID uuid.UUID,
) (int64, error) {
	p.mu.Lock()
	p.ids = append(p.ids, operationID)
	p.mu.Unlock()

	return p.producer.EnqueueOperationTx(
		ctx,
		tx,
		operationID,
	)
}

func (p *trackingEnqueuer) operationIDs() []uuid.UUID {
	p.mu.Lock()
	defer p.mu.Unlock()

	return append([]uuid.UUID(nil), p.ids...)
}

type operationFixture struct {
	ctx      context.Context
	store    *database.Store
	service  *operations.Service
	producer *trackingEnqueuer
	// current is the producer the service uses, shared by copies of the fixture.
	current            *testEnqueuer
	workspaceID        uuid.UUID
	foreignWorkspaceID uuid.UUID
	ownerID            uuid.UUID
	adminID            uuid.UUID
	memberID           uuid.UUID
	viewerID           uuid.UUID
	outsiderID         uuid.UUID
}

func newOperationFixture(t *testing.T) operationFixture {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsedURL, err := url.Parse(databaseURL)
	if err != nil || parsedURL.Path != "/swellfin_test" {
		t.Fatal("operation tests require swellfin_test database")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		90*time.Second,
	)
	t.Cleanup(cancel)

	store, err := database.Open(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	producer, err := jobs.NewProducer(ctx, store.SQLDB())
	if err != nil {
		t.Fatal(err)
	}

	tracker := &trackingEnqueuer{
		producer: producer,
	}

	service, err := operations.NewService(store, tracker)
	if err != nil {
		t.Fatal(err)
	}

	f := operationFixture{
		ctx:                ctx,
		store:              store,
		service:            service,
		producer:           tracker,
		current:            new(testEnqueuer),
		workspaceID:        uuid.New(),
		foreignWorkspaceID: uuid.New(),
		ownerID:            uuid.New(),
		adminID:            uuid.New(),
		memberID:           uuid.New(),
		viewerID:           uuid.New(),
		outsiderID:         uuid.New(),
	}
	*f.current = tracker

	t.Cleanup(func() {
		cleanupOperationFixture(t, f)
	})

	hash, err := security.HashPassword(
		"integration-test-password",
	)
	if err != nil {
		t.Fatal(err)
	}

	err = store.InTx(ctx, nil, func(tx database.Tx) error {
		client := tx.ORM

		for _, id := range []uuid.UUID{
			f.ownerID,
			f.adminID,
			f.memberID,
			f.viewerID,
			f.outsiderID,
		} {
			_, err := dbq.Create(ctx, client, &model.User{
				ID:           id,
				Email:        id.String() + "@example.com",
				DisplayName:  "Operation Integration Test",
				PasswordHash: hash,
				IsActive:     true,
			})
			if err != nil {
				return err
			}
		}

		for _, id := range []uuid.UUID{
			f.workspaceID,
			f.foreignWorkspaceID,
		} {
			_, err := dbq.Create(ctx, client, &model.Workspace{
				ID:   id,
				Name: "Operation Integration Test",
				Slug: "test-" + id.String(),
			})
			if err != nil {
				return err
			}
		}

		memberships := []struct {
			userID      uuid.UUID
			workspaceID uuid.UUID
			role        model.Role
		}{
			{f.ownerID, f.workspaceID, model.RoleOwner},
			{f.adminID, f.workspaceID, model.RoleAdmin},
			{f.memberID, f.workspaceID, model.RoleMember},
			{f.viewerID, f.workspaceID, model.RoleViewer},
			{f.outsiderID, f.foreignWorkspaceID, model.RoleOwner},
			{f.ownerID, f.foreignWorkspaceID, model.RoleAdmin},
		}

		for _, membership := range memberships {
			_, err := dbq.Create(ctx, client, &model.WorkspaceMembership{
				UserID:      membership.userID,
				WorkspaceID: membership.workspaceID,
				Role:        membership.role,
				ID:          uuid.New(),
			})
			if err != nil {
				return err
			}
		}

		return nil
	},
	)
	if err != nil {
		t.Fatal(err)
	}

	return f
}

func cleanupOperationFixture(
	t *testing.T,
	f operationFixture,
) {
	t.Helper()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()

	for _, id := range f.producer.operationIDs() {
		_, err := f.store.SQLDB().ExecContext(
			ctx,
			`DELETE FROM public.river_job
			WHERE kind = $1
			AND args->>'operationId' = $2`,
			OperationArgsKind(),
			id.String(),
		)
		if err != nil {
			t.Errorf("cleanup River job: %v", err)
		}
	}

	client := f.store.Session().ORM

	workspaceIDs := []uuid.UUID{
		f.workspaceID,
		f.foreignWorkspaceID,
	}

	userIDs := []uuid.UUID{
		f.ownerID,
		f.adminID,
		f.memberID,
		f.viewerID,
		f.outsiderID,
	}

	operations := []struct {
		name string
		run  func(context.Context) (int, error)
	}{
		{
			name: "operations",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Operation](client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
			},
		},
		{
			name: "memberships",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.WorkspaceMembership](client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
			},
		},
		{
			name: "workspaces",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Workspace](client.WithContext(ctx).Where("id IN ?", workspaceIDs))
			},
		},
		{
			name: "users",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.User](client.WithContext(ctx).Where("id IN ?", userIDs))
			},
		},
	}

	for _, operation := range operations {
		if _, err := operation.run(ctx); err != nil {
			t.Errorf(
				"cleanup %s failed: %v",
				operation.name,
				err,
			)
		}
	}
}

func OperationArgsKind() string {
	return (jobs.OperationArgs{}).Kind()
}

func (f operationFixture) jobCount(
	t *testing.T,
	operationID uuid.UUID,
) int {
	t.Helper()

	var count int

	err := f.store.SQLDB().QueryRowContext(
		f.ctx,
		`SELECT COUNT(*)
		FROM public.river_job
		WHERE kind = $1
		AND args->>'operationId' = $2`,
		OperationArgsKind(),
		operationID.String(),
	).Scan(&count)
	if err != nil {
		t.Fatal(err)
	}

	return count
}

// The parts of a producer that a service looks for.
type testEnqueuer interface {
	EnqueueOperationTx(ctx context.Context, tx *sql.Tx, operationID uuid.UUID) (int64, error)
}

type testCanceler interface {
	CancelOperationTx(ctx context.Context, tx *sql.Tx, operationID uuid.UUID, jobID int64) (rivertype.JobState, error)
}

type testReconcileQueue interface {
	testCanceler

	GetOperationJobTx(ctx context.Context, tx *sql.Tx, operationID uuid.UUID, jobID int64) (*rivertype.JobRow, error)
}

// useProducer replaces the service of the fixture in place, so that workers
// which already hold it see the new producer.
func useProducer(t *testing.T, f operationFixture, producer testEnqueuer) {
	t.Helper()

	service, err := operations.NewService(f.store, producer)
	if err != nil {
		t.Fatal(err)
	}

	*f.service = *service
	*f.current = producer
}
