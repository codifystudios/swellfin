package environments_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/environments"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func TestEnvironmentConcurrency(t *testing.T) {
	ctx, store, client, hash := openEnvironmentTest(t)

	t.Run("concurrent_creation_preserves_slug_uniqueness", func(t *testing.T) {
		f := newEnvironmentFixture(t, ctx, store, hash)

		start := make(chan struct{})
		outcomes := make(chan error, 2)

		for _, actorID := range []uuid.UUID{
			f.ownerID,
			f.adminID,
		} {
			go func(actorID uuid.UUID) {
				<-start

				_, err := f.service.Create(
					ctx,
					asUser(actorID),
					f.workspaceID,
					f.projectID,
					environments.CreateInput{
						Name: "Production",
						Slug: "production",
					},
				)

				outcomes <- err
			}(actorID)
		}

		close(start)

		successful := 0

		for range 2 {
			err := <-outcomes

			if err == nil {
				successful++
			} else if !errors.Is(err, environments.ErrConflict) {
				t.Errorf(
					"unexpected creation error: %v",
					err,
				)
			}
		}

		if successful != 1 {
			t.Fatalf(
				"expected exactly one creation, got %d",
				successful,
			)
		}

		items, err := f.service.List(
			ctx,
			asUser(f.ownerID),
			f.workspaceID,
			f.projectID,
		)
		if err != nil || len(items) != 1 {
			t.Fatal("unexpected environment count")
		}

		requireEnvironmentAuditCount(
			t,
			ctx,
			client,
			environmentTestID(t, items[0]),
			1,
		)
	})

	t.Run("concurrent_restore_and_delete_cannot_both_succeed", func(t *testing.T) {
		f := newEnvironmentFixture(t, ctx, store, hash)

		item := createTestEnvironment(
			t, ctx, f,
			f.ownerID,
			f.workspaceID,
			f.projectID,
			"production",
		)

		id := environmentTestID(t, item)

		_, err := f.service.Archive(
			ctx,
			asUser(f.ownerID),
			f.workspaceID,
			f.projectID,
			id,
		)
		if err != nil {
			t.Fatal(err)
		}

		type outcome struct {
			changed bool
			err     error
		}

		start := make(chan struct{})
		outcomes := make(chan outcome, 2)

		go func() {
			<-start

			_, err := f.service.Delete(
				ctx,
				asUser(f.ownerID),
				f.workspaceID,
				f.projectID,
				id,
				environments.DeleteInput{
					ConfirmationSlug: item.Slug,
				},
			)

			outcomes <- outcome{
				changed: err == nil,
				err:     err,
			}
		}()

		go func() {
			<-start

			result, err := f.service.Restore(
				ctx,
				asUser(f.adminID),
				f.workspaceID,
				f.projectID,
				id,
			)

			outcomes <- outcome{
				changed: result.Changed,
				err:     err,
			}
		}()

		close(start)

		successful := 0

		for range 2 {
			result := <-outcomes

			if result.err != nil {
				if !errors.Is(result.err, environments.ErrConflict) &&
					!errors.Is(result.err, environments.ErrNotFound) {
					t.Errorf(
						"unexpected lifecycle error: %v",
						result.err,
					)
				}

				continue
			}

			if !result.changed {
				t.Error("unexpected no-op mutation")
				continue
			}

			successful++
		}

		if successful != 1 {
			t.Fatalf(
				"expected one successful mutation, got %d",
				successful,
			)
		}

		requireEnvironmentAuditCount(
			t,
			ctx,
			client,
			id,
			3,
		)
	})

	t.Run("environment_creation_waits_for_project_mutation", func(t *testing.T) {
		f := newEnvironmentFixture(t, ctx, store, hash)

		tx := client.WithContext(ctx).Begin()
		if tx.Error != nil {
			t.Fatal(tx.Error)
		}
		defer tx.Rollback()

		err := dbq.Set[model.Project](ctx, tx, f.projectID, map[string]any{"archived_at": time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}

		blockedCtx, cancel := context.WithTimeout(
			ctx,
			time.Second,
		)
		defer cancel()

		_, err = f.service.Create(
			blockedCtx,
			asUser(f.ownerID),
			f.workspaceID,
			f.projectID,
			environments.CreateInput{
				Name: "Blocked",
				Slug: "blocked",
			},
		)

		if err == nil ||
			!errors.Is(blockedCtx.Err(), context.DeadlineExceeded) {
			t.Fatalf(
				"expected creation to wait for project lock, got %v",
				err,
			)
		}

		if err := tx.Commit().Error; err != nil {
			t.Fatal(err)
		}

		_, err = f.service.Create(
			ctx,
			asUser(f.ownerID),
			f.workspaceID,
			f.projectID,
			environments.CreateInput{
				Name: "Blocked",
				Slug: "blocked",
			},
		)
		if !errors.Is(err, environments.ErrConflict) {
			t.Fatalf(
				"expected archived project conflict, got %v",
				err,
			)
		}

		items, err := f.service.List(
			ctx,
			asUser(f.ownerID),
			f.workspaceID,
			f.projectID,
		)
		if err != nil || len(items) != 0 {
			t.Fatal("blocked creation persisted an environment")
		}
	})
}
