package environments_test

import (
	"errors"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/environments"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

func TestEnvironmentAuditRollback(t *testing.T) {
	ctx, store, client, hash, faults := openFaultyEnvironmentTest(t)

	f := newEnvironmentFixture(t, ctx, store, hash)

	expectedErr := errors.New("audit persistence failed")

	var failAction audit.Action

	faults.FailAudit(func(row faultdb.AuditRow) error {
		if row.WorkspaceID == f.workspaceID && row.Action == string(failAction) {
			return expectedErr
		}

		return nil
	})

	failAction = audit.ActionEnvironmentCreated

	_, err := f.service.Create(
		ctx,
		asUser(f.ownerID),
		f.workspaceID,
		f.projectID,
		environments.CreateInput{
			Name: "Rollback",
			Slug: "rollback",
		},
	)
	if !errors.Is(err, expectedErr) {
		t.Fatalf(
			"expected creation rollback, got %v",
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
		t.Fatal("failed creation was persisted")
	}

	failAction = ""

	item := createTestEnvironment(
		t, ctx, f,
		f.ownerID,
		f.workspaceID,
		f.projectID,
		"rollback",
	)

	id := environmentTestID(t, item)

	before, err := f.service.Get(
		ctx,
		asUser(f.ownerID),
		f.workspaceID,
		f.projectID,
		id,
	)
	if err != nil {
		t.Fatal(err)
	}

	failAction = audit.ActionEnvironmentUpdated

	_, err = f.service.Update(
		ctx,
		asUser(f.ownerID),
		f.workspaceID,
		f.projectID,
		id,
		environments.UpdateInput{Name: "Changed", Slug: "changed"},
	)
	if !errors.Is(err, expectedErr) {
		t.Fatalf(
			"expected update rollback, got %v",
			err,
		)
	}

	failAction = audit.ActionEnvironmentArchived

	_, err = f.service.Archive(
		ctx,
		asUser(f.ownerID),
		f.workspaceID,
		f.projectID,
		id,
	)
	if !errors.Is(err, expectedErr) {
		t.Fatalf(
			"expected archive rollback, got %v",
			err,
		)
	}

	after, err := f.service.Get(
		ctx,
		asUser(f.ownerID),
		f.workspaceID,
		f.projectID,
		id,
	)
	if err != nil {
		t.Fatal(err)
	}

	requireEnvironmentState(t, before, after)

	requireEnvironmentAuditCount(
		t, ctx, client, id, 1,
	)

	failAction = ""

	_, err = f.service.Archive(
		ctx,
		asUser(f.ownerID),
		f.workspaceID,
		f.projectID,
		id,
	)
	if err != nil {
		t.Fatal(err)
	}

	archived, err := f.service.Get(
		ctx,
		asUser(f.ownerID),
		f.workspaceID,
		f.projectID,
		id,
	)
	if err != nil {
		t.Fatal(err)
	}

	failAction = audit.ActionEnvironmentRestored

	_, err = f.service.Restore(
		ctx,
		asUser(f.ownerID),
		f.workspaceID,
		f.projectID,
		id,
	)
	if !errors.Is(err, expectedErr) {
		t.Fatalf(
			"expected restore rollback, got %v",
			err,
		)
	}

	failAction = audit.ActionEnvironmentDeleted

	_, err = f.service.Delete(
		ctx,
		asUser(f.ownerID),
		f.workspaceID,
		f.projectID,
		id,
		environments.DeleteInput{
			ConfirmationSlug: archived.Slug,
		},
	)
	if !errors.Is(err, expectedErr) {
		t.Fatalf(
			"expected deletion rollback, got %v",
			err,
		)
	}

	current, err := f.service.Get(
		ctx,
		asUser(f.ownerID),
		f.workspaceID,
		f.projectID,
		id,
	)
	if err != nil {
		t.Fatal(err)
	}

	requireEnvironmentState(t, archived, current)

	requireEnvironmentAuditCount(
		t, ctx, client, id, 2,
	)
}
