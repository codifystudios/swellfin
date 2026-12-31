package environments_test

import (
	"errors"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/targets"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

// installTargetAuditFailure is scoped to the test's own store. It
// rejects selected audit creates, while fixture cleanup deletes still work.
func installTargetAuditFailure(
	faults *faultdb.Faults,
	failAction *audit.Action,
	expected error,
) {
	faults.FailAudit(func(row faultdb.AuditRow) error {
		if *failAction != "" && row.Action == string(*failAction) {
			return expected
		}

		return nil
	})
}

func TestDeploymentTargetAuditRollback(t *testing.T) {
	ctx, store, client, hash, faults := openFaultyEnvironmentTest(t)
	f := newEnvironmentFixture(t, ctx, store, hash)
	service := targetServiceForTest(f)

	expectedErr := errors.New("deployment target audit persistence failed")
	var failAction audit.Action

	installTargetAuditFailure(faults, &failAction, expectedErr)

	failAction = audit.ActionTargetCreated

	_, err := service.Create(ctx, asUser(f.ownerID), f.workspaceID, targets.CreateInput{
		Name:     "Rollback",
		Slug:     "rollback",
		Provider: targets.ProviderDocker,
	})
	requireTargetError(t, err, expectedErr)

	count, err := dbq.Count[model.DeploymentTarget](client.WithContext(ctx).Where("workspace_id = ?", f.workspaceID))
	requireTargetError(t, err, nil)

	if count != 0 {
		t.Fatal("target creation survived failed audit")
	}

	failAction = ""
	item := createTestTarget(t, ctx, service, f.ownerID, f.workspaceID, "rollback", targets.ProviderDocker)
	id := targetTestID(t, item)
	active := getTestTarget(t, ctx, service, f, id)

	failAction = audit.ActionTargetUpdated
	_, err = service.Update(ctx, asUser(f.ownerID), f.workspaceID, id, targets.UpdateInput{
		Name: "Changed",
		Slug: "changed",
	})
	requireTargetError(t, err, expectedErr)

	requireTargetState(t, active, getTestTarget(t, ctx, service, f, id))

	failAction = audit.ActionTargetArchived
	_, err = service.Archive(ctx, asUser(f.ownerID), f.workspaceID, id)
	requireTargetError(t, err, expectedErr)
	requireTargetState(t, active, getTestTarget(t, ctx, service, f, id))
	requireTargetAuditCount(t, ctx, client, id, 1)

	failAction = ""
	_, err = service.Archive(ctx, asUser(f.ownerID), f.workspaceID, id)
	requireTargetError(t, err, nil)

	archived := getTestTarget(t, ctx, service, f, id)

	failAction = audit.ActionTargetRestored
	_, err = service.Restore(ctx, asUser(f.ownerID), f.workspaceID, id)
	requireTargetError(t, err, expectedErr)
	requireTargetState(t, archived, getTestTarget(t, ctx, service, f, id))
	requireTargetAuditCount(t, ctx, client, id, 2)
}
