package secrets_test

import (
	"context"
	"errors"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

type failingSecretKeyProvider struct {
	encryption.KeyProvider
}

func (p failingSecretKeyProvider) Wrap(
	_ context.Context,
	_ []byte,
	_ []byte,
) (encryption.WrappedKey, error) {
	return encryption.WrappedKey{},
		errors.New("private injected provider failure")
}

func TestSecretServiceTransactionRollback(t *testing.T) {
	f := newSecretFixture(t)

	var failAction audit.Action

	f.faults.FailAudit(func(row faultdb.AuditRow) error {
		if failAction != "" && row.Action == string(failAction) {
			return errors.New("private injected audit failure")
		}

		return nil
	})

	t.Log("rolling back creation when audit persistence fails")

	failAction = audit.ActionSecretCreated

	_, err := f.service.Create(
		f.ctx,
		asUser(f.ownerID),
		f.workspace,
		secrets.CreateInput{
			Name:  "ROLLBACK_SECRET",
			Value: []byte("test-value"),
		},
	)

	requireSecretError(t, err, secrets.ErrInternal)

	failAction = ""

	requireSecretWorkspaceCounts(t, f, 0, 0, 0)

	t.Log("rolling back creation when encryption fails")

	failedEncryption, err := encryption.NewService(
		failingSecretKeyProvider{
			KeyProvider: f.provider,
		},
	)

	requireSecretError(t, err, nil)

	failedService := secrets.NewService(
		f.store,
		failedEncryption,
	)

	_, err = failedService.Create(
		f.ctx,
		asUser(f.ownerID),
		f.workspace,
		secrets.CreateInput{
			Name:  "FAILED_ENCRYPTION",
			Value: []byte("test-value"),
		},
	)

	requireSecretError(
		t,
		err,
		secrets.ErrEncryptionUnavailable,
	)

	requireSecretWorkspaceCounts(t, f, 0, 0, 0)

	item := createTestSecret(
		t,
		f,
		f.ownerID,
		f.workspace,
		"ROLLBACK_SECRET",
		[]byte("original-value"),
	)

	id := secretTestID(t, item)

	before := getTestSecret(
		t,
		f,
		f.workspace,
		id,
	)

	t.Log("rolling back value update when audit fails")

	failAction = audit.ActionSecretValueUpdated

	_, err = f.service.UpdateValue(
		f.ctx,
		asUser(f.ownerID),
		f.workspace,
		id,
		secrets.UpdateValueInput{
			Value: []byte("replacement-value"),
		},
	)

	requireSecretError(t, err, secrets.ErrInternal)

	failAction = ""

	requireSecretWorkspaceCounts(t, f, 1, 1, 1)

	t.Log("rolling back value update when provider fails")

	_, err = failedService.UpdateValue(
		f.ctx,
		asUser(f.ownerID),
		f.workspace,
		id,
		secrets.UpdateValueInput{
			Value: []byte("replacement-value"),
		},
	)

	requireSecretError(
		t,
		err,
		secrets.ErrEncryptionUnavailable,
	)

	requireSecretWorkspaceCounts(t, f, 1, 1, 1)

	t.Log("rolling back disable when audit fails")

	failAction = audit.ActionSecretDisabled

	_, err = f.service.Disable(
		f.ctx,
		asUser(f.ownerID),
		f.workspace,
		id,
	)

	requireSecretError(t, err, secrets.ErrInternal)

	failAction = ""

	after := getTestSecret(
		t,
		f,
		f.workspace,
		id,
	)

	if after.DisabledAt != nil ||
		after.LatestVersion != before.LatestVersion ||
		!after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatal("failed transaction changed secret")
	}

	requireSecretWorkspaceCounts(t, f, 1, 1, 1)

	versions := getStoredVersions(t, f, id)

	if len(versions) != 1 {
		t.Fatal("failed update created historical version")
	}

	requireVersionValue(
		t,
		f,
		f.workspace,
		versions[0],
		[]byte("original-value"),
	)

	disabled, err := f.service.Disable(
		f.ctx,
		asUser(f.ownerID),
		f.workspace,
		id,
	)

	requireSecretError(t, err, nil)

	if !disabled.Changed {
		t.Fatal("failed disable transaction prevented retry")
	}

	t.Log("rolling back enable when audit fails")

	failAction = audit.ActionSecretEnabled

	_, err = f.service.Enable(
		f.ctx,
		asUser(f.ownerID),
		f.workspace,
		id,
	)

	requireSecretError(t, err, secrets.ErrInternal)

	failAction = ""

	after = getTestSecret(
		t,
		f,
		f.workspace,
		id,
	)

	if after.DisabledAt == nil {
		t.Fatal("failed enable transaction enabled secret")
	}

	requireSecretWorkspaceCounts(t, f, 1, 1, 2)
}

func requireSecretWorkspaceCounts(
	t *testing.T,
	f secretFixture,
	expectedSecrets int,
	expectedVersions int,
	expectedAudits int,
) {
	t.Helper()

	workspaceID := f.workspace.WorkspaceID

	secretCount, err := dbq.Count[model.Secret](f.client.WithContext(f.ctx).Where("workspace_id = ?", workspaceID))

	requireSecretError(t, err, nil)

	versionCount, err := dbq.Count[model.SecretVersion](f.client.WithContext(f.ctx).
		Where("secret_id IN (SELECT id FROM secrets WHERE workspace_id = ?)", workspaceID))

	requireSecretError(t, err, nil)

	auditCount, err := dbq.Count[model.AuditEvent](f.client.WithContext(f.ctx).Where("workspace_id = ? AND resource_type = ?", workspaceID, string(audit.ResourceSecret)))

	requireSecretError(t, err, nil)

	if secretCount != expectedSecrets ||
		versionCount != expectedVersions ||
		auditCount != expectedAudits {
		t.Fatalf(
			"unexpected counts: secrets=%d versions=%d audits=%d",
			secretCount,
			versionCount,
			auditCount,
		)
	}
}
