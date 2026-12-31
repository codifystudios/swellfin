package secrets_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

func TestSecretKeyRewrapProviderMigration(t *testing.T) {
	f := newSecretFixture(t)

	value := []byte("provider-migration-test-value")

	item := createTestSecret(
		t,
		f,
		f.ownerID,
		f.workspace,
		"MIGRATION_SECRET",
		value,
	)

	id := secretTestID(t, item)

	versions := getStoredVersions(t, f, id)

	if len(versions) != 1 {
		t.Fatal("expected one initial version")
	}

	original := versions[0]

	destinationProvider, destinationOnly := newSecretTestEncryption(t)

	t.Log("rejecting migration without historical provider")

	unavailableMaintenance := secrets.NewMaintenanceService(
		f.store,
		destinationOnly,
	)

	_, err := unavailableMaintenance.RewrapVersion(
		f.ctx,
		f.workspace.WorkspaceID,
		original.ID,
	)

	requireSecretError(
		t,
		err,
		secrets.ErrEncryptionUnavailable,
	)

	requireRewrapAuditCount(
		t,
		f,
		original.ID,
		0,
	)

	migrationEncryption, err := encryption.NewService(
		destinationProvider,
		f.provider,
	)

	requireSecretError(t, err, nil)

	maintenance := secrets.NewMaintenanceService(
		f.store,
		migrationEncryption,
	)

	failAudit := true

	f.faults.FailAudit(func(row faultdb.AuditRow) error {
		if failAudit && row.Action == string(audit.ActionSecretKeyRewrapped) {
			return errors.New("injected rewrap audit failure")
		}

		return nil
	})

	t.Log("rolling back provider migration when audit fails")

	_, err = maintenance.RewrapVersion(
		f.ctx,
		f.workspace.WorkspaceID,
		original.ID,
	)

	requireSecretError(t, err, secrets.ErrInternal)

	afterFailure, err := dbq.Get[model.SecretVersion](f.ctx, f.client, original.ID)

	requireSecretError(t, err, nil)

	requireUnchangedValueCiphertext(
		t,
		original,
		afterFailure,
	)

	if afterFailure.KeyID != original.KeyID ||
		afterFailure.KeyVersion != original.KeyVersion ||
		afterFailure.RewrappedAt != nil ||
		!bytes.Equal(
			afterFailure.WrappedKey,
			original.WrappedKey,
		) {
		t.Fatal("failed migration changed stored wrapped key")
	}

	requireRewrapAuditCount(
		t,
		f,
		original.ID,
		0,
	)

	t.Log("committing provider migration")

	failAudit = false

	requestID := uuid.New()

	result, err := maintenance.RewrapVersion(
		logging.WithRequestID(f.ctx, requestID),
		f.workspace.WorkspaceID,
		original.ID,
	)

	requireSecretError(t, err, nil)

	if !result.Changed {
		t.Fatal("provider migration was not persisted")
	}

	migrated, err := dbq.Get[model.SecretVersion](f.ctx, f.client, original.ID)

	requireSecretError(t, err, nil)

	requireUnchangedValueCiphertext(
		t,
		original,
		migrated,
	)

	if migrated.KeyID != destinationProvider.Ref().KeyID ||
		migrated.KeyProvider != destinationProvider.Ref().Provider ||
		migrated.RewrappedAt == nil ||
		migrated.KeyVersion != 1 {
		t.Fatal("unexpected migrated key metadata")
	}

	f.crypto = destinationOnly

	requireVersionValue(
		t,
		f,
		f.workspace,
		migrated,
		value,
	)

	requireRewrapAudit(
		t,
		f,
		f.workspace.WorkspaceID,
		migrated.ID,
		requestID,
	)

	requireRewrapAuditCount(
		t,
		f,
		migrated.ID,
		1,
	)

	requireSecretAuditCount(t, f, id, 1)
}
