package secrets_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func TestSecretKeyRewrap(t *testing.T) {
	f := newSecretFixture(t)

	keyID := "rotation-" + uuid.New().String()

	firstKey := newRotationTestKey(t, 1)
	secondKey := newRotationTestKey(t, 2)

	oldProvider := newRotationTestProvider(
		t,
		keyID,
		1,
		firstKey,
		secondKey,
	)

	newProvider := newRotationTestProvider(
		t,
		keyID,
		2,
		firstKey,
		secondKey,
	)

	oldEncryption, err := encryption.NewService(
		oldProvider,
	)

	requireSecretError(t, err, nil)

	newEncryption, err := encryption.NewService(
		newProvider,
	)

	requireSecretError(t, err, nil)

	f.service = secrets.NewService(
		f.store,
		oldEncryption,
	)

	firstValue := []byte("first-rotation-test-value")
	secondValue := []byte("second-rotation-test-value")

	item := createTestSecret(
		t,
		f,
		f.ownerID,
		f.environment,
		"ROTATION_SECRET",
		firstValue,
	)

	id := secretTestID(t, item)

	_, err = f.service.UpdateValue(
		f.ctx,
		asUser(f.adminID),
		f.environment,
		id,
		secrets.UpdateValueInput{
			Value: secondValue,
		},
	)

	requireSecretError(t, err, nil)

	_, err = f.service.Disable(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
		id,
	)

	requireSecretError(t, err, nil)

	before := getTestSecret(
		t,
		f,
		f.environment,
		id,
	)

	originalVersions := getStoredVersions(t, f, id)

	if len(originalVersions) != 2 {
		t.Fatal("expected two initial versions")
	}

	t.Log("archiving project and environment before rewrap")

	_, err = dbq.Update[model.Environment](f.ctx, f.client, f.environment.EnvironmentID, map[string]any{
		"archived_at": time.Now().UTC(),
	})

	requireSecretError(t, err, nil)

	_, err = dbq.Update[model.Project](f.ctx, f.client, f.environment.ProjectID, map[string]any{
		"archived_at": time.Now().UTC(),
	})

	requireSecretError(t, err, nil)

	maintenance := secrets.NewMaintenanceService(
		f.store,
		newEncryption,
	)

	t.Log("rejecting foreign workspace version references")

	_, err = maintenance.RewrapVersion(
		f.ctx,
		f.foreign.WorkspaceID,
		originalVersions[0].ID,
	)

	requireSecretError(t, err, secrets.ErrNotFound)

	t.Log("rewrapping historical secret versions")

	for _, original := range originalVersions {
		requestID := uuid.New()

		result, err := maintenance.RewrapVersion(
			logging.WithRequestID(f.ctx, requestID),
			f.environment.WorkspaceID,
			original.ID,
		)

		requireSecretError(t, err, nil)

		if !result.Changed ||
			result.SecretID != id ||
			result.VersionID != original.ID ||
			result.PreviousKeyVersion != 1 ||
			result.KeyVersion != 2 {
			t.Fatal("unexpected key rewrap result")
		}

		requireRewrapAudit(
			t,
			f,
			f.environment.WorkspaceID,
			original.ID,
			requestID,
		)

		updated, err := dbq.Get[model.SecretVersion](f.ctx, f.client, original.ID)

		requireSecretError(t, err, nil)

		requireUnchangedValueCiphertext(
			t,
			original,
			updated,
		)

		if updated.KeyVersion != 2 ||
			updated.RewrappedAt == nil ||
			bytes.Equal(
				original.WrappedKey,
				updated.WrappedKey,
			) {
			t.Fatal("wrapped key was not rotated")
		}
	}

	t.Log("verifying decryptability without the old key")

	newOnlyProvider := newRotationTestProvider(
		t,
		keyID,
		2,
		secondKey,
	)

	newOnlyEncryption, err := encryption.NewService(
		newOnlyProvider,
	)

	requireSecretError(t, err, nil)

	f.crypto = newOnlyEncryption

	updatedVersions := getStoredVersions(t, f, id)

	if len(updatedVersions) != 2 {
		t.Fatal("rewrap created additional value versions")
	}

	requireVersionValue(
		t,
		f,
		f.environment,
		updatedVersions[0],
		firstValue,
	)

	requireVersionValue(
		t,
		f,
		f.environment,
		updatedVersions[1],
		secondValue,
	)

	after := getTestSecret(
		t,
		f,
		f.environment,
		id,
	)

	if after.LatestVersion != before.LatestVersion ||
		after.DisabledAt == nil ||
		!after.UpdatedAt.Equal(before.UpdatedAt) ||
		!after.DisabledAt.Equal(*before.DisabledAt) {
		t.Fatal("rewrap modified logical secret state")
	}

	t.Log("verifying idempotent rewrap")

	result, err := maintenance.RewrapVersion(
		f.ctx,
		f.environment.WorkspaceID,
		updatedVersions[0].ID,
	)

	requireSecretError(t, err, nil)

	if result.Changed ||
		result.PreviousKeyVersion != 2 ||
		result.KeyVersion != 2 {
		t.Fatal("current wrapping key was unnecessarily changed")
	}

	t.Log("rejecting key version downgrade")

	staleMaintenance := secrets.NewMaintenanceService(
		f.store,
		oldEncryption,
	)

	_, err = staleMaintenance.RewrapVersion(
		f.ctx,
		f.environment.WorkspaceID,
		updatedVersions[0].ID,
	)

	requireSecretError(t, err, secrets.ErrConflict)

	finalVersions := getStoredVersions(t, f, id)

	for i, version := range finalVersions {
		expected := updatedVersions[i]

		if version.KeyVersion != 2 ||
			!bytes.Equal(
				version.WrappedKey,
				expected.WrappedKey,
			) ||
			version.RewrappedAt == nil ||
			!version.RewrappedAt.Equal(*expected.RewrappedAt) {
			t.Fatal("idempotent or rejected rewrap changed version")
		}

		requireRewrapAuditCount(
			t,
			f,
			version.ID,
			1,
		)
	}

	requireSecretAuditCount(t, f, id, 3)
}
