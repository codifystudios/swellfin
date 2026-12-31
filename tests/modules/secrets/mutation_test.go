package secrets_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func TestSecretServiceLifecycle(t *testing.T) {
	f := newSecretFixture(t)

	item := createTestSecret(
		t,
		f,
		f.ownerID,
		f.environment,
		"API_TOKEN",
		[]byte("original-test-value"),
	)

	id := secretTestID(t, item)

	t.Log("disabling a secret")

	requestID := uuid.New()

	disabled, err := f.service.Disable(
		logging.WithRequestID(f.ctx, requestID),
		asUser(f.adminID),
		f.environment,
		id,
	)

	requireSecretError(t, err, nil)

	if !disabled.Changed ||
		disabled.Secret.DisabledAt == nil ||
		disabled.Secret.LatestVersion != 1 {
		t.Fatal("unexpected disabled secret state")
	}

	requireSecretAuditEvent(
		t,
		f,
		f.environment,
		id,
		f.adminID,
		requestID,
		audit.ActionSecretDisabled,
	)

	before := getTestSecret(
		t,
		f,
		f.environment,
		id,
	)

	t.Log("verifying idempotent disable")

	repeated, err := f.service.Disable(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
		id,
	)

	requireSecretError(t, err, nil)

	if repeated.Changed ||
		repeated.Secret.DisabledAt == nil ||
		!repeated.Secret.UpdatedAt.Equal(before.UpdatedAt) ||
		!repeated.Secret.DisabledAt.Equal(*before.DisabledAt) {
		t.Fatal("repeated disable changed secret")
	}

	requireSecretAuditCount(t, f, id, 2)

	t.Log("replacing the value while disabled")

	value := []byte("replacement-test-value")

	updated, err := f.service.UpdateValue(
		f.ctx,
		asUser(f.adminID),
		f.environment,
		id,
		secrets.UpdateValueInput{
			Value: value,
		},
	)

	requireSecretError(t, err, nil)

	if updated.Secret.DisabledAt == nil ||
		updated.Secret.LatestVersion != 2 {
		t.Fatal("value rotation changed lifecycle state")
	}

	versions := getStoredVersions(t, f, id)

	if len(versions) != 2 {
		t.Fatal("expected two versions")
	}

	requireVersionValue(
		t,
		f,
		f.environment,
		versions[1],
		value,
	)

	t.Log("enabling the secret")

	requestID = uuid.New()

	enabled, err := f.service.Enable(
		logging.WithRequestID(f.ctx, requestID),
		asUser(f.ownerID),
		f.environment,
		id,
	)

	requireSecretError(t, err, nil)

	if !enabled.Changed ||
		enabled.Secret.DisabledAt != nil ||
		enabled.Secret.LatestVersion != 2 {
		t.Fatal("unexpected enabled secret state")
	}

	requireSecretAuditEvent(
		t,
		f,
		f.environment,
		id,
		f.ownerID,
		requestID,
		audit.ActionSecretEnabled,
	)

	before = getTestSecret(
		t,
		f,
		f.environment,
		id,
	)

	repeated, err = f.service.Enable(
		f.ctx,
		asUser(f.adminID),
		f.environment,
		id,
	)

	requireSecretError(t, err, nil)

	if repeated.Changed ||
		repeated.Secret.DisabledAt != nil ||
		!repeated.Secret.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatal("repeated enable changed secret")
	}

	requireSecretAuditCount(t, f, id, 4)

	t.Log("preventing implicit deletion through environment")

	err = dbq.DeleteByID[model.Environment](f.ctx, f.client, f.environment.EnvironmentID)

	if !database.IsConstraintError(err) {
		t.Fatal("environment with secrets must not be deleted")
	}
}

func TestSecretServiceArchivedScopes(t *testing.T) {
	f := newSecretFixture(t)

	item := createTestSecret(
		t,
		f,
		f.ownerID,
		f.environment,
		"API_TOKEN",
		[]byte("test-value"),
	)

	id := secretTestID(t, item)

	t.Log("rejecting mutations in archived environment")

	_, err := dbq.Update[model.Environment](f.ctx, f.client, f.environment.EnvironmentID, map[string]any{
		"archived_at": time.Now().UTC(),
	})

	requireSecretError(t, err, nil)

	requireArchivedSecretOperations(t, f, id)

	_, err = dbq.Update[model.Environment](f.ctx, f.client, f.environment.EnvironmentID, map[string]any{
		"archived_at": nil,
	})

	requireSecretError(t, err, nil)

	t.Log("rejecting mutations in archived project")

	_, err = dbq.Update[model.Project](f.ctx, f.client, f.environment.ProjectID, map[string]any{
		"archived_at": time.Now().UTC(),
	})

	requireSecretError(t, err, nil)

	requireArchivedSecretOperations(t, f, id)

	requireSecretAuditCount(t, f, id, 1)
}

func requireArchivedSecretOperations(
	t *testing.T,
	f secretFixture,
	id uuid.UUID,
) {
	t.Helper()

	_, err := f.service.Get(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
		id,
	)

	requireSecretError(t, err, nil)

	_, err = f.service.List(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
	)

	requireSecretError(t, err, nil)

	_, err = f.service.Create(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
		secrets.CreateInput{
			Name:  "BLOCKED_SECRET",
			Value: []byte("test-value"),
		},
	)

	requireSecretError(t, err, secrets.ErrConflict)

	_, err = f.service.UpdateValue(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
		id,
		secrets.UpdateValueInput{
			Value: []byte("test-value"),
		},
	)

	requireSecretError(t, err, secrets.ErrConflict)

	_, err = f.service.Disable(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
		id,
	)

	requireSecretError(t, err, secrets.ErrConflict)

	_, err = f.service.Enable(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
		id,
	)

	requireSecretError(t, err, secrets.ErrConflict)
}
