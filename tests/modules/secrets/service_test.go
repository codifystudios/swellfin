package secrets_test

import (
	"bytes"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

func TestSecretServiceStorage(t *testing.T) {
	f := newSecretFixture(t)

	value := []byte(
		"fixture-secret-value-" + uuid.New().String(),
	)
	defer clear(value)

	requestID := uuid.New()

	t.Log("creating encrypted environment secret")

	item, err := f.service.Create(
		logging.WithRequestID(f.ctx, requestID),
		asUser(f.ownerID),
		f.environment,
		secrets.CreateInput{
			Name:  "DATABASE_PASSWORD",
			Value: value,
		},
	)

	requireSecretError(t, err, nil)

	id := secretTestID(t, item)

	if item.Name != "DATABASE_PASSWORD" ||
		item.LatestVersion != 1 ||
		item.Scope != secrets.ScopeEnvironment ||
		item.DisabledAt != nil ||
		item.WorkspaceID != f.environment.WorkspaceID.String() ||
		item.ProjectID == nil ||
		*item.ProjectID != f.environment.ProjectID.String() ||
		item.EnvironmentID == nil ||
		*item.EnvironmentID != f.environment.EnvironmentID.String() {
		t.Fatal("unexpected secret metadata")
	}

	requireSecretAuditEvent(
		t,
		f,
		f.environment,
		id,
		f.ownerID,
		requestID,
		audit.ActionSecretCreated,
	)

	t.Log("verifying persisted ciphertext and wrapped key")

	stored := getStoredVersions(t, f, id)

	if len(stored) != 1 {
		t.Fatal("expected exactly one initial version")
	}

	first := stored[0]

	if first.Version != 1 ||
		first.FormatVersion != encryption.FormatVersion ||
		first.Algorithm != encryption.Algorithm ||
		first.KeyProvider != encryption.ProviderLocal ||
		first.KeyID != f.provider.Ref().KeyID ||
		first.KeyVersion != 1 {
		t.Fatal("unexpected stored encryption metadata")
	}

	if bytes.Contains(first.Ciphertext, value) ||
		bytes.Contains(first.WrappedKey, value) {
		t.Fatal("plaintext found in encrypted storage fields")
	}

	requireVersionValue(
		t,
		f,
		f.environment,
		first,
		value,
	)

	foreignBinding := encryption.Binding{
		WorkspaceID:   f.foreign.WorkspaceID,
		EnvironmentID: f.foreign.EnvironmentID,
		SecretID:      id,
		VersionID:     first.ID,
	}

	opened, err := f.crypto.Open(
		f.ctx,
		foreignBinding,
		storedEnvelope(first),
	)

	if err == nil || opened != nil {
		clear(opened)
		t.Fatal("foreign scope decrypted secret")
	}

	t.Log("creating another version with the same value")

	updateRequestID := uuid.New()

	updated, err := f.service.UpdateValue(
		logging.WithRequestID(f.ctx, updateRequestID),
		asUser(f.adminID),
		f.environment,
		id,
		secrets.UpdateValueInput{
			Value: value,
		},
	)

	requireSecretError(t, err, nil)

	if !updated.Changed ||
		updated.Secret.LatestVersion != 2 {
		t.Fatal("expected second secret version")
	}

	requireSecretAuditEvent(
		t,
		f,
		f.environment,
		id,
		f.adminID,
		updateRequestID,
		audit.ActionSecretValueUpdated,
	)

	stored = getStoredVersions(t, f, id)

	if len(stored) != 2 {
		t.Fatal("expected two secret versions")
	}

	if bytes.Equal(
		stored[0].Ciphertext,
		stored[1].Ciphertext,
	) || bytes.Equal(
		stored[0].WrappedKey,
		stored[1].WrappedKey,
	) {
		t.Fatal("secret version encryption was reused")
	}

	for _, version := range stored {
		requireVersionValue(
			t,
			f,
			f.environment,
			version,
			value,
		)
	}

	t.Log("verifying empty and binary secret values")

	binaryValue := []byte{
		0x00,
		0xff,
		0x01,
		0x0a,
		0x00,
	}

	updated, err = f.service.UpdateValue(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
		id,
		secrets.UpdateValueInput{
			Value: binaryValue,
		},
	)

	requireSecretError(t, err, nil)

	if updated.Secret.LatestVersion != 3 {
		t.Fatal("expected third version")
	}

	updated, err = f.service.UpdateValue(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
		id,
		secrets.UpdateValueInput{
			Value: []byte{},
		},
	)

	requireSecretError(t, err, nil)

	if updated.Secret.LatestVersion != 4 {
		t.Fatal("expected fourth version")
	}

	stored = getStoredVersions(t, f, id)

	if len(stored) != 4 {
		t.Fatal("expected four stored versions")
	}

	requireVersionValue(
		t,
		f,
		f.environment,
		stored[2],
		binaryValue,
	)

	requireVersionValue(
		t,
		f,
		f.environment,
		stored[3],
		[]byte{},
	)

	t.Log("verifying metadata-only read responses")

	current := getTestSecret(
		t,
		f,
		f.environment,
		id,
	)

	if current.LatestVersion != 4 {
		t.Fatal("incorrect latest version")
	}

	items, err := f.service.List(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
	)

	requireSecretError(t, err, nil)

	if len(items) != 1 ||
		items[0].ID != item.ID ||
		items[0].LatestVersion != 4 {
		t.Fatal("incorrect secret list")
	}

	versions, err := f.service.ListVersions(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
		id,
	)

	requireSecretError(t, err, nil)

	if len(versions) != 4 {
		t.Fatal("incorrect version history length")
	}

	for i, version := range versions {
		if version.Version != int64(4-i) {
			t.Fatal("version history is not newest first")
		}

		requireJSONFields(
			t,
			version,
			"id",
			"version",
			"createdAt",
		)
	}

	requireJSONFields(
		t,
		current,
		"id",
		"workspaceId",
		"projectId",
		"environmentId",
		"scope",
		"name",
		"latestVersion",
		"createdAt",
		"updatedAt",
		"disabledAt",
	)

	requireSecretAuditCount(t, f, id, 4)
}
