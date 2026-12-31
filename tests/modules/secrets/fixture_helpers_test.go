package secrets_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func createTestSecret(
	t *testing.T,
	f secretFixture,
	actorID uuid.UUID,
	scope secrets.Scope,
	name string,
	value []byte,
) secrets.Summary {
	t.Helper()

	result, err := f.service.Create(
		f.ctx,
		asUser(actorID),
		scope,
		secrets.CreateInput{
			Name:  name,
			Value: value,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func secretTestID(
	t *testing.T,
	item secrets.Summary,
) uuid.UUID {
	t.Helper()

	id, err := uuid.Parse(item.ID)

	if err != nil || id == uuid.Nil {
		t.Fatal("invalid secret ID")
	}

	return id
}

func requireSecretError(
	t *testing.T,
	err error,
	expected error,
) {
	t.Helper()

	if !errors.Is(err, expected) {
		t.Fatalf(
			"expected %v, got %v",
			expected,
			err,
		)
	}
}

func getTestSecret(
	t *testing.T,
	f secretFixture,
	scope secrets.Scope,
	id uuid.UUID,
) secrets.Summary {
	t.Helper()

	result, err := f.service.Get(
		f.ctx,
		asUser(f.ownerID),
		scope,
		id,
	)

	requireSecretError(t, err, nil)

	return result
}

func getStoredVersions(
	t *testing.T,
	f secretFixture,
	id uuid.UUID,
) []*model.SecretVersion {
	t.Helper()

	versions, err := dbq.All[model.SecretVersion](f.client.WithContext(f.ctx).Where("secret_id = ?", id).Order("version"))

	requireSecretError(t, err, nil)

	return versions
}

func storedEnvelope(
	record *model.SecretVersion,
) encryption.Envelope {
	return encryption.Envelope{
		FormatVersion: record.FormatVersion,
		Algorithm:     record.Algorithm,
		Ciphertext:    record.Ciphertext,
		WrappedKey: encryption.WrappedKey{
			Ref: encryption.KeyRef{
				Provider: record.KeyProvider,
				KeyID:    record.KeyID,
			},
			Version:    uint32(record.KeyVersion),
			Ciphertext: record.WrappedKey,
		},
	}
}

func requireVersionValue(
	t *testing.T,
	f secretFixture,
	scope secrets.Scope,
	record *model.SecretVersion,
	expected []byte,
) {
	t.Helper()

	binding := encryption.Binding{
		WorkspaceID:   scope.WorkspaceID,
		EnvironmentID: scope.EnvironmentID,
		SecretID:      record.SecretID,
		VersionID:     record.ID,
	}

	value, err := f.crypto.Open(
		f.ctx,
		binding,
		storedEnvelope(record),
	)

	defer clear(value)

	if err != nil || !bytes.Equal(value, expected) {
		t.Fatal("stored secret value does not match")
	}
}

func requireSecretAuditCount(
	t *testing.T,
	f secretFixture,
	id uuid.UUID,
	expected int,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](f.client.WithContext(f.ctx).Where("resource_id = ? AND resource_type = ?", id, string(audit.ResourceSecret)))

	requireSecretError(t, err, nil)

	if count != expected {
		t.Fatalf(
			"expected %d audit events, got %d",
			expected,
			count,
		)
	}
}

func requireSecretAuditEvent(
	t *testing.T,
	f secretFixture,
	scope secrets.Scope,
	id uuid.UUID,
	actorID uuid.UUID,
	requestID uuid.UUID,
	action audit.Action,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](f.client.WithContext(f.ctx).Where("workspace_id = ? AND resource_id = ? AND resource_type = ? AND actor_id = ? AND actor_type = ? AND request_id = ? AND action = ? AND outcome = ?", scope.WorkspaceID, id, string(audit.ResourceSecret), actorID, model.ActorTypeUser, requestID, string(action), model.OutcomeSuccess))

	requireSecretError(t, err, nil)

	if count != 1 {
		t.Fatalf(
			"expected one correlated %s audit event",
			action,
		)
	}
}
