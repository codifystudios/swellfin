package secrets_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func newRotationTestKey(
	t *testing.T,
	version uint32,
) encryption.KeyringEntry {
	t.Helper()

	key := make([]byte, encryption.KeyBytes)
	defer clear(key)

	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	return encryption.KeyringEntry{
		Version: version,
		Key:     base64.StdEncoding.EncodeToString(key),
	}
}

func newRotationTestProvider(
	t *testing.T,
	keyID string,
	activeVersion uint32,
	keys ...encryption.KeyringEntry,
) *encryption.LocalProvider {
	t.Helper()

	data, err := json.Marshal(encryption.Keyring{
		FormatVersion: 1,
		KeyID:         keyID,
		ActiveVersion: activeVersion,
		Keys:          keys,
	})

	requireSecretError(t, err, nil)

	defer clear(data)

	provider, err := encryption.ParseLocalProvider(data)

	requireSecretError(t, err, nil)

	return provider
}

func requireUnchangedValueCiphertext(
	t *testing.T,
	before *model.SecretVersion,
	after *model.SecretVersion,
) {
	t.Helper()

	if before.ID != after.ID ||
		before.SecretID != after.SecretID ||
		before.Version != after.Version ||
		before.Algorithm != after.Algorithm ||
		before.FormatVersion != after.FormatVersion ||
		!before.CreatedAt.Equal(after.CreatedAt) ||
		!bytes.Equal(before.Ciphertext, after.Ciphertext) {
		t.Fatal("key rewrap modified immutable secret data")
	}
}

func requireRewrapAudit(
	t *testing.T,
	f secretFixture,
	workspaceID uuid.UUID,
	versionID uuid.UUID,
	requestID uuid.UUID,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](f.client.WithContext(f.ctx).Where("workspace_id = ? AND resource_id = ? AND resource_type = ? AND actor_type = ? AND actor_id IS NULL AND request_id = ? AND action = ? AND outcome = ?", workspaceID, versionID, string(audit.ResourceSecretVersion), model.ActorTypeSystem, requestID, string(audit.ActionSecretKeyRewrapped), model.OutcomeSuccess))

	requireSecretError(t, err, nil)

	if count != 1 {
		t.Fatal("missing correlated system rewrap audit event")
	}
}

func requireRewrapAuditCount(
	t *testing.T,
	f secretFixture,
	versionID uuid.UUID,
	expected int,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](f.client.WithContext(f.ctx).Where("resource_id = ? AND resource_type = ? AND action = ?", versionID, string(audit.ResourceSecretVersion), string(audit.ActionSecretKeyRewrapped)))

	requireSecretError(t, err, nil)

	if count != expected {
		t.Fatalf(
			"expected %d key rewrap audit events, got %d",
			expected,
			count,
		)
	}
}
