package encryption_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

func testKeyEntry(
	t *testing.T,
	version uint32,
) encryption.KeyringEntry {
	t.Helper()

	raw := make([]byte, encryption.KeyBytes)
	defer clear(raw)

	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}

	return encryption.KeyringEntry{
		Version: version,
		Key:     base64.StdEncoding.EncodeToString(raw),
	}
}

func testLocal(
	t *testing.T,
	id string,
	active uint32,
	entries ...encryption.KeyringEntry,
) *encryption.LocalProvider {
	t.Helper()

	data, err := json.Marshal(encryption.Keyring{
		FormatVersion: 1,
		KeyID:         id,
		ActiveVersion: active,
		Keys:          entries,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(data)

	provider, err := encryption.ParseLocalProvider(data)
	if err != nil {
		t.Fatal(err)
	}

	return provider
}

func testBinding() encryption.Binding {
	return encryption.Binding{
		WorkspaceID:   uuid.New(),
		EnvironmentID: uuid.New(),
		SecretID:      uuid.New(),
		VersionID:     uuid.New(),
	}
}

func testService(
	t *testing.T,
	provider encryption.KeyProvider,
	readers ...encryption.KeyProvider,
) *encryption.Service {
	t.Helper()

	service, err := encryption.NewService(
		provider,
		readers...,
	)
	if err != nil {
		t.Fatal(err)
	}

	return service
}
