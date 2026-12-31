package openbao_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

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

	service, err := encryption.NewService(provider, readers...)
	if err != nil {
		t.Fatal(err)
	}

	return service
}

// testLocal is a local provider with one random key.
func testLocal(t *testing.T, id string) *encryption.LocalProvider {
	t.Helper()

	raw := make([]byte, encryption.KeyBytes)
	defer clear(raw)

	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}

	data, err := json.Marshal(encryption.Keyring{
		FormatVersion: 1,
		KeyID:         id,
		ActiveVersion: 1,
		Keys:          []encryption.KeyringEntry{{Version: 1, Key: base64.StdEncoding.EncodeToString(raw)}},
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

// newAEAD is the cipher the stand-in for Transit seals with.
func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCMWithRandomNonce(block)
}
