package encryption_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

func TestLocalKeyringValidation(t *testing.T) {
	key := testKeyEntry(t, 1)

	tests := map[string]encryption.Keyring{
		"wrong format": {
			FormatVersion: 2,
			KeyID:         "test",
			ActiveVersion: 1,
			Keys:          []encryption.KeyringEntry{key},
		},
		"missing active": {
			FormatVersion: 1,
			KeyID:         "test",
			ActiveVersion: 2,
			Keys:          []encryption.KeyringEntry{key},
		},
		"invalid name": {
			FormatVersion: 1,
			KeyID:         "../test",
			ActiveVersion: 1,
			Keys:          []encryption.KeyringEntry{key},
		},
		"duplicate version": {
			FormatVersion: 1,
			KeyID:         "test",
			ActiveVersion: 1,
			Keys: []encryption.KeyringEntry{
				key,
				testKeyEntry(t, 1),
			},
		},
		"reused key": {
			FormatVersion: 1,
			KeyID:         "test",
			ActiveVersion: 1,
			Keys: []encryption.KeyringEntry{
				key,
				{
					Version: 2,
					Key:     key.Key,
				},
			},
		},
		"zero key": {
			FormatVersion: 1,
			KeyID:         "test",
			ActiveVersion: 1,
			Keys: []encryption.KeyringEntry{
				{
					Version: 1,
					Key: base64.StdEncoding.EncodeToString(
						make([]byte, encryption.KeyBytes),
					),
				},
			},
		},
	}

	for name, bad := range tests {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}

			_, err = encryption.ParseLocalProvider(data)

			if !errors.Is(
				err,
				encryption.ErrInvalidConfiguration,
			) {
				t.Fatal("invalid keyring accepted")
			}
		})
	}

	data, err := json.Marshal(encryption.Keyring{
		FormatVersion: 1,
		KeyID:         "test",
		ActiveVersion: 1,
		Keys:          []encryption.KeyringEntry{key},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(data)

	path := filepath.Join(
		t.TempDir(),
		"keyring.json",
	)

	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := encryption.LoadLocalProvider(path); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}

	_, err = encryption.LoadLocalProvider(path)

	if !errors.Is(err, encryption.ErrInvalidConfiguration) {
		t.Fatal("insecure keyring permissions accepted")
	}

	_, err = encryption.ParseLocalProvider(
		append(
			bytes.Clone(data),
			[]byte("{}")...,
		),
	)

	if !errors.Is(err, encryption.ErrInvalidConfiguration) {
		t.Fatal("trailing data accepted")
	}
}
