package cli_test

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func TestSecretMaintenanceCLIIntegration(t *testing.T) {
	databaseURL := os.Getenv(
		"SWELLFIN_TEST_DATABASE_URL",
	)

	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsedURL, err := url.Parse(databaseURL)

	if err != nil ||
		parsedURL.Path != "/swellfin_test" {
		t.Fatal("maintenance CLI tests require swellfin_test")
	}

	t.Setenv("SWELLFIN_DATABASE_URL", databaseURL)

	ctx, cancel := context.WithTimeout(
		context.Background(),
		90*time.Second,
	)
	t.Cleanup(cancel)

	store, err := database.Open(ctx, databaseURL)
	if err != nil {
		t.Fatal("could not open test database")
	}

	t.Cleanup(func() {
		store.Close()
	})

	client := store.Session().ORM

	workspaceID, ownerID := createMaintenanceCLIFixture(
		t,
		ctx,
		store,
	)

	directory := t.TempDir()

	oldPath := filepath.Join(
		directory,
		"previous.json",
	)

	newPath := filepath.Join(
		directory,
		"active.json",
	)

	oldKeyID := "cli-source-" + uuid.New().String()
	newKeyID := "cli-target-" + uuid.New().String()

	if err := encryption.CreateKeyring(
		oldPath,
		oldKeyID,
	); err != nil {
		t.Fatal(err)
	}

	if err := encryption.CreateKeyring(
		newPath,
		newKeyID,
	); err != nil {
		t.Fatal(err)
	}

	oldProvider, err := encryption.LoadLocalProvider(
		oldPath,
	)
	if err != nil {
		t.Fatal(err)
	}

	oldEncryption, err := encryption.NewService(
		oldProvider,
	)
	if err != nil {
		t.Fatal(err)
	}

	service := secrets.NewService(
		store,
		oldEncryption,
	)

	scope := secrets.Scope{
		WorkspaceID: workspaceID,
	}

	value := []byte(
		"cli-integration-test-value",
	)
	defer clear(value)

	item, err := service.Create(
		ctx,
		asUser(ownerID),
		scope,
		secrets.CreateInput{
			Name:  "CLI_TEST_SECRET",
			Value: value,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	secretID, err := uuid.Parse(item.ID)
	if err != nil {
		t.Fatal(err)
	}

	_, err = service.UpdateValue(
		ctx,
		asUser(ownerID),
		scope,
		secretID,
		secrets.UpdateValueInput{
			Value: value,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	original, err := dbq.All[model.SecretVersion](client.WithContext(ctx).Where("secret_id = ?", secretID).Order("version"))
	if err != nil {
		t.Fatal(err)
	}

	if len(original) != 2 {
		t.Fatal("expected two initial versions")
	}

	// Deliberately unavailable active provider. Read-only commands
	// must not load it.
	t.Setenv(
		"SWELLFIN_SECRETS_PROVIDER",
		"local",
	)

	t.Setenv(
		"SWELLFIN_SECRETS_KEYRING_FILE",
		filepath.Join(directory, "missing.json"),
	)

	t.Setenv(
		"SWELLFIN_SECRETS_READER_PROVIDER",
		"local",
	)

	t.Setenv(
		"SWELLFIN_SECRETS_READER_KEYRING_FILE",
		oldPath,
	)

	t.Log("reading key status without active provider")

	output, err := executeSecretsCommand(
		"keyring",
		"status",
		"--workspace",
		workspaceID.String(),
	)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(output, oldKeyID) ||
		!strings.Contains(output, "REFERENCES") ||
		strings.Contains(output, string(value)) {
		t.Fatal("unexpected key status output")
	}

	t.Log("performing dry run without active provider")

	args := []string{
		"rewrap",
		"--from-provider", "local",
		"--from-key-id", oldKeyID,
		"--from-version", "1",
		"--workspace", workspaceID.String(),
		"--limit", "1",
	}

	output, err = executeSecretsCommand(args...)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(output, "Matching secret versions: 2") ||
		!strings.Contains(output, "Dry run: no data changed.") ||
		strings.Contains(output, string(value)) {
		t.Fatal("unexpected dry run output")
	}

	afterDryRun, err := dbq.All[model.SecretVersion](client.WithContext(ctx).Where("secret_id = ?", secretID).Order("version"))
	if err != nil {
		t.Fatal(err)
	}

	if len(afterDryRun) != len(original) {
		t.Fatal("dry run changed version history")
	}

	for i, version := range afterDryRun {
		if version.KeyID != oldKeyID ||
			version.RewrappedAt != nil ||
			!bytes.Equal(
				version.WrappedKey,
				original[i].WrappedKey,
			) {
			t.Fatal("dry run modified persisted encryption data")
		}
	}

	requireMaintenanceCLIAudits(
		t,
		ctx,
		client,
		workspaceID,
		0,
	)

	t.Log("applying first bounded batch")

	t.Setenv(
		"SWELLFIN_SECRETS_KEYRING_FILE",
		newPath,
	)

	applyArgs := append(
		append([]string{}, args...),
		"--apply",
	)

	output, err = executeSecretsCommand(
		applyArgs...,
	)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(output, "Changed: 1") ||
		!strings.Contains(output, "Remaining references: 1") {
		t.Fatal("unexpected first batch output")
	}

	requireMaintenanceCLIAudits(
		t,
		ctx,
		client,
		workspaceID,
		1,
	)

	t.Log("applying remaining batch")

	output, err = executeSecretsCommand(
		applyArgs...,
	)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(output, "Changed: 1") ||
		!strings.Contains(output, "Remaining references: 0") {
		t.Fatal("unexpected second batch output")
	}

	requireMaintenanceCLIAudits(
		t,
		ctx,
		client,
		workspaceID,
		2,
	)

	t.Log("verifying completed migration retry")

	output, err = executeSecretsCommand(
		applyArgs...,
	)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(
		output,
		"No matching versions to migrate.",
	) {
		t.Fatal("completed migration was not idempotent")
	}

	t.Log("verifying decryptability using destination keyring")

	newProvider, err := encryption.LoadLocalProvider(
		newPath,
	)
	if err != nil {
		t.Fatal(err)
	}

	newEncryption, err := encryption.NewService(
		newProvider,
	)
	if err != nil {
		t.Fatal(err)
	}

	migrated, err := dbq.All[model.SecretVersion](client.WithContext(ctx).Where("secret_id = ?", secretID).Order("version"))
	if err != nil {
		t.Fatal(err)
	}

	if len(migrated) != len(original) {
		t.Fatal("maintenance changed value version count")
	}

	for i, record := range migrated {
		if record.KeyID != newKeyID ||
			record.ID != original[i].ID ||
			record.Version != original[i].Version ||
			record.RewrappedAt == nil ||
			!bytes.Equal(
				record.Ciphertext,
				original[i].Ciphertext,
			) {
			t.Fatal("unexpected migrated secret version")
		}

		binding := encryption.Binding{
			WorkspaceID: workspaceID,
			SecretID:    secretID,
			VersionID:   record.ID,
		}

		envelope := encryption.Envelope{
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

		opened, err := newEncryption.Open(
			ctx,
			binding,
			envelope,
		)

		if err != nil ||
			!bytes.Equal(opened, value) {
			clear(opened)

			t.Fatal("migrated secret could not be decrypted")
		}

		clear(opened)
	}

	t.Log("verifying final key status")

	output, err = executeSecretsCommand(
		"keyring",
		"status",
		"--workspace",
		workspaceID.String(),
	)
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(output, oldKeyID) ||
		!strings.Contains(output, newKeyID) ||
		strings.Contains(output, string(value)) {
		t.Fatal("final key status did not reflect migration")
	}
}
