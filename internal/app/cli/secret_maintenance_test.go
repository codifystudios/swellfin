package cli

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
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func TestSecretMaintenanceCLIValidation(t *testing.T) {
	base := []string{
		"rewrap",
		"--from-provider", "local",
		"--from-key-id", "test-key",
		"--from-version", "1",
	}

	withArgs := func(args ...string) []string {
		result := append([]string{}, base...)

		return append(result, args...)
	}

	tests := []struct {
		name     string
		args     []string
		expected string
	}{
		{
			name: "invalid status workspace",
			args: []string{
				"keyring",
				"status",
				"--workspace",
				"invalid",
			},
			expected: "invalid workspace ID",
		},
		{
			name:     "missing source flags",
			args:     []string{"rewrap"},
			expected: "from-provider",
		},
		{
			name:     "missing explicit scope",
			args:     withArgs(),
			expected: "select --workspace or --all-workspaces",
		},
		{
			name: "conflicting scopes",
			args: withArgs(
				"--workspace",
				uuid.New().String(),
				"--all-workspaces",
			),
			expected: "mutually exclusive",
		},
		{
			name: "invalid workspace",
			args: withArgs(
				"--workspace",
				uuid.Nil.String(),
			),
			expected: "invalid workspace ID",
		},
		{
			name: "invalid limit",
			args: withArgs(
				"--all-workspaces",
				"--limit",
				"0",
			),
			expected: "batch limit",
		},
		{
			name: "oversized batch",
			args: withArgs(
				"--all-workspaces",
				"--limit",
				"1001",
			),
			expected: "batch limit",
		},
		{
			name: "invalid timeout",
			args: withArgs(
				"--all-workspaces",
				"--timeout",
				"0s",
			),
			expected: "timeout must be positive",
		},
		{
			name: "invalid source key version",
			args: []string{
				"rewrap",
				"--from-provider", "local",
				"--from-key-id", "test-key",
				"--from-version", "0",
				"--all-workspaces",
			},
			expected: "invalid secret input",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := executeSecretsCommand(
				tt.args...,
			)

			if err == nil ||
				!strings.Contains(
					err.Error(),
					tt.expected,
				) {
				t.Fatalf(
					"expected %q, got %v",
					tt.expected,
					err,
				)
			}
		})
	}
}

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

func createMaintenanceCLIFixture(
	t *testing.T,
	ctx context.Context,
	store *database.Store,
) (uuid.UUID, uuid.UUID) {
	t.Helper()

	client := store.Session().ORM

	workspaceID := uuid.New()
	ownerID := uuid.New()

	t.Cleanup(func() {
		cleanupMaintenanceCLIFixture(
			t,
			client,
			workspaceID,
			ownerID,
		)
	})

	hash, err := security.HashPassword(
		"integration-test-password",
	)
	if err != nil {
		t.Fatal(err)
	}

	err = store.InTx(ctx, nil, func(shared database.Tx) error {
		client := shared.ORM
		_, err := dbq.Create(ctx, client, &model.User{
			ID:           ownerID,
			Email:        ownerID.String() + "@example.com",
			DisplayName:  "CLI Integration Test",
			PasswordHash: hash,
			IsActive:     true,
		})
		if err != nil {
			return err
		}

		_, err = dbq.Create(ctx, client, &model.Workspace{
			ID:   workspaceID,
			Name: "CLI Integration Test",
			Slug: "test-" + workspaceID.String(),
		})
		if err != nil {
			return err
		}

		_, err = dbq.Create(ctx, client, &model.WorkspaceMembership{
			UserID:      ownerID,
			WorkspaceID: workspaceID,
			Role:        model.RoleOwner,
			ID:          uuid.New(),
		})

		return err
	},
	)
	if err != nil {
		t.Fatal(err)
	}

	return workspaceID, ownerID
}

func cleanupMaintenanceCLIFixture(
	t *testing.T,
	client *gorm.DB,
	workspaceID uuid.UUID,
	ownerID uuid.UUID,
) {
	t.Helper()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)
	defer cancel()

	operations := []struct {
		name string
		run  func(context.Context) (int, error)
	}{
		{
			name: "audit events",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.AuditEvent](client.WithContext(ctx).Where("workspace_id = ?", workspaceID))
			},
		},
		{
			name: "secret versions",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.SecretVersion](client.WithContext(ctx).Where("secret_id IN (SELECT id FROM secrets WHERE workspace_id = ?)", workspaceID))
			},
		},
		{
			name: "secrets",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Secret](client.WithContext(ctx).Where("workspace_id = ?", workspaceID))
			},
		},
		{
			name: "memberships",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.WorkspaceMembership](client.WithContext(ctx).Where("workspace_id = ?", workspaceID))
			},
		},
		{
			name: "workspace",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Workspace](client.WithContext(ctx).Where("id = ?", workspaceID))
			},
		},
		{
			name: "user",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.User](client.WithContext(ctx).Where("id = ?", ownerID))
			},
		},
	}

	for _, operation := range operations {
		if _, err := operation.run(ctx); err != nil {
			t.Errorf(
				"cleanup %s failed: %v",
				operation.name,
				err,
			)
		}
	}
}

func requireMaintenanceCLIAudits(
	t *testing.T,
	ctx context.Context,
	client *gorm.DB,
	workspaceID uuid.UUID,
	expected int,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](client.WithContext(ctx).Where("workspace_id = ? AND action = ? AND resource_type = ? AND actor_type = ? AND actor_id IS NULL", workspaceID, string(audit.ActionSecretKeyRewrapped), string(audit.ResourceSecretVersion), model.ActorTypeSystem))
	if err != nil {
		t.Fatal(err)
	}

	if count != expected {
		t.Fatalf(
			"expected %d key rewrap audit events, got %d",
			expected,
			count,
		)
	}
}
