package cli_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/tests/dbq"
)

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
