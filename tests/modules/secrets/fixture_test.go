package secrets_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

type secretFixture struct {
	faults  *faultdb.Faults
	ctx     context.Context
	client  *gorm.DB
	store   *database.Store
	service *secrets.Service

	provider *encryption.LocalProvider
	crypto   *encryption.Service

	workspace    secrets.Scope
	environment  secrets.Scope
	sibling      secrets.Scope
	otherProject secrets.Scope
	foreign      secrets.Scope

	ownerID    uuid.UUID
	adminID    uuid.UUID
	memberID   uuid.UUID
	viewerID   uuid.UUID
	outsiderID uuid.UUID
}

func newSecretFixture(t *testing.T) secretFixture {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")

	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsedURL, err := url.Parse(databaseURL)

	if err != nil || parsedURL.Path != "/swellfin_test" {
		t.Fatal("secret tests require swellfin_test database")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		90*time.Second,
	)
	t.Cleanup(cancel)

	store, faults := faultdb.Open(ctx, t, databaseURL)
	t.Cleanup(func() {
		store.Close()
	})

	provider, cryptoService := newSecretTestEncryption(t)

	workspaceID := uuid.New()
	foreignWorkspaceID := uuid.New()
	projectID := uuid.New()

	f := secretFixture{
		faults:   faults,
		ctx:      ctx,
		store:    store,
		client:   store.Session().ORM,
		service:  secrets.NewService(store, cryptoService),
		provider: provider,
		crypto:   cryptoService,

		workspace: secrets.Scope{
			WorkspaceID: workspaceID,
		},

		environment: secrets.Scope{
			WorkspaceID:   workspaceID,
			ProjectID:     projectID,
			EnvironmentID: uuid.New(),
		},

		sibling: secrets.Scope{
			WorkspaceID:   workspaceID,
			ProjectID:     projectID,
			EnvironmentID: uuid.New(),
		},

		otherProject: secrets.Scope{
			WorkspaceID:   workspaceID,
			ProjectID:     uuid.New(),
			EnvironmentID: uuid.New(),
		},

		foreign: secrets.Scope{
			WorkspaceID:   foreignWorkspaceID,
			ProjectID:     uuid.New(),
			EnvironmentID: uuid.New(),
		},

		ownerID:    uuid.New(),
		adminID:    uuid.New(),
		memberID:   uuid.New(),
		viewerID:   uuid.New(),
		outsiderID: uuid.New(),
	}

	t.Cleanup(func() {
		cleanupSecretFixture(t, f)
	})

	hash, err := security.HashPassword(
		"integration-test-password",
	)
	if err != nil {
		t.Fatal(err)
	}

	err = f.store.InTx(ctx, nil, func(shared database.Tx) error {
		client := shared.ORM
		for _, id := range []uuid.UUID{
			f.ownerID,
			f.adminID,
			f.memberID,
			f.viewerID,
			f.outsiderID,
		} {
			_, err := dbq.Create(ctx, client, &model.User{
				ID:           id,
				Email:        id.String() + "@example.com",
				DisplayName:  "Secret Integration Test",
				PasswordHash: hash,
				IsActive:     true,
			})
			if err != nil {
				return err
			}
		}

		for _, id := range []uuid.UUID{
			workspaceID,
			foreignWorkspaceID,
		} {
			_, err := dbq.Create(ctx, client, &model.Workspace{
				ID:   id,
				Name: "Secret Integration Test",
				Slug: "test-" + id.String(),
			})
			if err != nil {
				return err
			}
		}

		memberships := []struct {
			userID      uuid.UUID
			workspaceID uuid.UUID
			role        model.Role
		}{
			{
				f.ownerID,
				workspaceID,
				model.RoleOwner,
			},
			{
				f.adminID,
				workspaceID,
				model.RoleAdmin,
			},
			{
				f.memberID,
				workspaceID,
				model.RoleMember,
			},
			{
				f.viewerID,
				workspaceID,
				model.RoleViewer,
			},
			{
				f.outsiderID,
				foreignWorkspaceID,
				model.RoleOwner,
			},
			{
				f.ownerID,
				foreignWorkspaceID,
				model.RoleAdmin,
			},
		}

		for _, membership := range memberships {
			_, err := dbq.Create(ctx, client, &model.WorkspaceMembership{
				UserID:      membership.userID,
				WorkspaceID: membership.workspaceID,
				Role:        membership.role,
				ID:          uuid.New(),
			})
			if err != nil {
				return err
			}
		}

		for _, scope := range []secrets.Scope{
			f.environment,
			f.otherProject,
			f.foreign,
		} {
			_, err := dbq.Create(ctx, client, &model.Project{
				ID:          scope.ProjectID,
				WorkspaceID: scope.WorkspaceID,
				Name:        "Secret Integration Test",
				Slug:        "test-" + scope.ProjectID.String(),
			})
			if err != nil {
				return err
			}
		}

		for _, scope := range []secrets.Scope{
			f.environment,
			f.sibling,
			f.otherProject,
			f.foreign,
		} {
			_, err := dbq.Create(ctx, client, &model.Environment{
				ID:        scope.EnvironmentID,
				ProjectID: scope.ProjectID,
				Name:      "Secret Integration Test",
				Slug:      "test-" + scope.EnvironmentID.String(),
			})
			if err != nil {
				return err
			}
		}

		return nil
	},
	)
	if err != nil {
		t.Fatal(err)
	}

	return f
}

func newSecretTestEncryption(
	t *testing.T,
) (*encryption.LocalProvider, *encryption.Service) {
	t.Helper()

	key := make([]byte, encryption.KeyBytes)
	defer clear(key)

	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	data, err := json.Marshal(encryption.Keyring{
		FormatVersion: 1,
		KeyID:         "test-" + uuid.New().String(),
		ActiveVersion: 1,
		Keys: []encryption.KeyringEntry{
			{
				Version: 1,
				Key:     base64.StdEncoding.EncodeToString(key),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	defer clear(data)

	provider, err := encryption.ParseLocalProvider(data)
	if err != nil {
		t.Fatal(err)
	}

	service, err := encryption.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}

	return provider, service
}

func cleanupSecretFixture(
	t *testing.T,
	f secretFixture,
) {
	t.Helper()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)
	defer cancel()

	workspaceIDs := []uuid.UUID{
		f.workspace.WorkspaceID,
		f.foreign.WorkspaceID,
	}

	userIDs := []uuid.UUID{
		f.ownerID,
		f.adminID,
		f.memberID,
		f.viewerID,
		f.outsiderID,
	}

	operations := []struct {
		name string
		run  func(context.Context) (int, error)
	}{
		{
			name: "audit events",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.AuditEvent](f.client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
			},
		},
		{
			name: "secret versions",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.SecretVersion](f.client.WithContext(ctx).Where("secret_id IN (SELECT id FROM secrets WHERE workspace_id IN ?)", workspaceIDs))
			},
		},
		{
			name: "secrets",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Secret](f.client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
			},
		},
		{
			name: "environments",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Environment](f.client.WithContext(ctx).Where("project_id IN (SELECT id FROM projects WHERE workspace_id IN ?)", workspaceIDs))
			},
		},
		{
			name: "projects",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Project](f.client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
			},
		},
		{
			name: "memberships",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.WorkspaceMembership](f.client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
			},
		},
		{
			name: "workspaces",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Workspace](f.client.WithContext(ctx).Where("id IN ?", workspaceIDs))
			},
		},
		{
			name: "users",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.User](f.client.WithContext(ctx).Where("id IN ?", userIDs))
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
