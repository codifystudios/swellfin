package projects_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

type projectFixture struct {
	service          *projects.Service
	workspaceID      uuid.UUID
	otherWorkspaceID uuid.UUID
	ownerID          uuid.UUID
	adminID          uuid.UUID
	memberID         uuid.UUID
	viewerID         uuid.UUID
	outsiderID       uuid.UUID
}

func newProjectFixture(
	t *testing.T,
	ctx context.Context,
	store *database.Store,
	hash string,
) projectFixture {
	t.Helper()

	client := store.Session().ORM

	fixture := projectFixture{
		service: projects.NewService(
			store,
			workspaces.NewService(store.Session()),
		),
		workspaceID:      uuid.New(),
		otherWorkspaceID: uuid.New(),
		ownerID:          uuid.New(),
		adminID:          uuid.New(),
		memberID:         uuid.New(),
		viewerID:         uuid.New(),
		outsiderID:       uuid.New(),
	}

	t.Cleanup(func() {
		cleanupProjectFixture(t, client, fixture)
	})

	err := store.InTx(ctx, nil, func(tx database.Tx) error {
		txClient := tx.ORM

		users := []struct {
			id   uuid.UUID
			name string
		}{
			{fixture.ownerID, "owner"},
			{fixture.adminID, "admin"},
			{fixture.memberID, "member"},
			{fixture.viewerID, "viewer"},
			{fixture.outsiderID, "outsider"},
		}

		for _, account := range users {
			_, err := dbq.Create(ctx, txClient, &model.User{
				ID: account.id,
				Email: account.name + "-" +
					account.id.String() + "@example.com",
				DisplayName:  account.name,
				PasswordHash: hash,
				IsActive:     true,
			})
			if err != nil {
				return err
			}
		}

		workspaceIDs := []uuid.UUID{
			fixture.workspaceID,
			fixture.otherWorkspaceID,
		}

		for _, id := range workspaceIDs {
			_, err := dbq.Create(ctx, txClient, &model.Workspace{
				ID:   id,
				Name: "Integration Test",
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
				fixture.ownerID,
				fixture.workspaceID,
				model.RoleOwner,
			},
			{
				fixture.adminID,
				fixture.workspaceID,
				model.RoleAdmin,
			},
			{
				fixture.memberID,
				fixture.workspaceID,
				model.RoleMember,
			},
			{
				fixture.viewerID,
				fixture.workspaceID,
				model.RoleViewer,
			},
			{
				fixture.outsiderID,
				fixture.otherWorkspaceID,
				model.RoleOwner,
			},
		}

		for _, membership := range memberships {
			_, err := dbq.Create(ctx, txClient, &model.WorkspaceMembership{
				UserID:      membership.userID,
				WorkspaceID: membership.workspaceID,
				Role:        membership.role,
				ID:          uuid.New(),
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

	return fixture
}

func cleanupProjectFixture(
	t *testing.T,
	client *gorm.DB,
	fixture projectFixture,
) {
	t.Helper()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()

	workspaceIDs := []uuid.UUID{
		fixture.workspaceID,
		fixture.otherWorkspaceID,
	}

	userIDs := []uuid.UUID{
		fixture.ownerID,
		fixture.adminID,
		fixture.memberID,
		fixture.viewerID,
		fixture.outsiderID,
	}

	operations := []struct {
		name string
		run  func(context.Context) (int, error)
	}{
		{
			name: "audit events",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.AuditEvent](client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
			},
		},
		{
			name: "projects",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Project](client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
			},
		},
		{
			name: "memberships",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.WorkspaceMembership](client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
			},
		},
		{
			name: "workspaces",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Workspace](client.WithContext(ctx).Where("id IN ?", workspaceIDs))
			},
		},
		{
			name: "users",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.User](client.WithContext(ctx).Where("id IN ?", userIDs))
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
