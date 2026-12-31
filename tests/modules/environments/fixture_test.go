package environments_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/environments"
	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

type environmentFixture struct {
	client         *gorm.DB
	store          *database.Store
	service        *environments.Service
	projectService *projects.Service

	workspaceID      uuid.UUID
	otherWorkspaceID uuid.UUID

	projectID      uuid.UUID
	siblingID      uuid.UUID
	otherProjectID uuid.UUID

	ownerID    uuid.UUID
	adminID    uuid.UUID
	memberID   uuid.UUID
	viewerID   uuid.UUID
	outsiderID uuid.UUID
}

func newEnvironmentFixture(
	t *testing.T,
	ctx context.Context,
	store *database.Store,
	hash string,
) environmentFixture {
	t.Helper()

	client := store.Session().ORM

	workspaceService := workspaces.NewService(store.Session())

	fixture := environmentFixture{
		client: client,
		store:  store,
		service: environments.NewService(
			store,
			workspaceService,
		),
		projectService: projects.NewService(
			store,
			workspaceService,
		),

		workspaceID:      uuid.New(),
		otherWorkspaceID: uuid.New(),

		projectID:      uuid.New(),
		siblingID:      uuid.New(),
		otherProjectID: uuid.New(),

		ownerID:    uuid.New(),
		adminID:    uuid.New(),
		memberID:   uuid.New(),
		viewerID:   uuid.New(),
		outsiderID: uuid.New(),
	}

	t.Cleanup(func() {
		cleanupEnvironmentFixture(t, fixture)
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

		for _, id := range []uuid.UUID{
			fixture.workspaceID,
			fixture.otherWorkspaceID,
		} {
			_, err := dbq.Create(ctx, txClient, &model.Workspace{
				ID:   id,
				Name: "Environment Integration Test",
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
			{
				fixture.ownerID,
				fixture.otherWorkspaceID,
				model.RoleViewer,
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

		testProjects := []struct {
			id          uuid.UUID
			workspaceID uuid.UUID
			slug        string
		}{
			{
				fixture.projectID,
				fixture.workspaceID,
				"primary",
			},
			{
				fixture.siblingID,
				fixture.workspaceID,
				"sibling",
			},
			{
				fixture.otherProjectID,
				fixture.otherWorkspaceID,
				"foreign",
			},
		}

		for _, item := range testProjects {
			_, err := dbq.Create(ctx, txClient, &model.Project{
				ID:          item.id,
				WorkspaceID: item.workspaceID,
				Name:        item.slug,
				Slug:        item.slug,
				Description: "Integration test project",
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

func cleanupEnvironmentFixture(
	t *testing.T,
	fixture environmentFixture,
) {
	t.Helper()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()

	client := fixture.client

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
			name: "environments",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.Environment](client.WithContext(ctx).Where("project_id IN (SELECT id FROM projects WHERE workspace_id IN ?)", workspaceIDs))
			},
		},
		{
			name: "deployment targets",
			run: func(ctx context.Context) (int, error) {
				return dbq.Delete[model.DeploymentTarget](client.WithContext(ctx).Where("workspace_id IN ?", workspaceIDs))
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

func createTestEnvironment(
	t *testing.T,
	ctx context.Context,
	fixture environmentFixture,
	actorID uuid.UUID,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	slug string,
) environments.Summary {
	t.Helper()

	result, err := fixture.service.Create(
		ctx,
		asUser(actorID),
		workspaceID,
		projectID,
		environments.CreateInput{
			Name:        slug,
			Slug:        slug,
			Description: "Integration test environment",
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func environmentTestID(
	t *testing.T,
	item environments.Summary,
) uuid.UUID {
	t.Helper()

	id, err := uuid.Parse(item.ID)
	if err != nil || id == uuid.Nil {
		t.Fatalf("invalid environment ID: %q", item.ID)
	}

	return id
}

func requireEnvironmentAuditCount(
	t *testing.T,
	ctx context.Context,
	client *gorm.DB,
	environmentID uuid.UUID,
	expected int,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](client.WithContext(ctx).Where("resource_id = ? AND resource_type = ?", environmentID, string(audit.ResourceEnvironment)))
	if err != nil {
		t.Fatal(err)
	}

	if count != expected {
		t.Fatalf(
			"expected %d environment audit events, got %d",
			expected,
			count,
		)
	}
}

func requireEnvironmentAuditEvent(
	t *testing.T,
	ctx context.Context,
	client *gorm.DB,
	environmentID uuid.UUID,
	workspaceID uuid.UUID,
	actorID uuid.UUID,
	requestID uuid.UUID,
	action audit.Action,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](client.WithContext(ctx).Where("resource_id = ? AND resource_type = ? AND workspace_id = ? AND actor_id = ? AND actor_type = ? AND action = ? AND request_id = ? AND outcome = ?", environmentID, string(audit.ResourceEnvironment), workspaceID, actorID, model.ActorTypeUser, string(action), requestID, model.OutcomeSuccess))
	if err != nil {
		t.Fatal(err)
	}

	if count != 1 {
		t.Fatalf(
			"expected one correlated %s audit event, got %d",
			action,
			count,
		)
	}
}

func requireEnvironmentState(
	t *testing.T,
	expected environments.Summary,
	actual environments.Summary,
) {
	t.Helper()

	if expected.ID != actual.ID ||
		expected.WorkspaceID != actual.WorkspaceID ||
		expected.ProjectID != actual.ProjectID ||
		expected.Name != actual.Name ||
		expected.Slug != actual.Slug ||
		expected.Description != actual.Description ||
		!expected.CreatedAt.Equal(actual.CreatedAt) ||
		!expected.UpdatedAt.Equal(actual.UpdatedAt) {
		t.Fatalf(
			"unexpected environment state: expected %+v, got %+v",
			expected,
			actual,
		)
	}

	if (expected.DeploymentTargetID == nil) !=
		(actual.DeploymentTargetID == nil) {
		t.Fatal("unexpected deployment target binding")
	}

	if expected.DeploymentTargetID != nil &&
		*expected.DeploymentTargetID != *actual.DeploymentTargetID {
		t.Fatal("unexpected deployment target ID")
	}

	if (expected.ArchivedAt == nil) !=
		(actual.ArchivedAt == nil) {
		t.Fatal("unexpected archival state")
	}

	if expected.ArchivedAt != nil &&
		!expected.ArchivedAt.Equal(*actual.ArchivedAt) {
		t.Fatal("unexpected archival timestamp")
	}
}
