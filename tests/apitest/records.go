package apitest

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func (e *Env) createUser(t *testing.T) uuid.UUID {
	t.Helper()

	id := uuid.New()

	_, err := dbq.Create(t.Context(), e.Store.Session().ORM, &model.User{
		ID:           id,
		Email:        id.String() + "@example.com",
		DisplayName:  "API Test",
		PasswordHash: "unused",
		IsActive:     true,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := dbq.DeleteByID[model.User](context.Background(), e.Store.Session().ORM, id); err != nil {
			t.Errorf("cleanup user: %v", err)
		}
	})

	return id
}

func (e *Env) createWorkspace(t *testing.T, members map[uuid.UUID]model.Role) uuid.UUID {
	t.Helper()

	id := uuid.New()

	_, err := dbq.Create(t.Context(), e.Store.Session().ORM, &model.Workspace{
		ID:   id,
		Name: "API Test",
		Slug: "test-" + id.String(),
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { e.deleteWorkspace(t, id) })

	for userID, role := range members {
		_, err := dbq.Create(t.Context(), e.Store.Session().ORM, &model.WorkspaceMembership{
			UserID:      userID,
			WorkspaceID: id,
			Role:        role,
			ID:          uuid.New(),
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	return id
}

// deleteWorkspace removes what tests created, children first.
func (e *Env) deleteWorkspace(t *testing.T, id uuid.UUID) {
	ctx := context.Background()

	_, auditErr := dbq.Delete[model.AuditEvent](e.Store.Session().ORM.WithContext(ctx).Where("workspace_id = ?", id))
	_, versionErr := dbq.Delete[model.SecretVersion](e.Store.Session().ORM.WithContext(ctx).
		Where("secret_id IN (SELECT id FROM secrets WHERE workspace_id = ?)", id))
	_, secretErr := dbq.Delete[model.Secret](e.Store.Session().ORM.WithContext(ctx).Where("workspace_id = ?", id))
	_, environmentErr := dbq.Delete[model.Environment](e.Store.Session().ORM.WithContext(ctx).
		Where("project_id IN (SELECT id FROM projects WHERE workspace_id = ?)", id))
	_, projectErr := dbq.Delete[model.Project](e.Store.Session().ORM.WithContext(ctx).Where("workspace_id = ?", id))
	_, enrollmentErr := dbq.Delete[model.AgentEnrollmentToken](e.Store.Session().ORM.WithContext(ctx).
		Where("target_id IN (SELECT id FROM deployment_targets WHERE workspace_id = ?)", id))
	_, targetErr := dbq.Delete[model.DeploymentTarget](e.Store.Session().ORM.WithContext(ctx).Where("workspace_id = ?", id))
	_, tokenErr := dbq.Delete[model.ServiceToken](e.Store.Session().ORM.WithContext(ctx).Where("workspace_id = ?", id))
	_, memberErr := dbq.Delete[model.WorkspaceMembership](e.Store.Session().ORM.WithContext(ctx).Where("workspace_id = ?", id))
	workspaceErr := dbq.DeleteByID[model.Workspace](ctx, e.Store.Session().ORM, id)

	for _, err := range []error{enrollmentErr, tokenErr, auditErr, versionErr, secretErr, environmentErr, projectErr, targetErr, memberErr, workspaceErr} {
		if err != nil {
			t.Errorf("cleanup workspace: %v", err)
		}
	}
}
