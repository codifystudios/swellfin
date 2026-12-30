package apitest

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentenrollmenttoken"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/deploymenttarget"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/environment"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/project"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/secret"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/secretversion"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/servicetoken"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func (e *Env) createUser(t *testing.T) uuid.UUID {
	t.Helper()

	id := uuid.New()

	_, err := e.Client.User.Create().
		SetID(id).
		SetEmail(id.String() + "@example.com").
		SetDisplayName("API Test").
		SetPasswordHash("unused").
		Save(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := e.Client.User.DeleteOneID(id).Exec(context.Background()); err != nil {
			t.Errorf("cleanup user: %v", err)
		}
	})

	return id
}

func (e *Env) createWorkspace(t *testing.T, members map[uuid.UUID]model.Role) uuid.UUID {
	t.Helper()

	id := uuid.New()

	_, err := e.Client.Workspace.Create().
		SetID(id).
		SetName("API Test").
		SetSlug("test-" + id.String()).
		Save(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { e.deleteWorkspace(t, id) })

	for userID, role := range members {
		_, err := e.Client.WorkspaceMembership.Create().
			SetUserID(userID).
			SetWorkspaceID(id).
			SetRole(role).
			Save(t.Context())
		if err != nil {
			t.Fatal(err)
		}
	}

	return id
}

// deleteWorkspace removes what tests created, children first.
func (e *Env) deleteWorkspace(t *testing.T, id uuid.UUID) {
	ctx := context.Background()

	_, auditErr := e.Client.AuditEvent.Delete().Where(auditevent.WorkspaceIDEQ(id)).Exec(ctx)
	inWorkspace := secret.WorkspaceIDEQ(id)
	_, versionErr := e.Client.SecretVersion.Delete().
		Where(secretversion.HasSecretWith(inWorkspace)).Exec(ctx)
	_, secretErr := e.Client.Secret.Delete().Where(inWorkspace).Exec(ctx)
	_, environmentErr := e.Client.Environment.Delete().
		Where(environment.HasProjectWith(project.WorkspaceIDEQ(id))).Exec(ctx)
	_, projectErr := e.Client.Project.Delete().Where(project.WorkspaceIDEQ(id)).Exec(ctx)
	_, enrollmentErr := e.Client.AgentEnrollmentToken.Delete().
		Where(agentenrollmenttoken.HasTargetWith(deploymenttarget.WorkspaceIDEQ(id))).Exec(ctx)
	_, targetErr := e.Client.DeploymentTarget.Delete().
		Where(deploymenttarget.WorkspaceIDEQ(id)).Exec(ctx)
	_, tokenErr := e.Client.ServiceToken.Delete().Where(servicetoken.WorkspaceIDEQ(id)).Exec(ctx)
	_, memberErr := e.Client.WorkspaceMembership.Delete().
		Where(workspacemembership.WorkspaceIDEQ(id)).Exec(ctx)
	workspaceErr := e.Client.Workspace.DeleteOneID(id).Exec(ctx)

	for _, err := range []error{enrollmentErr, tokenErr, auditErr, versionErr, secretErr, environmentErr, projectErr, targetErr, memberErr, workspaceErr} {
		if err != nil {
			t.Errorf("cleanup workspace: %v", err)
		}
	}
}
