package secrets_test

import (
	"bytes"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func TestProjectSecretScope(t *testing.T) {
	f := newSecretFixture(t)

	scope := secrets.Scope{
		WorkspaceID: f.workspace.WorkspaceID,
		ProjectID:   f.environment.ProjectID,
	}

	otherScope := secrets.Scope{
		WorkspaceID: f.workspace.WorkspaceID,
		ProjectID:   f.otherProject.ProjectID,
	}

	const name = "SHARED_TOKEN"

	t.Log("creating identical secret names across all three scopes")

	workspaceSecret := createTestSecret(
		t, f, f.ownerID, f.workspace,
		name, []byte("workspace-value"),
	)

	projectSecret := createTestSecret(
		t, f, f.adminID, scope,
		name, []byte("project-value"),
	)

	environmentSecret := createTestSecret(
		t, f, f.ownerID, f.environment,
		name, []byte("environment-value"),
	)

	otherProjectSecret := createTestSecret(
		t, f, f.ownerID, otherScope,
		name, []byte("other-project-value"),
	)

	id := secretTestID(t, projectSecret)

	if projectSecret.Scope != secrets.ScopeProject ||
		projectSecret.ProjectID == nil ||
		*projectSecret.ProjectID != scope.ProjectID.String() ||
		projectSecret.EnvironmentID != nil {
		t.Fatal("invalid project secret metadata")
	}

	t.Log("enforcing exact list scopes")

	lists := []struct {
		scope secrets.Scope
		id    string
	}{
		{f.workspace, workspaceSecret.ID},
		{scope, projectSecret.ID},
		{f.environment, environmentSecret.ID},
		{otherScope, otherProjectSecret.ID},
	}

	for _, tt := range lists {
		items, err := f.service.List(
			f.ctx,
			principal.User(f.ownerID),
			tt.scope,
		)
		requireSecretError(t, err, nil)

		if len(items) != 1 ||
			items[0].ID != tt.id {
			t.Fatal("secret list crossed scope boundaries")
		}
	}

	t.Log("enforcing project-scoped name uniqueness")

	_, err := f.service.Create(
		f.ctx,
		principal.User(f.ownerID),
		scope,
		secrets.CreateInput{
			Name:  name,
			Value: []byte("duplicate"),
		},
	)
	requireSecretError(t, err, secrets.ErrConflict)

	t.Log("rejecting secret IDs in different scopes")

	for _, wrongScope := range []secrets.Scope{
		f.workspace,
		f.environment,
		otherScope,
		{
			WorkspaceID: f.foreign.WorkspaceID,
			ProjectID:   scope.ProjectID,
		},
	} {
		_, err := f.service.Get(
			f.ctx,
			principal.User(f.ownerID),
			wrongScope,
			id,
		)
		requireSecretError(t, err, secrets.ErrNotFound)
	}

	t.Log("rejecting unauthorized project secret reads")

	for _, actorID := range []uuid.UUID{
		f.memberID,
		f.viewerID,
		f.outsiderID,
	} {
		_, err := f.service.Get(
			f.ctx,
			principal.User(actorID),
			scope,
			id,
		)
		requireSecretError(
			t,
			err,
			workspaces.ErrAccessDenied,
		)
	}

	t.Log("rejecting ambiguous persisted scopes")

	_, err = dbq.Create(f.ctx, f.client, &model.Secret{
		WorkspaceID:   scope.WorkspaceID,
		ProjectID:     new(scope.ProjectID),
		EnvironmentID: new(f.environment.EnvironmentID),
		Name:          "AMBIGUOUS_SCOPE",
		ID:            uuid.New(),
	})

	if !database.IsConstraintError(err) {
		t.Fatal("database accepted ambiguous secret scope")
	}

	t.Log("creating a new project secret version")

	_, err = f.service.UpdateValue(
		f.ctx,
		principal.User(f.adminID),
		scope,
		id,
		secrets.UpdateValueInput{
			Value: []byte("updated-project-value"),
		},
	)
	requireSecretError(t, err, nil)

	versions := getStoredVersions(t, f, id)

	if len(versions) != 2 {
		t.Fatal("expected two project secret versions")
	}

	current := versions[1]

	binding := encryption.Binding{
		WorkspaceID: scope.WorkspaceID,
		ProjectID:   scope.ProjectID,
		SecretID:    id,
		VersionID:   current.ID,
	}

	opened, err := f.crypto.Open(
		f.ctx,
		binding,
		storedEnvelope(current),
	)

	if err != nil ||
		!bytes.Equal(
			opened,
			[]byte("updated-project-value"),
		) {
		clear(opened)
		t.Fatal("project secret decryption failed")
	}

	clear(opened)

	t.Log("rewrapping project secret using another keyring")

	newProvider, newCrypto := newSecretTestEncryption(t)

	migrationCrypto, err := encryption.NewService(
		newProvider,
		f.provider,
	)
	requireSecretError(t, err, nil)

	maintenance := secrets.NewMaintenanceService(
		f.store,
		migrationCrypto,
	)

	result, err := maintenance.RewrapVersion(
		f.ctx,
		scope.WorkspaceID,
		current.ID,
	)
	requireSecretError(t, err, nil)

	if !result.Changed {
		t.Fatal("project secret key was not migrated")
	}

	rewrapped := getStoredVersions(t, f, id)[1]

	if !bytes.Equal(
		current.Ciphertext,
		rewrapped.Ciphertext,
	) {
		t.Fatal("rewrap modified encrypted secret value")
	}

	opened, err = newCrypto.Open(
		f.ctx,
		binding,
		storedEnvelope(rewrapped),
	)
	defer clear(opened)

	if err != nil ||
		!bytes.Equal(
			opened,
			[]byte("updated-project-value"),
		) {
		t.Fatal("rewrapped project secret is not decryptable")
	}
}

func TestProjectSecretDeletionDependency(t *testing.T) {
	f := newSecretFixture(t)

	projectID := uuid.New()
	slug := "test-" + projectID.String()

	scope := secrets.Scope{
		WorkspaceID: f.workspace.WorkspaceID,
		ProjectID:   projectID,
	}

	_, err := dbq.Create(f.ctx, f.client, &model.Project{
		ID:          projectID,
		WorkspaceID: scope.WorkspaceID,
		Name:        "Secret Dependency Test",
		Slug:        slug,
	})
	requireSecretError(t, err, nil)

	service := projects.NewService(
		f.store,
		workspaces.NewService(f.store.Session()),
	)

	item := createTestSecret(
		t,
		f,
		f.ownerID,
		scope,
		"PROJECT_DEPENDENCY",
		[]byte("dependency-test-value"),
	)

	id := secretTestID(t, item)

	deleteInput := projects.DeleteInput{
		ConfirmationSlug: slug,
	}

	archiveProject := func() {
		t.Helper()

		_, err := service.Archive(
			f.ctx,
			principal.User(f.ownerID),
			scope.WorkspaceID,
			projectID,
		)
		requireSecretError(t, err, nil)
	}

	restoreProject := func() {
		t.Helper()

		_, err := service.Restore(
			f.ctx,
			principal.User(f.ownerID),
			scope.WorkspaceID,
			projectID,
		)
		requireSecretError(t, err, nil)
	}

	requireDeletionBlocked := func() {
		t.Helper()

		_, err := service.Delete(
			f.ctx,
			principal.User(f.ownerID),
			scope.WorkspaceID,
			projectID,
			deleteInput,
		)

		requireSecretError(
			t,
			err,
			projects.ErrConflict,
		)

		if len(getStoredVersions(t, f, id)) != 1 {
			t.Fatal("project deletion removed secret versions")
		}
	}

	t.Log("blocking project deletion with an active secret")

	archiveProject()
	requireDeletionBlocked()

	t.Log("allowing metadata reads in archived projects")

	current := getTestSecret(t, f, scope, id)

	if current.ID != item.ID {
		t.Fatal("archived project secret metadata changed")
	}

	t.Log("rejecting modifications in archived projects")

	_, err = f.service.UpdateValue(
		f.ctx,
		principal.User(f.ownerID),
		scope,
		id,
		secrets.UpdateValueInput{
			Value: []byte("rejected-value"),
		},
	)
	requireSecretError(t, err, secrets.ErrConflict)

	restoreProject()

	_, err = f.service.Disable(
		f.ctx,
		principal.User(f.ownerID),
		scope,
		id,
	)
	requireSecretError(t, err, nil)

	t.Log("blocking project deletion with a disabled secret")

	archiveProject()
	requireDeletionBlocked()

	secretDeleteInput := secrets.DeleteInput{
		ConfirmationName: item.Name,
	}

	_, err = f.service.Delete(
		f.ctx,
		principal.User(f.ownerID),
		scope,
		id,
		secretDeleteInput,
	)
	requireSecretError(t, err, secrets.ErrConflict)

	t.Log("removing dependency after project restoration")

	restoreProject()

	_, err = f.service.Delete(
		f.ctx,
		principal.User(f.ownerID),
		scope,
		id,
		secretDeleteInput,
	)
	requireSecretError(t, err, nil)

	archiveProject()

	_, err = service.Delete(
		f.ctx,
		principal.User(f.ownerID),
		scope.WorkspaceID,
		projectID,
		deleteInput,
	)
	requireSecretError(t, err, nil)

	exists, err := dbq.Exist[model.Project](f.client.WithContext(f.ctx).Where("id = ?", projectID))
	requireSecretError(t, err, nil)

	if exists {
		t.Fatal("project still exists after dependency removal")
	}

	requireSecretAuditCount(t, f, id, 3)
}
