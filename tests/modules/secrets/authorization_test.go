package secrets_test

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/secrets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func TestSecretServiceAuthorization(t *testing.T) {
	f := newSecretFixture(t)

	value := []byte("integration-test-value")

	t.Log("creating identical secret names in separate scopes")

	workspaceSecret := createTestSecret(
		t,
		f,
		f.ownerID,
		f.workspace,
		"API_TOKEN",
		value,
	)

	environmentSecret := createTestSecret(
		t,
		f,
		f.adminID,
		f.environment,
		"API_TOKEN",
		value,
	)

	siblingSecret := createTestSecret(
		t,
		f,
		f.ownerID,
		f.sibling,
		"API_TOKEN",
		value,
	)

	otherProjectSecret := createTestSecret(
		t,
		f,
		f.ownerID,
		f.otherProject,
		"API_TOKEN",
		value,
	)

	foreignSecret := createTestSecret(
		t,
		f,
		f.outsiderID,
		f.foreign,
		"API_TOKEN",
		value,
	)

	environmentID := secretTestID(
		t,
		environmentSecret,
	)

	foreignID := secretTestID(
		t,
		foreignSecret,
	)

	for _, scope := range []secrets.Scope{
		f.workspace,
		f.environment,
	} {
		_, err := f.service.Create(
			f.ctx,
			asUser(f.ownerID),
			scope,
			secrets.CreateInput{
				Name:  "API_TOKEN",
				Value: value,
			},
		)

		requireSecretError(t, err, secrets.ErrConflict)
	}

	t.Log("verifying strict scope isolation")

	tests := []struct {
		scope secrets.Scope
		item  secrets.Summary
	}{
		{f.workspace, workspaceSecret},
		{f.environment, environmentSecret},
		{f.sibling, siblingSecret},
		{f.otherProject, otherProjectSecret},
		{f.foreign, foreignSecret},
	}

	for _, tt := range tests {
		items, err := f.service.List(
			f.ctx,
			asUser(f.ownerID),
			tt.scope,
		)

		requireSecretError(t, err, nil)

		if len(items) != 1 ||
			items[0].ID != tt.item.ID {
			t.Fatal("secret list crossed scope boundary")
		}
	}

	for _, scope := range []secrets.Scope{
		f.workspace,
		f.sibling,
		f.otherProject,
		f.foreign,
	} {
		_, err := f.service.Get(
			f.ctx,
			asUser(f.ownerID),
			scope,
			environmentID,
		)

		requireSecretError(t, err, secrets.ErrNotFound)
	}

	_, err := f.service.Get(
		f.ctx,
		asUser(f.ownerID),
		f.environment,
		foreignID,
	)

	requireSecretError(t, err, secrets.ErrNotFound)

	invalidScope := f.environment
	invalidScope.ProjectID = f.otherProject.ProjectID

	_, err = f.service.List(
		f.ctx,
		asUser(f.ownerID),
		invalidScope,
	)

	requireSecretError(t, err, secrets.ErrNotFound)

	invalidScope = f.foreign
	invalidScope.WorkspaceID = f.workspace.WorkspaceID

	_, err = f.service.List(
		f.ctx,
		asUser(f.ownerID),
		invalidScope,
	)

	requireSecretError(t, err, secrets.ErrNotFound)

	t.Log("verifying role-based authorization")

	denied := []struct {
		name string
		id   uuid.UUID
	}{
		{"member", f.memberID},
		{"viewer", f.viewerID},
		{"outsider", f.outsiderID},
	}

	for _, actor := range denied {
		t.Run(actor.name, func(t *testing.T) {
			requireDeniedSecretOperations(
				t,
				f,
				actor.id,
				environmentID,
			)
		})
	}

	_, err = f.service.Get(
		f.ctx,
		asUser(f.adminID),
		f.environment,
		environmentID,
	)

	requireSecretError(t, err, nil)

	t.Log("verifying membership revocation")

	_, err = dbq.Delete[model.WorkspaceMembership](f.client.WithContext(f.ctx).Where("user_id = ? AND workspace_id = ?", f.adminID, f.workspace.WorkspaceID))

	requireSecretError(t, err, nil)

	requireDeniedSecretOperations(
		t,
		f,
		f.adminID,
		environmentID,
	)

	requireSecretAuditCount(
		t,
		f,
		environmentID,
		1,
	)

	current := getTestSecret(
		t,
		f,
		f.environment,
		environmentID,
	)

	if current.LatestVersion != 1 ||
		current.DisabledAt != nil {
		t.Fatal("unauthorized mutation changed secret")
	}
}

func requireDeniedSecretOperations(
	t *testing.T,
	f secretFixture,
	actorID uuid.UUID,
	secretID uuid.UUID,
) {
	t.Helper()

	expected := workspaces.ErrAccessDenied

	_, err := f.service.List(
		f.ctx,
		asUser(actorID),
		f.environment,
	)

	requireSecretError(t, err, expected)

	_, err = f.service.Get(
		f.ctx,
		asUser(actorID),
		f.environment,
		secretID,
	)

	requireSecretError(t, err, expected)

	_, err = f.service.ListVersions(
		f.ctx,
		asUser(actorID),
		f.environment,
		secretID,
	)

	requireSecretError(t, err, expected)

	_, err = f.service.Create(
		f.ctx,
		asUser(actorID),
		f.environment,
		secrets.CreateInput{
			Name:  "UNAUTHORIZED_SECRET",
			Value: []byte("unauthorized-test-value"),
		},
	)

	requireSecretError(t, err, expected)

	_, err = f.service.UpdateValue(
		f.ctx,
		asUser(actorID),
		f.environment,
		secretID,
		secrets.UpdateValueInput{
			Value: []byte("unauthorized-test-value"),
		},
	)

	requireSecretError(t, err, expected)

	_, err = f.service.Disable(
		f.ctx,
		asUser(actorID),
		f.environment,
		secretID,
	)

	requireSecretError(t, err, expected)

	_, err = f.service.Enable(
		f.ctx,
		asUser(actorID),
		f.environment,
		secretID,
	)

	requireSecretError(t, err, expected)
}

func requireJSONFields(
	t *testing.T,
	value any,
	expected ...string,
) {
	t.Helper()

	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}

	var object map[string]json.RawMessage

	if err := json.Unmarshal(
		data,
		&object,
	); err != nil {
		t.Fatal(err)
	}

	if len(object) != len(expected) {
		t.Fatal("unexpected fields in public response")
	}

	for _, field := range expected {
		if _, exists := object[field]; !exists {
			t.Fatalf(
				"missing public response field: %s",
				field,
			)
		}
	}
}
