package environments_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/environments"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/tests/apitest"
	"github.com/codify-studios/swellfin/tests/rowlock"
)

// create adds an environment over the API and returns it with its path.
func (f fixture) create(t *testing.T) (environments.Summary, string) {
	t.Helper()

	created := apitest.Decode[environments.Summary](t,
		f.Call(t, f.OwnerID, http.MethodPost, f.collection(), newEnvironment, http.StatusCreated, ""))

	return created, f.collection() + "/" + created.ID
}

// A change answers with the environment as it is stored.
func TestEnvironmentChangesReturnTheStoredEnvironment(t *testing.T) {
	f := newFixture(t)
	_, item := f.create(t)

	change := func(method, path, body string) environments.Summary {
		t.Helper()

		answer := f.Call(t, f.OwnerID, method, path, body, http.StatusOK, "")
		stored := f.Call(t, f.OwnerID, http.MethodGet, item, "", http.StatusOK, "")

		if string(answer) != string(stored) {
			t.Fatalf("%s %s answered %s, stored is %s", method, path, answer, stored)
		}

		return apitest.Decode[environments.Summary](t, answer)
	}

	change(http.MethodPut, item, `{"name":"Prod","slug":"prod","description":"live"}`)

	if got := change(http.MethodPut, item, `{"name":"Prod","slug":"prod","description":""}`); got.Description != "" {
		t.Errorf("description %q", got.Description)
	}

	if got := change(http.MethodPut, item+"/target", `{"targetId":"`+f.targetID+`"}`); got.DeploymentTargetID == nil {
		t.Error("target was not bound")
	}

	if got := change(http.MethodDelete, item+"/target", ""); got.DeploymentTargetID != nil {
		t.Error("target was not unbound")
	}

	if got := change(http.MethodPost, item+"/archive", ""); got.ArchivedAt == nil {
		t.Error("environment was not archived")
	}

	if got := change(http.MethodPost, item+"/restore", ""); got.ArchivedAt != nil {
		t.Error("environment was not restored")
	}
}

// A change locks the project first and the environment next.
func TestEnvironmentChangesLockTheirRows(t *testing.T) {
	f := newFixture(t)
	created, _ := f.create(t)
	projectID, environmentID := uuid.MustParse(f.projectID), uuid.MustParse(created.ID)
	service := environments.NewService(f.Store, workspaces.NewService(f.Store.Session()))

	// Renaming takes no lock that a key share holds up, so only FOR UPDATE
	// waits for it.
	for name, contention := range map[string]struct {
		table string
		id    uuid.UUID
	}{
		"Project":     {"projects", projectID},
		"Environment": {"environments", environmentID},
	} {
		err := rowlock.Run(t, f.Store.SQLDB(), rowlock.Contention{
			Hold:    "SELECT 1 FROM " + contention.table + " WHERE id = $1 FOR KEY SHARE",
			Waiting: `SELECT % FROM "` + contention.table + `"%FOR UPDATE`,
		}, contention.id, func() error {
			_, err := service.Update(t.Context(), principal.User(f.OwnerID), f.WorkspaceID, projectID,
				environmentID, environments.UpdateInput{Name: name, Slug: "prod"})

			return err
		})
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
