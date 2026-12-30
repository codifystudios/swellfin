package projects_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/tests/apitest"
	"github.com/codify-studios/swellfin/tests/rowlock"
)

// create adds a project over the API and returns it with its path.
func create(t *testing.T, f *apitest.Env) (projects.Summary, string) {
	t.Helper()

	created := apitest.Decode[projects.Summary](t,
		f.Call(t, f.OwnerID, http.MethodPost, collection(f), newProject, http.StatusCreated, ""))

	return created, collection(f) + "/" + created.ID
}

// A change answers with the project as it is stored.
func TestProjectChangesReturnTheStoredProject(t *testing.T) {
	f := newEnv(t)
	_, item := create(t, f)

	change := func(method, path, body string) projects.Summary {
		t.Helper()

		answer := f.Call(t, f.OwnerID, method, path, body, http.StatusOK, "")
		stored := f.Call(t, f.OwnerID, http.MethodGet, item, "", http.StatusOK, "")

		if string(answer) != string(stored) {
			t.Fatalf("%s %s answered %s, stored is %s", method, path, answer, stored)
		}

		return apitest.Decode[projects.Summary](t, answer)
	}

	if got := change(http.MethodPut, item, `{"name":"Shop","slug":"shop","description":""}`); got.Description != "" {
		t.Errorf("description %q", got.Description)
	}

	if got := change(http.MethodPost, item+"/archive", ""); got.ArchivedAt == nil {
		t.Error("project was not archived")
	}

	if got := change(http.MethodPost, item+"/restore", ""); got.ArchivedAt != nil {
		t.Error("project was not restored")
	}
}

// A change does not lock the row, so it must notice that the row moved on.
func TestStaleProjectChangesConflict(t *testing.T) {
	f := newEnv(t)
	created, _ := create(t, f)
	id := uuid.MustParse(created.ID)
	service := projects.NewService(f.Store, workspaces.NewService(f.Store.Session()))
	owner := principal.User(f.OwnerID)

	stale := rowlock.Contention{
		Hold:    "SELECT 1 FROM projects WHERE id = $1 FOR UPDATE",
		Waiting: `UPDATE "projects"%`,
		Change:  "UPDATE projects SET updated_at = now() WHERE id = $1",
	}

	for name, operation := range map[string]func(context.Context) error{
		"update": func(ctx context.Context) error {
			_, err := service.Update(ctx, owner, f.WorkspaceID, id, projects.UpdateInput{Name: "Late", Slug: "shop"})

			return err
		},
		"archive": func(ctx context.Context) error {
			_, err := service.Archive(ctx, owner, f.WorkspaceID, id)

			return err
		},
	} {
		err := rowlock.Run(t, f.Store.SQLDB(), stale, id, func() error { return operation(t.Context()) })
		if !errors.Is(err, projects.ErrConflict) {
			t.Errorf("stale %s: %v", name, err)
		}
	}
}

// Deleting locks the project before it looks at what still depends on it.
func TestProjectDeletionLocksTheProject(t *testing.T) {
	f := newEnv(t)
	created, item := create(t, f)
	f.Call(t, f.OwnerID, http.MethodPost, item+"/archive", "", http.StatusOK, "")

	id := uuid.MustParse(created.ID)
	service := projects.NewService(f.Store, workspaces.NewService(f.Store.Session()))

	// Deleting takes a key share too, so only FOR UPDATE waits this early.
	err := rowlock.Run(t, f.Store.SQLDB(), rowlock.Contention{
		Hold:    "SELECT 1 FROM projects WHERE id = $1 FOR KEY SHARE",
		Waiting: `SELECT % FROM "projects"%FOR UPDATE`,
	}, id, func() error {
		_, err := service.Delete(t.Context(), principal.User(f.OwnerID), f.WorkspaceID, id,
			projects.DeleteInput{ConfirmationSlug: created.Slug})

		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
