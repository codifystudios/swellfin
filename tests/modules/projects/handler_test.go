package projects_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/tests/apitest"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
)

const newProject = `{"name":"Shop","slug":"shop","description":"first"}`

func newEnv(t *testing.T) *apitest.Env {
	t.Helper()

	return apitest.New(t, func(api huma.API, store *database.Store, events *apitest.Events) {
		projects.RegisterRoutes(api, projects.NewService(store, workspaces.NewService(store.Session())), events)
	})
}

func collection(env *apitest.Env) string { return env.Base() + "/projects" }

func TestProjectLifecycleOverHTTP(t *testing.T) {
	f := newEnv(t)

	created := apitest.Decode[projects.Summary](t,
		f.Call(t, f.MemberID, http.MethodPost, collection(f), newProject, http.StatusCreated, ""))
	item := collection(f) + "/" + created.ID

	got := apitest.Decode[projects.Summary](t, f.Call(t, f.ViewerID, http.MethodGet, item, "", http.StatusOK, ""))
	if got.Slug != "shop" || got.WorkspaceID != f.WorkspaceID.String() {
		t.Fatalf("unexpected project: %+v", got)
	}

	change := `{"name":"Store","slug":"shop","description":""}`
	updated := apitest.Decode[projects.Summary](t,
		f.Call(t, f.MemberID, http.MethodPut, item, change, http.StatusOK, ""))
	if updated.Name != "Store" || updated.Description != "" {
		t.Fatalf("unexpected update: %+v", updated)
	}
	// Repeating it changes nothing and publishes nothing.
	f.Call(t, f.MemberID, http.MethodPut, item, change, http.StatusOK, "")

	// Only an archived project can be deleted.
	confirmed := item + "?confirmationSlug=shop"
	f.Call(t, f.OwnerID, http.MethodDelete, confirmed, "", http.StatusConflict, "project_conflict")

	f.Call(t, f.OwnerID, http.MethodPost, item+"/archive", "", http.StatusOK, "")
	f.Call(t, f.OwnerID, http.MethodPost, item+"/archive", "", http.StatusOK, "")

	archived := apitest.Decode[projects.ListResponse](t,
		f.Call(t, f.ViewerID, http.MethodGet, collection(f)+"?archived=true", "", http.StatusOK, ""))
	active := apitest.Decode[projects.ListResponse](t,
		f.Call(t, f.ViewerID, http.MethodGet, collection(f), "", http.StatusOK, ""))
	if len(archived.Projects) != 1 || len(active.Projects) != 0 {
		t.Fatalf("archived %d, active %d", len(archived.Projects), len(active.Projects))
	}

	f.Call(t, f.OwnerID, http.MethodPost, item+"/restore", "", http.StatusOK, "")
	f.Call(t, f.OwnerID, http.MethodPost, item+"/archive", "", http.StatusOK, "")

	f.Call(t, f.OwnerID, http.MethodDelete, item, "", http.StatusUnprocessableEntity, "invalid_request")
	f.Call(t, f.OwnerID, http.MethodDelete, item+"?confirmationSlug=other", "", http.StatusBadRequest, "invalid_request")
	f.Call(t, f.OwnerID, http.MethodDelete, confirmed, "", http.StatusOK, "")
	f.Call(t, f.OwnerID, http.MethodGet, item, "", http.StatusNotFound, "project_not_found")

	wantEvents := apitest.Events{
		realtime.EventProjectCreated,
		realtime.EventProjectUpdated,
		realtime.EventProjectArchived,
		realtime.EventProjectRestored,
		realtime.EventProjectArchived,
		realtime.EventProjectDeleted,
	}
	if !slices.Equal(*f.Events, wantEvents) {
		t.Fatalf("events %v, want %v", *f.Events, wantEvents)
	}

	actions := f.Audit(t)

	want := []string{
		f.MemberID.String() + " project.created",
		f.MemberID.String() + " project.updated",
		f.OwnerID.String() + " project.archived",
		f.OwnerID.String() + " project.restored",
		f.OwnerID.String() + " project.archived",
		f.OwnerID.String() + " project.deleted",
	}
	if !slices.Equal(actions, want) {
		t.Fatalf("audit %v, want %v", actions, want)
	}
}

func TestProjectAccess(t *testing.T) {
	f := newEnv(t)

	created := apitest.Decode[projects.Summary](t,
		f.Call(t, f.OwnerID, http.MethodPost, collection(f), newProject, http.StatusCreated, ""))
	item := collection(f) + "/" + created.ID
	foreignItem := strings.Replace(item, f.WorkspaceID.String(), f.ForeignWorkspaceID.String(), 1)

	update := `{"name":"Taken","slug":"taken","description":""}`

	tests := []struct {
		name   string
		user   uuid.UUID
		method string
		path   string
		body   string
		status int
		code   string
	}{
		{"anonymous list", uuid.Nil, http.MethodGet, collection(f), "", http.StatusUnauthorized, "unauthenticated"},
		{"anonymous create", uuid.Nil, http.MethodPost, collection(f), "{}", http.StatusUnauthorized, "unauthenticated"},
		{"outsider list", f.OutsiderID, http.MethodGet, collection(f), "", http.StatusForbidden, "permission_denied"},
		{"outsider get", f.OutsiderID, http.MethodGet, item, "", http.StatusForbidden, "permission_denied"},
		{"outsider update", f.OutsiderID, http.MethodPut, item, update, http.StatusForbidden, "permission_denied"},
		{"project of another workspace", f.OutsiderID, http.MethodGet, foreignItem, "", http.StatusNotFound, "project_not_found"},
		{"viewer create", f.ViewerID, http.MethodPost, collection(f), newProject, http.StatusForbidden, "permission_denied"},
		{"viewer update", f.ViewerID, http.MethodPut, item, update, http.StatusForbidden, "permission_denied"},
		{"member archive", f.MemberID, http.MethodPost, item + "/archive", "", http.StatusForbidden, "permission_denied"},
		{"member delete", f.MemberID, http.MethodDelete, item + "?confirmationSlug=shop", "", http.StatusForbidden, "permission_denied"},
		{"duplicate slug", f.OwnerID, http.MethodPost, collection(f), newProject, http.StatusConflict, "project_conflict"},
		{"invalid slug", f.OwnerID, http.MethodPost, collection(f), `{"name":"x","slug":"No Slug"}`, http.StatusBadRequest, "invalid_request"},
		{"invalid identifier", f.OwnerID, http.MethodGet, collection(f) + "/nope", "", http.StatusUnprocessableEntity, "invalid_request"},
		{"nil identifier", f.OwnerID, http.MethodGet, collection(f) + "/" + uuid.Nil.String(), "", http.StatusBadRequest, "invalid_request"},
		{"incomplete update", f.OwnerID, http.MethodPut, item, `{"name":"x"}`, http.StatusUnprocessableEntity, "invalid_request"},
		{"unknown field", f.OwnerID, http.MethodPost, collection(f), `{"name":"x","slug":"x","owner":"y"}`, http.StatusUnprocessableEntity, "invalid_request"},
		{"body too large", f.OwnerID, http.MethodPost, collection(f), `{"name":"` + strings.Repeat("x", 9000) + `","slug":"x"}`, http.StatusRequestEntityTooLarge, "request_too_large"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f.Call(t, tt.user, tt.method, tt.path, tt.body, tt.status, tt.code)
		})
	}

	if !slices.Equal(*f.Events, apitest.Events{realtime.EventProjectCreated}) {
		t.Fatalf("rejected requests published events: %v", *f.Events)
	}
}
