package projects_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
)

const newProject = `{"name":"Shop","slug":"shop","description":"first"}`

func TestProjectLifecycle(t *testing.T) {
	f := newFixture(t)

	created := decode[projects.Summary](t,
		f.call(t, f.memberID, http.MethodPost, f.collection(), newProject, http.StatusCreated, ""))
	item := f.collection() + "/" + created.ID

	got := decode[projects.Summary](t, f.call(t, f.viewerID, http.MethodGet, item, "", http.StatusOK, ""))
	if got.Slug != "shop" || got.WorkspaceID != f.workspaceID.String() {
		t.Fatalf("unexpected project: %+v", got)
	}

	change := `{"name":"Store","slug":"shop","description":""}`
	updated := decode[projects.Summary](t,
		f.call(t, f.memberID, http.MethodPut, item, change, http.StatusOK, ""))
	if updated.Name != "Store" || updated.Description != "" {
		t.Fatalf("unexpected update: %+v", updated)
	}
	// Repeating it changes nothing and publishes nothing.
	f.call(t, f.memberID, http.MethodPut, item, change, http.StatusOK, "")

	// Only an archived project can be deleted.
	confirmed := item + "?confirmationSlug=shop"
	f.call(t, f.ownerID, http.MethodDelete, confirmed, "", http.StatusConflict, "project_conflict")

	f.call(t, f.ownerID, http.MethodPost, item+"/archive", "", http.StatusOK, "")
	f.call(t, f.ownerID, http.MethodPost, item+"/archive", "", http.StatusOK, "")

	archived := decode[projects.ListResponse](t,
		f.call(t, f.viewerID, http.MethodGet, f.collection()+"?archived=true", "", http.StatusOK, ""))
	active := decode[projects.ListResponse](t,
		f.call(t, f.viewerID, http.MethodGet, f.collection(), "", http.StatusOK, ""))
	if len(archived.Projects) != 1 || len(active.Projects) != 0 {
		t.Fatalf("archived %d, active %d", len(archived.Projects), len(active.Projects))
	}

	f.call(t, f.ownerID, http.MethodPost, item+"/restore", "", http.StatusOK, "")
	f.call(t, f.ownerID, http.MethodPost, item+"/archive", "", http.StatusOK, "")

	f.call(t, f.ownerID, http.MethodDelete, item, "", http.StatusUnprocessableEntity, "invalid_request")
	f.call(t, f.ownerID, http.MethodDelete, item+"?confirmationSlug=other", "", http.StatusBadRequest, "invalid_request")
	f.call(t, f.ownerID, http.MethodDelete, confirmed, "", http.StatusOK, "")
	f.call(t, f.ownerID, http.MethodGet, item, "", http.StatusNotFound, "project_not_found")

	wantEvents := eventRecorder{
		realtime.EventProjectCreated,
		realtime.EventProjectUpdated,
		realtime.EventProjectArchived,
		realtime.EventProjectRestored,
		realtime.EventProjectArchived,
		realtime.EventProjectDeleted,
	}
	if !slices.Equal(*f.events, wantEvents) {
		t.Fatalf("events %v, want %v", *f.events, wantEvents)
	}

	records, err := f.client.AuditEvent.Query().
		Where(auditevent.WorkspaceIDEQ(f.workspaceID)).
		Order(auditevent.ByCreatedAt()).
		All(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	actions := make([]string, len(records))
	for i, record := range records {
		actions[i] = actorAction(record)
	}

	want := []string{
		f.memberID.String() + " project.created",
		f.memberID.String() + " project.updated",
		f.ownerID.String() + " project.archived",
		f.ownerID.String() + " project.restored",
		f.ownerID.String() + " project.archived",
		f.ownerID.String() + " project.deleted",
	}
	if !slices.Equal(actions, want) {
		t.Fatalf("audit %v, want %v", actions, want)
	}
}

func actorAction(record *ent.AuditEvent) string {
	actor := ""
	if record.ActorID != nil {
		actor = record.ActorID.String()
	}

	return actor + " " + record.Action
}

func TestProjectAccess(t *testing.T) {
	f := newFixture(t)

	created := decode[projects.Summary](t,
		f.call(t, f.ownerID, http.MethodPost, f.collection(), newProject, http.StatusCreated, ""))
	item := f.collection() + "/" + created.ID
	foreignItem := strings.Replace(item, f.workspaceID.String(), f.foreignWorkspaceID.String(), 1)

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
		{"anonymous list", uuid.Nil, http.MethodGet, f.collection(), "", http.StatusUnauthorized, "unauthenticated"},
		{"anonymous create", uuid.Nil, http.MethodPost, f.collection(), "{}", http.StatusUnauthorized, "unauthenticated"},
		{"outsider list", f.outsiderID, http.MethodGet, f.collection(), "", http.StatusForbidden, "permission_denied"},
		{"outsider get", f.outsiderID, http.MethodGet, item, "", http.StatusForbidden, "permission_denied"},
		{"outsider update", f.outsiderID, http.MethodPut, item, update, http.StatusForbidden, "permission_denied"},
		{"project of another workspace", f.outsiderID, http.MethodGet, foreignItem, "", http.StatusNotFound, "project_not_found"},
		{"viewer create", f.viewerID, http.MethodPost, f.collection(), newProject, http.StatusForbidden, "permission_denied"},
		{"viewer update", f.viewerID, http.MethodPut, item, update, http.StatusForbidden, "permission_denied"},
		{"member archive", f.memberID, http.MethodPost, item + "/archive", "", http.StatusForbidden, "permission_denied"},
		{"member delete", f.memberID, http.MethodDelete, item + "?confirmationSlug=shop", "", http.StatusForbidden, "permission_denied"},
		{"duplicate slug", f.ownerID, http.MethodPost, f.collection(), newProject, http.StatusConflict, "project_conflict"},
		{"invalid slug", f.ownerID, http.MethodPost, f.collection(), `{"name":"x","slug":"No Slug"}`, http.StatusBadRequest, "invalid_request"},
		{"invalid identifier", f.ownerID, http.MethodGet, f.collection() + "/nope", "", http.StatusUnprocessableEntity, "invalid_request"},
		{"nil identifier", f.ownerID, http.MethodGet, f.collection() + "/" + uuid.Nil.String(), "", http.StatusBadRequest, "invalid_request"},
		{"incomplete update", f.ownerID, http.MethodPut, item, `{"name":"x"}`, http.StatusUnprocessableEntity, "invalid_request"},
		{"unknown field", f.ownerID, http.MethodPost, f.collection(), `{"name":"x","slug":"x","owner":"y"}`, http.StatusUnprocessableEntity, "invalid_request"},
		{"body too large", f.ownerID, http.MethodPost, f.collection(), `{"name":"` + strings.Repeat("x", 9000) + `","slug":"x"}`, http.StatusRequestEntityTooLarge, "request_too_large"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f.call(t, tt.user, tt.method, tt.path, tt.body, tt.status, tt.code)
		})
	}

	if !slices.Equal(*f.events, eventRecorder{realtime.EventProjectCreated}) {
		t.Fatalf("rejected requests published events: %v", *f.events)
	}
}
