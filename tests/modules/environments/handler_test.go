package environments_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/environments"
	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/targets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
	"github.com/codify-studios/swellfin/tests/apitest"
)

const newEnvironment = `{"name":"Prod","slug":"prod"}`

type fixture struct {
	*apitest.Env
	projectID, targetID, foreignTargetID string
}

func newFixture(t *testing.T) fixture {
	t.Helper()

	env := apitest.New(t, func(api huma.API, store *database.Store, events *apitest.Events) {
		members := workspaces.NewService(store.Session())
		environments.RegisterRoutes(api, environments.NewService(store, members), events)
		projects.RegisterRoutes(api, projects.NewService(store, members), events)
		targets.RegisterRoutes(api, targets.NewService(store, members), events)
	})

	create := func(user uuid.UUID, path, body string) string {
		data := env.Call(t, user, http.MethodPost, path, body, http.StatusCreated, "")

		return apitest.Decode[struct{ ID string }](t, data).ID
	}
	foreign := "/api/v1/workspaces/" + env.ForeignWorkspaceID.String()
	target := `{"name":"Host","slug":"host","provider":"docker"}`

	f := fixture{
		Env:             env,
		projectID:       create(env.OwnerID, env.Base()+"/projects", `{"name":"Shop","slug":"shop"}`),
		targetID:        create(env.OwnerID, env.Base()+"/targets", target),
		foreignTargetID: create(env.OutsiderID, foreign+"/targets", target),
	}
	// Only the environment operations are under test from here on.
	*env.Events = nil

	return f
}

func (f fixture) collection() string {
	return f.Base() + "/projects/" + f.projectID + "/environments"
}

// environmentAudit skips the events of the setup.
func (f fixture) environmentAudit(t *testing.T) []string {
	t.Helper()

	return slices.DeleteFunc(f.Audit(t), func(entry string) bool {
		return !strings.Contains(entry, " environment.")
	})
}

func TestEnvironmentLifecycleOverHTTP(t *testing.T) {
	f := newFixture(t)

	created := apitest.Decode[environments.Summary](t,
		f.Call(t, f.MemberID, http.MethodPost, f.collection(), newEnvironment, http.StatusCreated, ""))
	item := f.collection() + "/" + created.ID

	got := apitest.Decode[environments.Summary](t,
		f.Call(t, f.ViewerID, http.MethodGet, item, "", http.StatusOK, ""))
	if got.Slug != "prod" || got.ProjectID != f.projectID || got.DeploymentTargetID != nil {
		t.Fatalf("unexpected environment: %+v", got)
	}

	change := `{"name":"Production","slug":"prod","description":""}`
	f.Call(t, f.MemberID, http.MethodPut, item, change, http.StatusOK, "")
	f.Call(t, f.MemberID, http.MethodPut, item, change, http.StatusOK, "")

	binding := `{"targetId":"` + f.targetID + `"}`
	bound := apitest.Decode[environments.Summary](t,
		f.Call(t, f.AdminID, http.MethodPut, item+"/target", binding, http.StatusOK, ""))
	if bound.DeploymentTargetID == nil || *bound.DeploymentTargetID != f.targetID {
		t.Fatalf("not bound: %+v", bound)
	}
	f.Call(t, f.AdminID, http.MethodPut, item+"/target", binding, http.StatusOK, "")
	f.Call(t, f.AdminID, http.MethodDelete, item+"/target", "", http.StatusOK, "")

	f.Call(t, f.OwnerID, http.MethodPost, item+"/archive", "", http.StatusOK, "")
	archived := apitest.Decode[environments.ListResponse](t,
		f.Call(t, f.ViewerID, http.MethodGet, f.collection()+"?archived=true", "", http.StatusOK, ""))
	active := apitest.Decode[environments.ListResponse](t,
		f.Call(t, f.ViewerID, http.MethodGet, f.collection(), "", http.StatusOK, ""))
	if len(archived.Environments) != 1 || len(active.Environments) != 0 {
		t.Fatalf("archived %d, active %d", len(archived.Environments), len(active.Environments))
	}
	f.Call(t, f.OwnerID, http.MethodPost, item+"/restore", "", http.StatusOK, "")
	f.Call(t, f.OwnerID, http.MethodPost, item+"/archive", "", http.StatusOK, "")
	f.Call(t, f.OwnerID, http.MethodDelete, item+"?confirmationSlug=prod", "", http.StatusOK, "")
	f.Call(t, f.OwnerID, http.MethodGet, item, "", http.StatusNotFound, "environment_not_found")

	wantEvents := apitest.Events{
		realtime.EventEnvironmentCreated,
		realtime.EventEnvironmentUpdated,
		realtime.EventEnvironmentTargetBound,
		realtime.EventEnvironmentTargetUnbound,
		realtime.EventEnvironmentArchived,
		realtime.EventEnvironmentRestored,
		realtime.EventEnvironmentArchived,
		realtime.EventEnvironmentDeleted,
	}
	if !slices.Equal(*f.Events, wantEvents) {
		t.Fatalf("events %v, want %v", *f.Events, wantEvents)
	}

	member, admin, owner := f.MemberID.String(), f.AdminID.String(), f.OwnerID.String()
	wantAudit := []string{
		member + " environment.created",
		member + " environment.updated",
		admin + " environment.target.bound",
		admin + " environment.target.unbound",
		owner + " environment.archived",
		owner + " environment.restored",
		owner + " environment.archived",
		owner + " environment.deleted",
	}
	if got := f.environmentAudit(t); !slices.Equal(got, wantAudit) {
		t.Fatalf("audit %v, want %v", got, wantAudit)
	}
}

func TestEnvironmentAccess(t *testing.T) {
	f := newFixture(t)

	created := apitest.Decode[environments.Summary](t,
		f.Call(t, f.OwnerID, http.MethodPost, f.collection(), newEnvironment, http.StatusCreated, ""))
	item := f.collection() + "/" + created.ID
	foreignItem := strings.Replace(item, f.WorkspaceID.String(), f.ForeignWorkspaceID.String(), 1)
	update := `{"name":"Taken","slug":"taken","description":""}`
	binding := `{"targetId":"` + f.targetID + `"}`
	foreignBinding := `{"targetId":"` + f.foreignTargetID + `"}`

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
		{"outsider list", f.OutsiderID, http.MethodGet, f.collection(), "", http.StatusForbidden, "permission_denied"},
		{"outsider get", f.OutsiderID, http.MethodGet, item, "", http.StatusForbidden, "permission_denied"},
		{"through a foreign workspace", f.OutsiderID, http.MethodGet, foreignItem, "", http.StatusNotFound, "environment_not_found"},
		{"viewer create", f.ViewerID, http.MethodPost, f.collection(), newEnvironment, http.StatusForbidden, "permission_denied"},
		{"viewer update", f.ViewerID, http.MethodPut, item, update, http.StatusForbidden, "permission_denied"},
		{"member archive", f.MemberID, http.MethodPost, item + "/archive", "", http.StatusForbidden, "permission_denied"},
		{"member bind", f.MemberID, http.MethodPut, item + "/target", binding, http.StatusForbidden, "permission_denied"},
		{"member unbind", f.MemberID, http.MethodDelete, item + "/target", "", http.StatusForbidden, "permission_denied"},
		{"foreign target", f.OwnerID, http.MethodPut, item + "/target", foreignBinding, http.StatusNotFound, "environment_not_found"},
		{"duplicate slug", f.OwnerID, http.MethodPost, f.collection(), newEnvironment, http.StatusConflict, "environment_conflict"},
		{"delete while active", f.OwnerID, http.MethodDelete, item + "?confirmationSlug=prod", "", http.StatusConflict, "environment_conflict"},
		{"incomplete update", f.OwnerID, http.MethodPut, item, `{"name":"x"}`, http.StatusUnprocessableEntity, "invalid_request"},
		{"binding without target", f.OwnerID, http.MethodPut, item + "/target", `{}`, http.StatusUnprocessableEntity, "invalid_request"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f.Call(t, tt.user, tt.method, tt.path, tt.body, tt.status, tt.code)
		})
	}

	if !slices.Equal(*f.Events, apitest.Events{realtime.EventEnvironmentCreated}) {
		t.Fatalf("rejected requests published events: %v", *f.Events)
	}
}
