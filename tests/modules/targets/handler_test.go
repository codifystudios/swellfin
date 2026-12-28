package targets_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/targets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
	"github.com/codify-studios/swellfin/tests/apitest"
)

const newTarget = `{"name":"Host","slug":"host","provider":"docker"}`

func newEnv(t *testing.T) *apitest.Env {
	t.Helper()

	return apitest.New(t, func(api huma.API, client *ent.Client, events realtime.WorkspacePublisher) {
		targets.RegisterRoutes(api, targets.NewService(client, workspaces.NewService(client)), events)
	})
}

func TestTargetLifecycle(t *testing.T) {
	f := newEnv(t)
	collection := f.Base() + "/targets"

	providers := apitest.Decode[targets.ProvidersResponse](t,
		f.Call(t, f.ViewerID, http.MethodGet, f.Base()+"/target-providers", "", http.StatusOK, ""))
	if len(providers.Providers) != 2 {
		t.Fatalf("unexpected providers: %+v", providers)
	}

	created := apitest.Decode[targets.Summary](t,
		f.Call(t, f.AdminID, http.MethodPost, collection, newTarget, http.StatusCreated, ""))
	item := collection + "/" + created.ID

	got := apitest.Decode[targets.Summary](t, f.Call(t, f.ViewerID, http.MethodGet, item, "", http.StatusOK, ""))
	if got.Slug != "host" || got.Provider != targets.ProviderDocker {
		t.Fatalf("unexpected target: %+v", got)
	}

	change := `{"name":"Node","slug":"host","description":"edge"}`
	f.Call(t, f.OwnerID, http.MethodPut, item, change, http.StatusOK, "")
	f.Call(t, f.OwnerID, http.MethodPut, item, change, http.StatusOK, "")

	f.Call(t, f.OwnerID, http.MethodPost, item+"/archive", "", http.StatusOK, "")

	archived := apitest.Decode[targets.ListResponse](t,
		f.Call(t, f.ViewerID, http.MethodGet, collection+"?archived=true", "", http.StatusOK, ""))
	active := apitest.Decode[targets.ListResponse](t,
		f.Call(t, f.ViewerID, http.MethodGet, collection, "", http.StatusOK, ""))
	if len(archived.Targets) != 1 || len(active.Targets) != 0 {
		t.Fatalf("archived %d, active %d", len(archived.Targets), len(active.Targets))
	}

	f.Call(t, f.OwnerID, http.MethodPost, item+"/restore", "", http.StatusOK, "")

	wantEvents := apitest.Events{
		realtime.EventTargetCreated,
		realtime.EventTargetUpdated,
		realtime.EventTargetArchived,
		realtime.EventTargetRestored,
	}
	if !slices.Equal(*f.Events, wantEvents) {
		t.Fatalf("events %v, want %v", *f.Events, wantEvents)
	}

	wantAudit := []string{
		f.AdminID.String() + " target.created",
		f.OwnerID.String() + " target.updated",
		f.OwnerID.String() + " target.archived",
		f.OwnerID.String() + " target.restored",
	}
	if got := f.Audit(t); !slices.Equal(got, wantAudit) {
		t.Fatalf("audit %v, want %v", got, wantAudit)
	}
}

func TestTargetAccess(t *testing.T) {
	f := newEnv(t)
	collection := f.Base() + "/targets"

	created := apitest.Decode[targets.Summary](t,
		f.Call(t, f.OwnerID, http.MethodPost, collection, newTarget, http.StatusCreated, ""))
	item := collection + "/" + created.ID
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
		{"anonymous list", uuid.Nil, http.MethodGet, collection, "", http.StatusUnauthorized, "unauthenticated"},
		{"outsider list", f.OutsiderID, http.MethodGet, collection, "", http.StatusForbidden, "permission_denied"},
		{"outsider providers", f.OutsiderID, http.MethodGet, f.Base() + "/target-providers", "", http.StatusForbidden, "permission_denied"},
		{"outsider get", f.OutsiderID, http.MethodGet, item, "", http.StatusForbidden, "permission_denied"},
		{"target of another workspace", f.OutsiderID, http.MethodGet, foreignItem, "", http.StatusNotFound, "target_not_found"},
		{"member create", f.MemberID, http.MethodPost, collection, newTarget, http.StatusForbidden, "permission_denied"},
		{"member update", f.MemberID, http.MethodPut, item, update, http.StatusForbidden, "permission_denied"},
		{"viewer archive", f.ViewerID, http.MethodPost, item + "/archive", "", http.StatusForbidden, "permission_denied"},
		{"duplicate slug", f.OwnerID, http.MethodPost, collection, newTarget, http.StatusConflict, "target_conflict"},
		{"unknown provider", f.OwnerID, http.MethodPost, collection, `{"name":"x","slug":"x","provider":"k8s"}`, http.StatusBadRequest, "invalid_request"},
		{"provider is immutable", f.OwnerID, http.MethodPut, item, `{"name":"x","slug":"x","description":"","provider":"podman"}`, http.StatusUnprocessableEntity, "invalid_request"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f.Call(t, tt.user, tt.method, tt.path, tt.body, tt.status, tt.code)
		})
	}

	if !slices.Equal(*f.Events, apitest.Events{realtime.EventTargetCreated}) {
		t.Fatalf("rejected requests published events: %v", *f.Events)
	}
}
