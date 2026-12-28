package projects_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/auditevent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/project"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
	"github.com/codify-studios/swellfin/internal/platform/httpapi"
	"github.com/codify-studios/swellfin/internal/platform/realtime"
)

// eventRecorder stands in for Centrifuge.
type eventRecorder []realtime.WorkspaceEventType

func (r *eventRecorder) PublishWorkspaceEvent(_ uuid.UUID, event realtime.WorkspaceEventType) error {
	*r = append(*r, event)

	return nil
}

type fixture struct {
	client  *ent.Client
	handler http.Handler
	events  *eventRecorder

	workspaceID, foreignWorkspaceID         uuid.UUID
	ownerID, memberID, viewerID, outsiderID uuid.UUID
}

func newFixture(t *testing.T) fixture {
	t.Helper()

	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsed, err := url.Parse(databaseURL)
	if err != nil || parsed.Path != "/swellfin_test" {
		t.Fatal("handler tests require swellfin_test database")
	}

	store, err := database.Open(t.Context(), databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	f := fixture{client: store.Client, events: &eventRecorder{}}
	f.ownerID = f.createUser(t)
	f.memberID = f.createUser(t)
	f.viewerID = f.createUser(t)
	f.outsiderID = f.createUser(t)

	f.workspaceID = f.createWorkspace(t, map[uuid.UUID]workspacemembership.Role{
		f.ownerID:  workspacemembership.RoleOwner,
		f.memberID: workspacemembership.RoleMember,
		f.viewerID: workspacemembership.RoleViewer,
	})
	f.foreignWorkspaceID = f.createWorkspace(t, map[uuid.UUID]workspacemembership.Role{
		f.outsiderID: workspacemembership.RoleOwner,
	})

	// The session token of a request is the ID of the user.
	api, handler := httpapi.New(func(_ context.Context, token string) (uuid.UUID, error) {
		id, err := uuid.Parse(token)
		if err != nil {
			return uuid.Nil, httpapi.ErrUnauthenticated
		}

		return id, nil
	})
	service := projects.NewService(store.Client, workspaces.NewService(store.Client))
	projects.RegisterRoutes(api, service, f.events)
	f.handler = handler

	return f
}

func (f fixture) createUser(t *testing.T) uuid.UUID {
	t.Helper()

	id := uuid.New()

	_, err := f.client.User.Create().
		SetID(id).
		SetEmail(id.String() + "@example.com").
		SetDisplayName("Handler Test").
		SetPasswordHash("unused").
		Save(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := f.client.User.DeleteOneID(id).Exec(context.Background()); err != nil {
			t.Errorf("cleanup user: %v", err)
		}
	})

	return id
}

func (f fixture) createWorkspace(t *testing.T, members map[uuid.UUID]workspacemembership.Role) uuid.UUID {
	t.Helper()

	id := uuid.New()

	_, err := f.client.Workspace.Create().
		SetID(id).
		SetName("Handler Test").
		SetSlug("test-" + id.String()).
		Save(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		ctx := context.Background()

		_, auditErr := f.client.AuditEvent.Delete().Where(auditevent.WorkspaceIDEQ(id)).Exec(ctx)
		_, projectErr := f.client.Project.Delete().Where(project.WorkspaceIDEQ(id)).Exec(ctx)
		_, memberErr := f.client.WorkspaceMembership.Delete().
			Where(workspacemembership.WorkspaceIDEQ(id)).Exec(ctx)
		workspaceErr := f.client.Workspace.DeleteOneID(id).Exec(ctx)

		for _, err := range []error{auditErr, projectErr, memberErr, workspaceErr} {
			if err != nil {
				t.Errorf("cleanup workspace: %v", err)
			}
		}
	})

	for userID, role := range members {
		_, err := f.client.WorkspaceMembership.Create().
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

func (f fixture) collection() string {
	return httpapi.Prefix + "/workspaces/" + f.workspaceID.String() + "/projects"
}

// call performs a request as the user and checks status and problem code.
func (f fixture) call(t *testing.T, user uuid.UUID, method, path, body string, status int, code string) []byte {
	t.Helper()

	request := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if user != uuid.Nil {
		request.AddCookie(&http.Cookie{Name: "swellfin_session", Value: user.String()})
	}

	response := httptest.NewRecorder()
	f.handler.ServeHTTP(response, request)

	if response.Code != status {
		t.Fatalf("%s %s: status %d, want %d: %s", method, path, response.Code, status, response.Body)
	}

	if code != "" {
		var problem httpapi.Problem
		if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
			t.Fatal(err)
		}
		if problem.Code != code {
			t.Fatalf("%s %s: code %q, want %q", method, path, problem.Code, code)
		}
	}

	return response.Body.Bytes()
}

func decode[T any](t *testing.T, data []byte) T {
	t.Helper()

	var value T
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}

	return value
}
