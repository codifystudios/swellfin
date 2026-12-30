package workspaces_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
	"github.com/codify-studios/swellfin/internal/platform/httpapi"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

func openTestDatabase(t *testing.T) *database.Store {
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

	return store
}

// createMember returns a new user who owns a new workspace.
func createMember(t *testing.T, client *ent.Client) (userID, workspaceID uuid.UUID) {
	t.Helper()

	userID, workspaceID = uuid.New(), uuid.New()

	_, err := client.User.Create().
		SetID(userID).
		SetEmail(userID.String() + "@example.com").
		SetDisplayName("Handler Test").
		SetPasswordHash("unused").
		Save(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.Workspace.Create().
		SetID(workspaceID).
		SetName("Handler Test").
		SetSlug("test-" + workspaceID.String()).
		Save(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.WorkspaceMembership.Create().
		SetUserID(userID).
		SetWorkspaceID(workspaceID).
		SetRole(model.RoleOwner).
		Save(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		ctx := context.Background()

		_, memberErr := client.WorkspaceMembership.Delete().
			Where(workspacemembership.WorkspaceIDEQ(workspaceID)).Exec(ctx)
		workspaceErr := client.Workspace.DeleteOneID(workspaceID).Exec(ctx)
		userErr := client.User.DeleteOneID(userID).Exec(ctx)

		for _, err := range []error{memberErr, workspaceErr, userErr} {
			if err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})

	return userID, workspaceID
}

func TestListWorkspacesShowsOnlyMemberships(t *testing.T) {
	store := openTestDatabase(t)
	userID, workspaceID := createMember(t, store.Client)
	createMember(t, store.Client)

	api, handler := httpapi.New(func(context.Context, httpapi.Credential) (principal.Principal, error) {
		return principal.User(userID), nil
	})
	workspaces.RegisterRoutes(api, workspaces.NewService(store.Session()))

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequestWithContext(
		t.Context(), http.MethodGet, httpapi.Prefix+"/workspaces", nil,
	))
	if response.Code != http.StatusOK {
		t.Fatalf("status %d: %s", response.Code, response.Body)
	}

	var body workspaces.ListResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}

	if len(body.Workspaces) != 1 ||
		body.Workspaces[0].ID != workspaceID.String() ||
		body.Workspaces[0].Role != "owner" {
		t.Fatalf("unexpected workspaces: %+v", body.Workspaces)
	}
}
