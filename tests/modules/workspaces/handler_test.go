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
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/httpapi"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/tests/dbq"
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
func createMember(t *testing.T, client *gorm.DB) (userID, workspaceID uuid.UUID) {
	t.Helper()

	userID, workspaceID = uuid.New(), uuid.New()

	_, err := dbq.Create(t.Context(), client, &model.User{
		ID:           userID,
		Email:        userID.String() + "@example.com",
		DisplayName:  "Handler Test",
		PasswordHash: "unused",
		IsActive:     true,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = dbq.Create(t.Context(), client, &model.Workspace{
		ID:   workspaceID,
		Name: "Handler Test",
		Slug: "test-" + workspaceID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = dbq.Create(t.Context(), client, &model.WorkspaceMembership{
		UserID:      userID,
		WorkspaceID: workspaceID,
		Role:        model.RoleOwner,
		ID:          uuid.New(),
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		ctx := context.Background()

		_, memberErr := dbq.Delete[model.WorkspaceMembership](client.WithContext(ctx).Where("workspace_id = ?", workspaceID))
		workspaceErr := dbq.DeleteByID[model.Workspace](ctx, client, workspaceID)
		userErr := dbq.DeleteByID[model.User](ctx, client, userID)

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
	userID, workspaceID := createMember(t, store.Session().ORM)
	createMember(t, store.Session().ORM)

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
