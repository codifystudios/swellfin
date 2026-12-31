package workspaces_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/rollback"
)

func TestWorkspaceService(t *testing.T) {
	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		30*time.Second,
	)
	t.Cleanup(cancel)

	store, err := database.Open(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	session := rollback.Session(ctx, t, store)
	client := session.ORM
	service := workspaces.NewService(session)

	suffix := uuid.NewString()

	hash, err := security.HashPassword("integration-test-password")
	if err != nil {
		t.Fatal(err)
	}

	createUser := func(name string) *model.User {
		t.Helper()

		user, err := dbq.Create(ctx, client, &model.User{
			Email:        name + "-" + suffix + "@example.com",
			DisplayName:  name,
			PasswordHash: hash,
			ID:           uuid.New(),
			IsActive:     true,
		})
		if err != nil {
			t.Fatal(err)
		}

		return user
	}

	createWorkspace := func(name string) *model.Workspace {
		t.Helper()

		workspace, err := dbq.Create(ctx, client, &model.Workspace{
			Name: name,
			Slug: name + "-" + suffix,
			ID:   uuid.New(),
		})
		if err != nil {
			t.Fatal(err)
		}

		return workspace
	}

	createMembership := func(
		userID uuid.UUID,
		workspaceID uuid.UUID,
		role model.Role,
	) {
		t.Helper()

		_, err := dbq.Create(ctx, client, &model.WorkspaceMembership{
			UserID:      userID,
			WorkspaceID: workspaceID,
			Role:        role,
			ID:          uuid.New(),
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	alice := createUser("alice")
	bob := createUser("bob")
	charlie := createUser("charlie")

	alpha := createWorkspace("alpha")
	beta := createWorkspace("beta")
	private := createWorkspace("private")

	createMembership(
		alice.ID,
		beta.ID,
		model.RoleMember,
	)

	createMembership(
		alice.ID,
		alpha.ID,
		model.RoleOwner,
	)

	createMembership(
		bob.ID,
		private.ID,
		model.RoleOwner,
	)

	t.Run("returns only assigned workspaces", func(t *testing.T) {
		result, err := service.List(ctx, principal.User(alice.ID))
		if err != nil {
			t.Fatal(err)
		}

		expected := []workspaces.Summary{
			{
				ID:   alpha.ID.String(),
				Name: alpha.Name,
				Slug: alpha.Slug,
				Role: "owner",
			},
			{
				ID:   beta.ID.String(),
				Name: beta.Name,
				Slug: beta.Slug,
				Role: "member",
			},
		}

		if !slices.Equal(result, expected) {
			t.Errorf("expected %+v, got %+v", expected, result)
		}
	})

	t.Run("isolates other users", func(t *testing.T) {
		result, err := service.List(ctx, principal.User(bob.ID))
		if err != nil {
			t.Fatal(err)
		}

		expected := []workspaces.Summary{
			{
				ID:   private.ID.String(),
				Name: private.Name,
				Slug: private.Slug,
				Role: "owner",
			},
		}

		if !slices.Equal(result, expected) {
			t.Errorf("expected %+v, got %+v", expected, result)
		}
	})

	t.Run("returns empty list without memberships", func(t *testing.T) {
		result, err := service.List(ctx, principal.User(charlie.ID))
		if err != nil {
			t.Fatal(err)
		}

		if result == nil || len(result) != 0 {
			t.Errorf("expected empty list, got %+v", result)
		}
	})

	t.Run("enforces workspace roles", func(t *testing.T) {
		tests := []struct {
			name        string
			userID      uuid.UUID
			workspaceID uuid.UUID
			allowed     bool
		}{
			{
				name:        "owner is allowed",
				userID:      alice.ID,
				workspaceID: alpha.ID,
				allowed:     true,
			},
			{
				name:        "member is denied",
				userID:      alice.ID,
				workspaceID: beta.ID,
			},
			{
				name:        "other workspace is denied",
				userID:      bob.ID,
				workspaceID: alpha.ID,
			},
			{
				name:        "missing membership is denied",
				userID:      charlie.ID,
				workspaceID: alpha.ID,
			},
			{
				name:        "empty user ID is denied",
				userID:      uuid.Nil,
				workspaceID: alpha.ID,
			},
			{
				name:        "empty workspace ID is denied",
				userID:      alice.ID,
				workspaceID: uuid.Nil,
			},
		}

		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				err := service.RequireRole(
					ctx,
					principal.User(test.userID),
					test.workspaceID,
					model.RoleOwner,
					model.RoleAdmin,
				)

				if test.allowed {
					if err != nil {
						t.Fatalf("expected access, got %v", err)
					}
					return
				}

				if !errors.Is(err, workspaces.ErrAccessDenied) {
					t.Fatalf("expected access denied, got %v", err)
				}
			})
		}
	})

	t.Run("denies access without allowed roles", func(t *testing.T) {
		err := service.RequireRole(
			ctx,
			principal.User(alice.ID),
			alpha.ID,
		)

		if !errors.Is(err, workspaces.ErrAccessDenied) {
			t.Fatalf("expected access denied, got %v", err)
		}
	})
}
