package projects_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/tests/dbq"
	"github.com/codify-studios/swellfin/tests/faultdb"
)

func TestProjectService(t *testing.T) {
	databaseURL := os.Getenv("SWELLFIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("SWELLFIN_TEST_DATABASE_URL is not set")
	}

	parsedURL, err := url.Parse(databaseURL)
	if err != nil || parsedURL.Path != "/swellfin_test" {
		t.Fatal("project tests require swellfin_test database")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		30*time.Second,
	)
	defer cancel()

	store, faults := faultdb.Open(ctx, t, databaseURL)
	defer store.Close()

	hash, err := security.HashPassword(
		"integration-test-password",
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("returns empty project list", func(t *testing.T) {
		fixture := newProjectFixture(
			t,
			ctx,
			store,
			hash,
		)

		result, err := fixture.service.List(
			ctx,
			asUser(fixture.ownerID),
			fixture.workspaceID,
		)
		if err != nil {
			t.Fatal(err)
		}

		if result == nil || len(result) != 0 {
			t.Errorf("expected empty list, got %+v", result)
		}
	})

	t.Run("creates projects for authorized roles", func(t *testing.T) {
		fixture := newProjectFixture(
			t,
			ctx,
			store,
			hash,
		)

		tests := []struct {
			name   string
			userID uuid.UUID
		}{
			{
				name:   "owner",
				userID: fixture.ownerID,
			},
			{
				name:   "admin",
				userID: fixture.adminID,
			},
			{
				name:   "member",
				userID: fixture.memberID,
			},
		}

		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				result, err := fixture.service.Create(
					ctx,
					asUser(test.userID),
					fixture.workspaceID,
					projects.CreateInput{
						Name:        test.name,
						Slug:        test.name,
						Description: "Integration test project",
					},
				)
				if err != nil {
					t.Fatal(err)
				}

				if result.ID == "" ||
					result.WorkspaceID != fixture.workspaceID.String() ||
					result.Name != test.name ||
					result.Slug != test.name ||
					result.Description != "Integration test project" ||
					result.CreatedAt.IsZero() ||
					result.UpdatedAt.IsZero() {
					t.Errorf("unexpected project: %+v", result)
				}
			})
		}

		readers := []struct {
			name   string
			userID uuid.UUID
		}{
			{"owner", fixture.ownerID},
			{"admin", fixture.adminID},
			{"member", fixture.memberID},
			{"viewer", fixture.viewerID},
		}

		for _, reader := range readers {
			t.Run("list_"+reader.name, func(t *testing.T) {
				result, err := fixture.service.List(
					ctx,
					asUser(reader.userID),
					fixture.workspaceID,
				)
				if err != nil {
					t.Fatal(err)
				}

				slugs := make([]string, 0, len(result))

				for _, item := range result {
					slugs = append(slugs, item.Slug)
				}

				expected := []string{
					"admin",
					"member",
					"owner",
				}

				if !slices.Equal(slugs, expected) {
					t.Errorf(
						"expected %v, got %v",
						expected,
						slugs,
					)
				}
			})
		}
	})

	t.Run("denies unauthorized creation", func(t *testing.T) {
		fixture := newProjectFixture(
			t,
			ctx,
			store,
			hash,
		)

		users := []struct {
			name   string
			userID uuid.UUID
		}{
			{"viewer", fixture.viewerID},
			{"outsider", fixture.outsiderID},
		}

		for _, user := range users {
			t.Run(user.name, func(t *testing.T) {
				_, err := fixture.service.Create(
					ctx,
					asUser(user.userID),
					fixture.workspaceID,
					projects.CreateInput{
						Name: "Unauthorized",
						Slug: "unauthorized",
					},
				)

				if !errors.Is(err, workspaces.ErrAccessDenied) {
					t.Fatalf(
						"expected access denied, got %v",
						err,
					)
				}
			})
		}

		result, err := fixture.service.List(
			ctx,
			asUser(fixture.ownerID),
			fixture.workspaceID,
		)
		if err != nil {
			t.Fatal(err)
		}

		if len(result) != 0 {
			t.Error("unauthorized project was created")
		}

		count, err := dbq.Count[model.AuditEvent](store.Session().ORM.WithContext(ctx).Where("workspace_id = ?", fixture.workspaceID))
		if err != nil {
			t.Fatal(err)
		}

		if count != 0 {
			t.Error("unexpected audit event for unauthorized creation")
		}
	})

	t.Run("isolates workspaces", func(t *testing.T) {
		fixture := newProjectFixture(
			t,
			ctx,
			store,
			hash,
		)

		_, err := fixture.service.Create(
			ctx,
			asUser(fixture.ownerID),
			fixture.workspaceID,
			projects.CreateInput{
				Name: "Primary Backend",
				Slug: "backend",
			},
		)
		if err != nil {
			t.Fatal(err)
		}

		_, err = fixture.service.Create(
			ctx,
			asUser(fixture.outsiderID),
			fixture.otherWorkspaceID,
			projects.CreateInput{
				Name: "Secondary Backend",
				Slug: "backend",
			},
		)
		if err != nil {
			t.Fatal(err)
		}

		result, err := fixture.service.List(
			ctx,
			asUser(fixture.ownerID),
			fixture.workspaceID,
		)
		if err != nil {
			t.Fatal(err)
		}

		if len(result) != 1 ||
			result[0].Name != "Primary Backend" {
			t.Errorf("unexpected projects: %+v", result)
		}

		result, err = fixture.service.List(
			ctx,
			asUser(fixture.outsiderID),
			fixture.otherWorkspaceID,
		)
		if err != nil {
			t.Fatal(err)
		}

		if len(result) != 1 ||
			result[0].Name != "Secondary Backend" {
			t.Errorf("unexpected projects: %+v", result)
		}

		_, err = fixture.service.List(
			ctx,
			asUser(fixture.outsiderID),
			fixture.workspaceID,
		)

		if !errors.Is(err, workspaces.ErrAccessDenied) {
			t.Fatalf("expected access denied, got %v", err)
		}
	})

	t.Run("rejects duplicate slug in workspace", func(t *testing.T) {
		fixture := newProjectFixture(
			t,
			ctx,
			store,
			hash,
		)

		input := projects.CreateInput{
			Name: "Backend",
			Slug: "backend",
		}

		_, err := fixture.service.Create(
			ctx,
			asUser(fixture.ownerID),
			fixture.workspaceID,
			input,
		)
		if err != nil {
			t.Fatal(err)
		}

		_, err = fixture.service.Create(
			ctx,
			asUser(fixture.ownerID),
			fixture.workspaceID,
			input,
		)

		if !errors.Is(err, projects.ErrConflict) {
			t.Fatalf("expected conflict, got %v", err)
		}

		count, err := dbq.Count[model.AuditEvent](store.Session().ORM.WithContext(ctx).Where("workspace_id = ?", fixture.workspaceID))
		if err != nil {
			t.Fatal(err)
		}

		if count != 1 {
			t.Errorf("expected one audit event, got %d", count)
		}
	})

	t.Run("rejects invalid project input", func(t *testing.T) {
		fixture := newProjectFixture(
			t,
			ctx,
			store,
			hash,
		)

		_, err := fixture.service.Create(
			ctx,
			asUser(fixture.ownerID),
			fixture.workspaceID,
			projects.CreateInput{
				Name: "Backend",
				Slug: "invalid slug",
			},
		)

		if !errors.Is(err, projects.ErrInvalidInput) {
			t.Fatalf("expected invalid input, got %v", err)
		}

		result, err := fixture.service.List(
			ctx,
			asUser(fixture.ownerID),
			fixture.workspaceID,
		)
		if err != nil {
			t.Fatal(err)
		}

		if len(result) != 0 {
			t.Error("invalid project was persisted")
		}
	})

	t.Run("records project creation audit event", func(t *testing.T) {
		fixture := newProjectFixture(
			t,
			ctx,
			store,
			hash,
		)

		result, err := fixture.service.Create(
			ctx,
			asUser(fixture.ownerID),
			fixture.workspaceID,
			projects.CreateInput{
				Name: "Audited Project",
				Slug: "audited-project",
			},
		)
		if err != nil {
			t.Fatal(err)
		}

		projectID, err := uuid.Parse(result.ID)
		if err != nil {
			t.Fatal(err)
		}

		event, err := dbq.Only[model.AuditEvent](store.Session().ORM.WithContext(ctx).Where("resource_id = ?", projectID))
		if err != nil {
			t.Fatal(err)
		}

		if event.Action != string(audit.ActionProjectCreated) ||
			event.ResourceType != string(audit.ResourceProject) ||
			event.ActorType != model.ActorTypeUser ||
			event.ActorID == nil ||
			*event.ActorID != fixture.ownerID ||
			event.WorkspaceID == nil ||
			*event.WorkspaceID != fixture.workspaceID ||
			event.ResourceID == nil ||
			*event.ResourceID != projectID ||
			event.Outcome != model.OutcomeSuccess ||
			event.CreatedAt.IsZero() {
			t.Errorf("unexpected audit event: %+v", event)
		}
	})

	t.Run("rolls back project when audit fails", func(t *testing.T) {
		fixture := newProjectFixture(
			t,
			ctx,
			store,
			hash,
		)

		expectedErr := errors.New("audit persistence failed")

		faults.FailAudit(func(row faultdb.AuditRow) error {
			if row.WorkspaceID == fixture.workspaceID {
				return expectedErr
			}

			return nil
		})

		_, err := fixture.service.Create(
			ctx,
			asUser(fixture.ownerID),
			fixture.workspaceID,
			projects.CreateInput{
				Name: "Rollback Project",
				Slug: "rollback-project",
			},
		)

		if !errors.Is(err, expectedErr) {
			t.Fatalf("expected audit failure, got %v", err)
		}

		result, err := fixture.service.List(
			ctx,
			asUser(fixture.ownerID),
			fixture.workspaceID,
		)
		if err != nil {
			t.Fatal(err)
		}

		if len(result) != 0 {
			t.Error("project persisted despite audit failure")
		}

		count, err := dbq.Count[model.AuditEvent](store.Session().ORM.WithContext(ctx).Where("workspace_id = ?", fixture.workspaceID))
		if err != nil {
			t.Fatal(err)
		}

		if count != 0 {
			t.Error("audit event persisted despite rollback")
		}
	})
}
