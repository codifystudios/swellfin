package projects_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func createLifecycleTestProject(
	t *testing.T,
	ctx context.Context,
	service *projects.Service,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	slug string,
) projects.Summary {
	t.Helper()

	created, err := service.Create(
		ctx,
		asUser(userID),
		workspaceID,
		projects.CreateInput{
			Name:        "Lifecycle test project",
			Slug:        slug,
			Description: "Project archival integration test",
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	// Reload persisted timestamps to account for PostgreSQL
	// timestamp precision.
	result, err := service.Get(
		ctx,
		asUser(userID),
		workspaceID,
		lifecycleProjectID(t, created),
	)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func lifecycleProjectID(
	t *testing.T,
	item projects.Summary,
) uuid.UUID {
	t.Helper()

	id, err := uuid.Parse(item.ID)
	if err != nil || id == uuid.Nil {
		t.Fatalf("invalid project ID: %q", item.ID)
	}

	return id
}

func requireLifecycleMetadata(
	t *testing.T,
	expected projects.Summary,
	actual projects.Summary,
) {
	t.Helper()

	if actual.ID != expected.ID ||
		actual.WorkspaceID != expected.WorkspaceID ||
		actual.Name != expected.Name ||
		actual.Slug != expected.Slug ||
		actual.Description != expected.Description ||
		!actual.CreatedAt.Equal(expected.CreatedAt) {
		t.Fatalf(
			"project metadata changed unexpectedly:\nexpected: %+v\nactual: %+v",
			expected,
			actual,
		)
	}
}

func requireLifecycleState(
	t *testing.T,
	expected projects.Summary,
	actual projects.Summary,
) {
	t.Helper()

	requireLifecycleMetadata(
		t,
		expected,
		actual,
	)

	if !actual.UpdatedAt.Equal(expected.UpdatedAt) {
		t.Fatalf(
			"unexpected modification timestamp: expected %v, got %v",
			expected.UpdatedAt,
			actual.UpdatedAt,
		)
	}

	if (expected.ArchivedAt == nil) != (actual.ArchivedAt == nil) {
		t.Fatal("unexpected archival state")
	}

	if expected.ArchivedAt != nil &&
		!actual.ArchivedAt.Equal(*expected.ArchivedAt) {
		t.Fatalf(
			"unexpected archive timestamp: expected %v, got %v",
			expected.ArchivedAt,
			actual.ArchivedAt,
		)
	}
}

func requireLifecycleAuditEvent(
	t *testing.T,
	ctx context.Context,
	client *gorm.DB,
	projectID uuid.UUID,
	workspaceID uuid.UUID,
	actorID uuid.UUID,
	requestID uuid.UUID,
	action audit.Action,
) {
	t.Helper()

	event, err := dbq.Only[model.AuditEvent](client.WithContext(ctx).Where("resource_id = ? AND action = ?", projectID, string(action)))
	if err != nil {
		t.Fatal(err)
	}

	if event.ActorType != model.ActorTypeUser ||
		event.ActorID == nil ||
		*event.ActorID != actorID ||
		event.WorkspaceID == nil ||
		*event.WorkspaceID != workspaceID ||
		event.ResourceID == nil ||
		*event.ResourceID != projectID ||
		event.ResourceType != string(audit.ResourceProject) ||
		event.Action != string(action) ||
		event.Outcome != model.OutcomeSuccess ||
		event.RequestID == nil ||
		*event.RequestID != requestID ||
		event.CreatedAt.IsZero() {
		t.Fatalf("unexpected lifecycle audit event: %+v", event)
	}
}

func requireLifecycleAuditCount(
	t *testing.T,
	ctx context.Context,
	client *gorm.DB,
	projectID uuid.UUID,
	expected int,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](client.WithContext(ctx).Where("resource_id = ? AND action IN ?", projectID, []any{string(audit.ActionProjectArchived), string(audit.ActionProjectRestored)}))
	if err != nil {
		t.Fatal(err)
	}

	if count != expected {
		t.Fatalf(
			"expected %d lifecycle audit events, got %d",
			expected,
			count,
		)
	}
}
