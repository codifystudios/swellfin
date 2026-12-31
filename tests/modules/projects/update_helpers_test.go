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

func createUpdateTestProject(
	t *testing.T,
	ctx context.Context,
	service *projects.Service,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	slug string,
) (projects.Summary, uuid.UUID) {
	t.Helper()

	created, err := service.Create(
		ctx,
		asUser(userID),
		workspaceID,
		projects.CreateInput{
			Name:        "Original Project",
			Slug:        slug,
			Description: "Original description",
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	projectID, err := uuid.Parse(created.ID)
	if err != nil {
		t.Fatal(err)
	}

	persisted, err := service.Get(
		ctx,
		asUser(userID),
		workspaceID,
		projectID,
	)
	if err != nil {
		t.Fatal(err)
	}

	return persisted, projectID
}

func requireUnchangedProject(
	t *testing.T,
	actual projects.Summary,
	expected projects.Summary,
) {
	t.Helper()

	if actual.ID != expected.ID ||
		actual.WorkspaceID != expected.WorkspaceID ||
		actual.Name != expected.Name ||
		actual.Slug != expected.Slug ||
		actual.Description != expected.Description ||
		!actual.CreatedAt.Equal(expected.CreatedAt) ||
		!actual.UpdatedAt.Equal(expected.UpdatedAt) {
		t.Errorf(
			"expected project %+v, got %+v",
			expected,
			actual,
		)
	}
}

func requireProjectUpdateAuditCount(
	t *testing.T,
	ctx context.Context,
	client *gorm.DB,
	projectID uuid.UUID,
	expected int,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](client.WithContext(ctx).Where("resource_id = ? AND action = ?", projectID, string(audit.ActionProjectUpdated)))
	if err != nil {
		t.Fatal(err)
	}

	if count != expected {
		t.Errorf(
			"expected %d update audit events, got %d",
			expected,
			count,
		)
	}
}
