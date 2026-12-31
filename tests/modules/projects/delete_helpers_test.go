package projects_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/projects"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func createArchivedDeletionTestProject(
	t *testing.T,
	ctx context.Context,
	service *projects.Service,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	slug string,
) projects.Summary {
	t.Helper()

	created := createLifecycleTestProject(
		t,
		ctx,
		service,
		userID,
		workspaceID,
		slug,
	)

	projectID := lifecycleProjectID(t, created)

	result, err := service.Archive(
		logging.WithRequestID(ctx, uuid.New()),
		asUser(userID),
		workspaceID,
		projectID,
	)
	if err != nil {
		t.Fatal(err)
	}

	if !result.Changed ||
		result.Project.ArchivedAt == nil {
		t.Fatal("expected project to be archived")
	}

	return result.Project
}

func requireProjectDeletionAuditCount(
	t *testing.T,
	ctx context.Context,
	client *gorm.DB,
	projectID uuid.UUID,
	expected int,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](client.WithContext(ctx).Where("resource_id = ? AND resource_type = ? AND action = ?", projectID, string(audit.ResourceProject), string(audit.ActionProjectDeleted)))
	if err != nil {
		t.Fatal(err)
	}

	if count != expected {
		t.Fatalf(
			"expected %d deletion audit events, got %d",
			expected,
			count,
		)
	}
}
