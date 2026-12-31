package environments_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/targets"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func targetServiceForTest(f environmentFixture) *targets.Service {
	return targets.NewService(f.store, workspaces.NewService(f.store.Session()))
}

func createTestTarget(
	t *testing.T,
	ctx context.Context,
	service *targets.Service,
	actorID uuid.UUID,
	workspaceID uuid.UUID,
	slug string,
	provider targets.Provider,
) targets.Summary {
	t.Helper()

	result, err := service.Create(
		ctx,
		asUser(actorID),
		workspaceID,
		targets.CreateInput{
			Name:        slug,
			Slug:        slug,
			Description: "Integration test target",
			Provider:    provider,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func targetTestID(t *testing.T, item targets.Summary) uuid.UUID {
	t.Helper()

	id, err := uuid.Parse(item.ID)
	if err != nil || id == uuid.Nil {
		t.Fatalf("invalid deployment target ID: %q", item.ID)
	}

	return id
}

func requireTargetError(t *testing.T, err, want error) {
	t.Helper()

	if want == nil {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return
	}

	if !errors.Is(err, want) {
		t.Fatalf("expected %v, got %v", want, err)
	}
}

func requireTargetAuditCount(
	t *testing.T,
	ctx context.Context,
	client *gorm.DB,
	targetID uuid.UUID,
	expected int,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](client.WithContext(ctx).Where("resource_id = ? AND resource_type = ?", targetID, string(audit.ResourceTarget)))
	if err != nil {
		t.Fatal(err)
	}

	if count != expected {
		t.Fatalf("expected %d target audit events, got %d", expected, count)
	}
}

func requireTargetAuditEvent(
	t *testing.T,
	ctx context.Context,
	client *gorm.DB,
	targetID uuid.UUID,
	workspaceID uuid.UUID,
	actorID uuid.UUID,
	requestID uuid.UUID,
	action audit.Action,
) {
	t.Helper()

	count, err := dbq.Count[model.AuditEvent](client.WithContext(ctx).Where("resource_id = ? AND resource_type = ? AND workspace_id = ? AND actor_id = ? AND actor_type = ? AND action = ? AND request_id = ? AND outcome = ?", targetID, string(audit.ResourceTarget), workspaceID, actorID, model.ActorTypeUser, string(action), requestID, model.OutcomeSuccess))
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected one correlated %s audit event, got %d", action, count)
	}
}

func requireTargetState(t *testing.T, expected, actual targets.Summary) {
	t.Helper()

	if expected.ID != actual.ID ||
		expected.WorkspaceID != actual.WorkspaceID ||
		expected.Name != actual.Name ||
		expected.Slug != actual.Slug ||
		expected.Description != actual.Description ||
		expected.Provider != actual.Provider ||
		!expected.CreatedAt.Equal(actual.CreatedAt) ||
		!expected.UpdatedAt.Equal(actual.UpdatedAt) {
		t.Fatalf("unexpected target state: expected %+v, got %+v", expected, actual)
	}

	if (expected.ArchivedAt == nil) != (actual.ArchivedAt == nil) {
		t.Fatal("unexpected target archival state")
	}

	if expected.ArchivedAt != nil && !expected.ArchivedAt.Equal(*actual.ArchivedAt) {
		t.Fatal("unexpected target archival timestamp")
	}
}

func getTestTarget(
	t *testing.T,
	ctx context.Context,
	service *targets.Service,
	f environmentFixture,
	targetID uuid.UUID,
) targets.Summary {
	t.Helper()

	result, err := service.Get(ctx, asUser(f.ownerID), f.workspaceID, targetID)
	if err != nil {
		t.Fatal(err)
	}

	return result
}
