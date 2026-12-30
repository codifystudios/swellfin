package access

import (
	"context"
	"log/slog"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func AuditRequestID(ctx context.Context) uuid.UUID {
	if requestID := logging.RequestID(ctx); requestID != uuid.Nil {
		return requestID
	}

	return uuid.New()
}

func RecordAudit(
	ctx context.Context,
	txClient *ent.Client,
	event audit.Event,
) error {
	event.Outcome = model.OutcomeSuccess

	if err := audit.NewService(txClient).
		Record(ctx, event); err != nil {
		return ErrUnavailable
	}

	return nil
}

func LogCommittedMutation(
	ctx context.Context,
	event audit.Event,
) {
	slog.InfoContext(
		ctx,
		"agent mutation committed",
		"action", string(event.Action),
		"workspace_id", event.WorkspaceID.String(),
		"resource_type", string(event.ResourceType),
		"resource_id", event.ResourceID.String(),
		"actor_type", string(event.ActorType),
		"actor_id", event.ActorID.String(),
		"request_id", event.RequestID.String(),
	)
}

func UserAuditEvent(
	action audit.Action,
	resourceType audit.ResourceType,
	workspaceID uuid.UUID,
	resourceID uuid.UUID,
	userID uuid.UUID,
	requestID uuid.UUID,
) audit.Event {
	return audit.Event{
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		WorkspaceID:  workspaceID,
		ActorType:    model.ActorTypeUser,
		ActorID:      userID,
		RequestID:    requestID,
		Outcome:      model.OutcomeSuccess,
	}
}

func SystemAuditEvent(
	action audit.Action,
	resourceType audit.ResourceType,
	workspaceID uuid.UUID,
	resourceID uuid.UUID,
	requestID uuid.UUID,
) audit.Event {
	return audit.Event{
		WorkspaceID:  workspaceID,
		ActorType:    model.ActorTypeSystem,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Outcome:      model.OutcomeSuccess,
		RequestID:    requestID,
	}
}
