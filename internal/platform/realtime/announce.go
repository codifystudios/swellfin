package realtime

import (
	"context"
	"log/slog"

	"github.com/google/uuid"
)

// WorkspacePublisher sends events to the dashboards of a workspace.
type WorkspacePublisher interface {
	PublishWorkspaceEvent(workspaceID uuid.UUID, eventType WorkspaceEventType) error
}

// Announce publishes an event after a committed change. A failure is only
// logged, because the change itself has happened.
func Announce(
	ctx context.Context,
	publisher WorkspacePublisher,
	workspaceID uuid.UUID,
	eventType WorkspaceEventType,
) {
	if publisher == nil {
		return
	}

	if err := publisher.PublishWorkspaceEvent(workspaceID, eventType); err != nil {
		slog.WarnContext(
			ctx,
			"workspace event publication failed",
			"workspace_id", workspaceID.String(),
			"event_type", eventType,
			"error", err,
		)
	}
}

// Publisher returns the publisher of the running node.
func (s *Service) Publisher() *Publisher {
	return NewPublisher(s.node)
}

// SecretPublisher tells dashboards that the secrets of a workspace changed.
type SecretPublisher interface {
	PublishSecretChanged(workspaceID uuid.UUID) error
}

// AnnounceSecretChange publishes after a committed change. It logs no error
// details, which could come from a provider.
func AnnounceSecretChange(ctx context.Context, publisher SecretPublisher, workspaceID uuid.UUID) {
	if publisher == nil {
		return
	}

	if err := publisher.PublishSecretChanged(workspaceID); err != nil {
		slog.WarnContext(
			ctx,
			"secret notification publication failed",
			"workspace_id", workspaceID.String(),
		)
	}
}
