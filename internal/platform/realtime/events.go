package realtime

import (
	"errors"

	"github.com/google/uuid"
)

// WorkspaceEventType names a change of a resource.
type WorkspaceEventType string

const (
	EventProjectCreated  WorkspaceEventType = "project.created"
	EventProjectUpdated  WorkspaceEventType = "project.updated"
	EventProjectArchived WorkspaceEventType = "project.archived"
	EventProjectRestored WorkspaceEventType = "project.restored"
	EventProjectDeleted  WorkspaceEventType = "project.deleted"

	EventEnvironmentCreated  WorkspaceEventType = "environment.created"
	EventEnvironmentUpdated  WorkspaceEventType = "environment.updated"
	EventEnvironmentArchived WorkspaceEventType = "environment.archived"
	EventEnvironmentRestored WorkspaceEventType = "environment.restored"
	EventEnvironmentDeleted  WorkspaceEventType = "environment.deleted"

	EventTargetCreated  WorkspaceEventType = "target.created"
	EventTargetUpdated  WorkspaceEventType = "target.updated"
	EventTargetArchived WorkspaceEventType = "target.archived"
	EventTargetRestored WorkspaceEventType = "target.restored"

	EventEnvironmentTargetBound   WorkspaceEventType = "environment.target.bound"
	EventEnvironmentTargetUnbound WorkspaceEventType = "environment.target.unbound"
)

// ErrNoWorkspace reports an event without its workspace.
var ErrNoWorkspace = errors.New("event without a workspace")

// Kind tells what an event is about.
type Kind string

const (
	// KindWorkspace announces a change of a resource; Type says which.
	KindWorkspace Kind = "workspace"
	// KindSecret announces that secrets changed, without saying which.
	KindSecret Kind = "secret"
	// KindResync tells that events may have been missed.
	KindResync Kind = "resync"
)

// Event is what travels between servers and to open dashboards.
type Event struct {
	Kind        Kind               `json:"kind"`
	WorkspaceID uuid.UUID          `json:"workspaceId"`
	Type        WorkspaceEventType `json:"type,omitempty"`
}
