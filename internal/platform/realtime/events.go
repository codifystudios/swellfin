package realtime

import "github.com/google/uuid"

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
