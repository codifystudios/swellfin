package httpapi

import (
	"net/http"

	"github.com/google/uuid"
)

// MaxBodyBytes limits request bodies, like the RPC requests.
const MaxBodyBytes = 8 * 1024

// ParseIDs parses the identifiers of a path into their targets.
func ParseIDs(values []string, targets ...*uuid.UUID) error {
	for i, value := range values {
		id, err := uuid.Parse(value)
		if err != nil || id == uuid.Nil || i >= len(targets) {
			return Error(http.StatusBadRequest, "invalid_request", "invalid identifier")
		}

		*targets[i] = id
	}

	return nil
}

// WorkspacePath is the path parameter of every operation in a workspace.
// Inputs have to embed exported types, or Huma skips their parameters.
type WorkspacePath struct {
	WorkspaceID string `path:"workspaceId" format:"uuid"`
}
