package app

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
	"github.com/codify-studios/swellfin/internal/platform/httpapi"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/transport/events"
)

// eventAccess lets every member follow a workspace, and its owners and admins
// follow changes of secrets.
func eventAccess(
	session func(context.Context, string) (principal.Principal, error),
	workspaceService *workspaces.Service,
) events.Authorize {
	return func(ctx context.Context, token string, workspaceID uuid.UUID) (events.Access, error) {
		caller, err := session(ctx, token)
		if errors.Is(err, httpapi.ErrUnauthenticated) {
			return events.Access{}, events.ErrEnded
		}

		if err != nil {
			return events.Access{}, err
		}

		allowed := func(roles ...workspacemembership.Role) (bool, error) {
			err := workspaceService.RequireRole(ctx, caller, workspaceID, roles...)
			if errors.Is(err, workspaces.ErrAccessDenied) {
				return false, nil
			}

			return err == nil, err
		}

		member, err := allowed(
			workspacemembership.RoleOwner,
			workspacemembership.RoleAdmin,
			workspacemembership.RoleMember,
			workspacemembership.RoleViewer,
		)
		if err != nil {
			return events.Access{}, err
		}

		if !member {
			return events.Access{}, events.ErrEnded
		}

		secrets, err := allowed(workspacemembership.RoleOwner, workspacemembership.RoleAdmin)
		if err != nil {
			return events.Access{}, err
		}

		return events.Access{Secrets: secrets}, nil
	}
}
