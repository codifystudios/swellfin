package workspaces

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

var ErrAccessDenied = errors.New("workspace access denied")

// Lock is how a role lookup holds the row that grants the role until the
// transaction ends.
type Lock uint8

const (
	NoLock Lock = iota
	ShareLock
	UpdateLock
)

// Role returns the role of the caller in the workspace, or ErrAccessDenied.
func Role(
	ctx context.Context,
	client *ent.Client,
	caller principal.Principal,
	workspaceID uuid.UUID,
	lock Lock,
) (workspacemembership.Role, error) {
	if !caller.Valid() || workspaceID == uuid.Nil || caller.Kind != principal.KindUser {
		return "", ErrAccessDenied
	}

	query := client.WorkspaceMembership.
		Query().
		Where(
			workspacemembership.UserIDEQ(caller.ID),
			workspacemembership.WorkspaceIDEQ(workspaceID),
		)

	switch lock {
	case ShareLock:
		query.ForShare()
	case UpdateLock:
		query.ForUpdate()
	}

	membership, err := query.Only(ctx)
	if ent.IsNotFound(err) {
		return "", ErrAccessDenied
	}

	if err != nil {
		return "", fmt.Errorf("query workspace membership: %w", err)
	}

	return membership.Role, nil
}

// RequireRole allows the caller only with one of the given roles.
func (s *Service) RequireRole(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	allowedRoles ...workspacemembership.Role,
) error {
	role, err := Role(ctx, s.client, caller, workspaceID, NoLock)
	if err != nil {
		return err
	}

	if !slices.Contains(allowedRoles, role) {
		return ErrAccessDenied
	}

	return nil
}
