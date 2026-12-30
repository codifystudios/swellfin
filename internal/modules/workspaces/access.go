package workspaces

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/servicetoken"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
	"github.com/codify-studios/swellfin/internal/platform/model"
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
// The role of a service is read from its token each time, so that revocation
// and expiry hold within a transaction too.
func Role(
	ctx context.Context,
	db database.Session,
	caller principal.Principal,
	workspaceID uuid.UUID,
	lock Lock,
) (model.Role, error) {
	client := db.Ent

	if !caller.Valid() || workspaceID == uuid.Nil {
		return "", ErrAccessDenied
	}

	var (
		role model.Role
		err  error
	)

	if caller.Kind == principal.KindService {
		role, err = serviceRole(ctx, client, caller.ID, workspaceID, lock)
	} else {
		role, err = userRole(ctx, client, caller.ID, workspaceID, lock)
	}

	if ent.IsNotFound(err) {
		return "", ErrAccessDenied
	}

	if err != nil {
		return "", fmt.Errorf("query workspace role: %w", err)
	}

	return role, nil
}

func userRole(
	ctx context.Context,
	client *ent.Client,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	lock Lock,
) (model.Role, error) {
	query := client.WorkspaceMembership.
		Query().
		Where(
			workspacemembership.UserIDEQ(userID),
			workspacemembership.WorkspaceIDEQ(workspaceID),
		)

	switch lock {
	case ShareLock:
		query.ForShare()
	case UpdateLock:
		query.ForUpdate()
	}

	membership, err := query.Only(ctx)
	if err != nil {
		return "", err
	}

	return membership.Role, nil
}

func serviceRole(
	ctx context.Context,
	client *ent.Client,
	tokenID uuid.UUID,
	workspaceID uuid.UUID,
	lock Lock,
) (model.Role, error) {
	query := client.ServiceToken.
		Query().
		Where(
			servicetoken.IDEQ(tokenID),
			servicetoken.WorkspaceIDEQ(workspaceID),
			servicetoken.RevokedAtIsNil(),
			servicetoken.ExpiresAtGT(time.Now()),
		)

	switch lock {
	case ShareLock:
		query.ForShare()
	case UpdateLock:
		query.ForUpdate()
	}

	token, err := query.Only(ctx)
	if err != nil {
		return "", err
	}

	// Owner tokens come from the command line only.
	return token.Role, nil
}

// RequireRole allows the caller only with one of the given roles.
func (s *Service) RequireRole(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	allowedRoles ...model.Role,
) error {
	role, err := Role(ctx, s.db, caller, workspaceID, NoLock)
	if err != nil {
		return err
	}

	if !slices.Contains(allowedRoles, role) {
		return ErrAccessDenied
	}

	return nil
}
