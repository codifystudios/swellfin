// Package access locks, authenticates and audits for the agents module.
package access

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/deploymenttarget"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/workspacemembership"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

// Guard holds what every agent operation needs to lock and authenticate.
type Guard struct {
	Client    *ent.Client
	Authority *agentpki.Authority
	Now       func() time.Time
}

// NewGuard returns a guard on the given database and authority.
func NewGuard(
	client *ent.Client,
	authority *agentpki.Authority,
) *Guard {
	return &Guard{
		Client:    client,
		Authority: authority,
		Now:       time.Now,
	}
}

// WithTargetMutation runs fn with the target locked for an administrator.
func (s *Guard) WithTargetMutation(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
	fn func(*ent.Client, *ent.DeploymentTarget) error,
) error {
	if s == nil || s.Client == nil || s.Authority == nil {
		return ErrUnavailable
	}

	if userID == uuid.Nil ||
		workspaceID == uuid.Nil ||
		targetID == uuid.Nil ||
		fn == nil {
		return ErrInvalidInput
	}

	err := database.WithTx(
		ctx,
		s.Client,
		func(txClient *ent.Client) error {
			if err := RequireAdmin(
				ctx,
				txClient,
				userID,
				workspaceID,
				false,
			); err != nil {
				return err
			}

			target, err := LockTarget(
				ctx,
				txClient,
				workspaceID,
				targetID,
			)
			if err != nil {
				return err
			}

			if err := RequireAdmin(
				ctx,
				txClient,
				userID,
				workspaceID,
				true,
			); err != nil {
				return err
			}

			if target.ArchivedAt != nil {
				return ErrTargetArchived
			}

			return fn(txClient, target)
		},
	)

	return SanitizeError(err)
}

// RequireAdmin accepts owners and administrators of the workspace.
func RequireAdmin(
	ctx context.Context,
	client *ent.Client,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	lock bool,
) error {
	if userID == uuid.Nil || workspaceID == uuid.Nil {
		return ErrAccessDenied
	}

	query := client.WorkspaceMembership.
		Query().
		Where(
			workspacemembership.UserIDEQ(userID),
			workspacemembership.WorkspaceIDEQ(workspaceID),
		)

	if lock {
		query = query.ForUpdate()
	}

	membership, err := query.Only(ctx)

	if ent.IsNotFound(err) {
		return ErrAccessDenied
	}

	if err != nil {
		return ErrUnavailable
	}

	switch membership.Role {
	case model.RoleOwner,
		model.RoleAdmin:
		return nil

	default:
		return ErrAccessDenied
	}
}

// LockTarget locks the target of the workspace for the transaction.
func LockTarget(
	ctx context.Context,
	client *ent.Client,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
) (*ent.DeploymentTarget, error) {
	target, err := client.DeploymentTarget.
		Query().
		Where(
			deploymenttarget.IDEQ(targetID),
			deploymenttarget.WorkspaceIDEQ(workspaceID),
		).
		ForUpdate().
		Only(ctx)

	if ent.IsNotFound(err) {
		return nil, ErrTargetNotFound
	}

	if err != nil {
		return nil, ErrUnavailable
	}

	return target, nil
}

// SanitizeError hides every error that is not part of the module.
func SanitizeError(err error) error {
	switch err {
	case nil,
		ErrInvalidInput,
		ErrAccessDenied,
		ErrTargetNotFound,
		ErrTargetArchived,
		ErrAgentNotFound,
		ErrAgentAlreadyEnrolled,
		ErrAgentRevoked,
		ErrInvalidEnrollmentToken,
		ErrInvalidCredential,
		ErrInvalidSession,
		ErrCredentialRotationPending,
		ErrCommandNotFound,
		ErrCommandConflict,
		ErrCommandQueueFull,
		ErrUnavailable,
		context.Canceled,
		context.DeadlineExceeded:
		return err

	default:
		return ErrUnavailable
	}
}
