// Package access locks, authenticates and audits for the agents module.
package access

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

// Guard holds what every agent operation needs to lock and authenticate.
type Guard struct {
	Store     *database.Store
	Authority *agentpki.Authority
	Now       func() time.Time
}

// NewGuard returns a guard on the given database and authority.
func NewGuard(
	store *database.Store,
	authority *agentpki.Authority,
) *Guard {
	return &Guard{
		Store:     store,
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
	fn func(database.Tx, *model.DeploymentTarget) error,
) error {
	if s == nil || s.Store == nil || s.Store.SQLDB() == nil || s.Authority == nil {
		return ErrUnavailable
	}

	if userID == uuid.Nil ||
		workspaceID == uuid.Nil ||
		targetID == uuid.Nil ||
		fn == nil {
		return ErrInvalidInput
	}

	err := s.Store.InTx(ctx, nil, func(tx database.Tx) error {
		if err := RequireAdmin(
			ctx,
			tx.Session,
			userID,
			workspaceID,
			false,
		); err != nil {
			return err
		}

		target, err := LockTarget(
			ctx,
			tx.Session,
			workspaceID,
			targetID,
		)
		if err != nil {
			return err
		}

		if err := RequireAdmin(
			ctx,
			tx.Session,
			userID,
			workspaceID,
			true,
		); err != nil {
			return err
		}

		if target.ArchivedAt != nil {
			return ErrTargetArchived
		}

		return fn(tx, target)
	},
	)

	return SanitizeError(err)
}

// RequireAdmin accepts owners and administrators of the workspace.
func RequireAdmin(
	ctx context.Context,
	db database.Session,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	lock bool,
) error {
	if userID == uuid.Nil || workspaceID == uuid.Nil {
		return ErrAccessDenied
	}

	query := db.ORM.WithContext(ctx).Where("user_id = ? AND workspace_id = ?", userID, workspaceID)

	if lock {
		query = query.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate})
	}

	var membership model.WorkspaceMembership

	err := query.Take(&membership).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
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
	db database.Session,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
) (*model.DeploymentTarget, error) {
	var target model.DeploymentTarget

	err := db.ORM.WithContext(ctx).
		Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
		Where("id = ? AND workspace_id = ?", targetID, workspaceID).
		Take(&target).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrTargetNotFound
	}

	if err != nil {
		return nil, ErrUnavailable
	}

	return &target, nil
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
