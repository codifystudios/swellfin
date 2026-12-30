package targets

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"gorm.io/gorm/clause"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

func (s *Service) Archive(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
) (LifecycleResult, error) {
	return s.setArchived(ctx, caller, workspaceID, targetID, true)
}

func (s *Service) Restore(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
) (LifecycleResult, error) {
	return s.setArchived(ctx, caller, workspaceID, targetID, false)
}

func (s *Service) setArchived(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
	archived bool,
) (LifecycleResult, error) {
	if targetID == uuid.Nil {
		return LifecycleResult{}, ErrInvalidInput
	}

	if logging.RequestID(ctx) == uuid.Nil {
		ctx = logging.WithRequestID(ctx, uuid.New())
	}

	action := audit.ActionTargetRestored
	if archived {
		action = audit.ActionTargetArchived
	}

	var result LifecycleResult
	var revokedTokenIDs []uuid.UUID

	err := s.withMutation(
		ctx,
		caller,
		workspaceID,
		func(tx database.Tx) error {
			orm := tx.ORM.WithContext(ctx)

			record, err := findTarget(
				ctx,
				orm,
				workspaceID,
				targetID,
				true,
			)
			if err != nil {
				return err
			}

			if err := requireLifecycleAdmin(
				ctx,
				tx.Session,
				caller,
				workspaceID,
			); err != nil {
				return err
			}

			if (record.ArchivedAt != nil) == archived {
				result = LifecycleResult{
					Target: toSummary(record),
				}

				return nil
			}

			// Agent enrollment, authentication and revocation
			// acquire the same deployment target row lock.
			var agents int64

			err = orm.Model(&model.Agent{}).
				Where("target_id = ? AND revoked_at IS NULL", targetID).
				Count(&agents).Error
			if err != nil {
				return fmt.Errorf(
					"check deployment target agents: %w",
					err,
				)
			}

			if agents > 0 {
				return fmt.Errorf(
					"%w: target has a non-revoked agent",
					ErrConflict,
				)
			}

			now := time.Now().UTC().Truncate(time.Microsecond)

			var archivedAt *time.Time

			if archived {
				// BindTarget acquires the same target row lock before writing
				// its environment reference. Do not lock environment rows here:
				// bindings already hold their project/environment locks.
				var references int64

				err := orm.Model(&model.Environment{}).
					Where("deployment_target_id = ?", targetID).
					Count(&references).Error
				if err != nil {
					return fmt.Errorf(
						"check deployment target references: %w",
						err,
					)
				}

				if references > 0 {
					return fmt.Errorf(
						"%w: target is assigned to one or more environments",
						ErrConflict,
					)
				}

				archivedAt = &now
			}

			revokedTokenIDs, err = revokeTargetEnrollmentTokens(
				ctx,
				tx.Session,
				caller,
				workspaceID,
				targetID,
				now,
			)
			if err != nil {
				return err
			}

			// RETURNING reads the times back as the database stores them.
			update := orm.Model(&record).
				Clauses(clause.Returning{}).
				Updates(map[string]any{"archived_at": archivedAt})

			if database.IsConstraintError(update.Error) {
				return fmt.Errorf(
					"%w: database constraint violated",
					ErrConflict,
				)
			}

			if update.Error != nil {
				return fmt.Errorf(
					"update deployment target lifecycle: %w",
					update.Error,
				)
			}

			if update.RowsAffected == 0 {
				return ErrNotFound
			}

			if err := recordAudit(
				ctx,
				tx.Session,
				workspaceID,
				caller,
				targetID,
				action,
			); err != nil {
				return err
			}

			result = LifecycleResult{
				Target:  toSummary(record),
				Changed: true,
			}

			return nil
		},
	)
	if err != nil {
		return LifecycleResult{}, err
	}

	for _, tokenID := range revokedTokenIDs {
		slog.InfoContext(
			ctx,
			"agent mutation committed",
			"action", string(audit.ActionAgentEnrollmentTokenRevoked),
			"workspace_id", workspaceID.String(),
			"resource_type", string(audit.ResourceAgentEnrollmentToken),
			"resource_id", tokenID.String(),
			"actor_type", string(caller.ActorType()),
			"actor_id", caller.ID.String(),
			"request_id", logging.RequestID(ctx).String(),
		)
	}

	if result.Changed {
		logMutation(
			ctx,
			action,
			workspaceID,
			result.Target.ID,
			caller,
		)
	}

	return result, nil
}

func requireLifecycleAdmin(
	ctx context.Context,
	db database.Session,
	caller principal.Principal,
	workspaceID uuid.UUID,
) error {
	role, err := workspaces.Role(ctx, db, caller, workspaceID, workspaces.UpdateLock)
	if err != nil {
		return err
	}

	switch role {
	case model.RoleOwner,
		model.RoleAdmin:
		return nil

	default:
		return workspaces.ErrAccessDenied
	}
}

func revokeTargetEnrollmentTokens(
	ctx context.Context,
	db database.Session,
	caller principal.Principal,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
	now time.Time,
) ([]uuid.UUID, error) {
	orm := db.ORM.WithContext(ctx)

	var tokens []model.AgentEnrollmentToken

	err := orm.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
		Where("target_id = ? AND consumed_at IS NULL AND revoked_at IS NULL", targetID).
		Find(&tokens).Error
	if err != nil {
		return nil, errors.New(
			"query target enrollment tokens",
		)
	}

	revoked := make([]uuid.UUID, 0, len(tokens))

	for _, token := range tokens {
		update := orm.Model(&token).Updates(map[string]any{"revoked_at": now})
		if update.Error != nil || update.RowsAffected == 0 {
			return nil, errors.New(
				"revoke target enrollment token",
			)
		}

		err = audit.NewService(db).Record(
			ctx,
			audit.Event{
				WorkspaceID:  workspaceID,
				ActorType:    caller.ActorType(),
				ActorID:      caller.ID,
				Action:       audit.ActionAgentEnrollmentTokenRevoked,
				ResourceType: audit.ResourceAgentEnrollmentToken,
				ResourceID:   token.ID,
				Outcome:      model.OutcomeSuccess,
				RequestID:    logging.RequestID(ctx),
			},
		)
		if err != nil {
			return nil, errors.New(
				"audit target enrollment token revocation",
			)
		}

		revoked = append(revoked, token.ID)
	}

	return revoked, nil
}
