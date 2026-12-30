package environments

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

func (s *Service) Archive(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	environmentID uuid.UUID,
) (LifecycleResult, error) {
	return s.setArchived(
		ctx,
		caller,
		workspaceID,
		projectID,
		environmentID,
		true,
	)
}

func (s *Service) Restore(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	environmentID uuid.UUID,
) (LifecycleResult, error) {
	return s.setArchived(
		ctx,
		caller,
		workspaceID,
		projectID,
		environmentID,
		false,
	)
}

func (s *Service) setArchived(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	environmentID uuid.UUID,
	archived bool,
) (LifecycleResult, error) {
	if environmentID == uuid.Nil {
		return LifecycleResult{}, ErrInvalidInput
	}

	action := audit.ActionEnvironmentRestored

	if archived {
		action = audit.ActionEnvironmentArchived
	}

	var result LifecycleResult

	err := s.withMutation(
		ctx,
		caller,
		workspaceID,
		projectID,
		[]model.Role{
			model.RoleOwner,
			model.RoleAdmin,
		},
		func(tx database.Tx) error {
			orm := tx.ORM.WithContext(ctx)

			record, err := findEnvironmentForMutation(ctx, orm, projectID, environmentID)
			if err != nil {
				return err
			}

			currentlyArchived := record.ArchivedAt != nil

			if currentlyArchived == archived {
				result = LifecycleResult{
					Environment: toSummary(
						workspaceID,
						record,
					),
					Changed: false,
				}

				return nil
			}

			var archivedAt *time.Time

			if archived {
				now := time.Now().UTC()
				archivedAt = &now
			}

			updated, err := updateEnvironment(ctx, orm, record, map[string]any{"archived_at": archivedAt})
			if err != nil {
				return err
			}

			err = recordAudit(
				ctx,
				tx.Session,
				workspaceID,
				caller,
				environmentID,
				action,
			)
			if err != nil {
				return err
			}

			result = LifecycleResult{
				Environment: toSummary(
					workspaceID,
					updated,
				),
				Changed: true,
			}

			return nil
		},
	)
	if err != nil {
		return LifecycleResult{}, err
	}

	if result.Changed {
		logMutation(
			ctx,
			action,
			workspaceID,
			projectID,
			environmentID.String(),
			caller,
		)
	}

	return result, nil
}
