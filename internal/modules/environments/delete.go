package environments

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

func (s *Service) Delete(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	environmentID uuid.UUID,
	input DeleteInput,
) (DeleteResult, error) {
	if environmentID == uuid.Nil ||
		input.ConfirmationSlug == "" {
		return DeleteResult{}, ErrInvalidInput
	}

	var result DeleteResult

	err := s.withMutation(
		ctx,
		caller,
		workspaceID,
		projectID,
		[]model.Role{
			model.RoleOwner,
		},
		func(tx database.Tx) error {
			orm := tx.ORM.WithContext(ctx)

			record, err := findEnvironmentForMutation(ctx, orm, projectID, environmentID)
			if err != nil {
				return err
			}

			if record.ArchivedAt == nil {
				return fmt.Errorf(
					"%w: environment must be archived before deletion",
					ErrConflict,
				)
			}

			if input.ConfirmationSlug != record.Slug {
				return fmt.Errorf(
					"%w: environment slug confirmation does not match",
					ErrInvalidInput,
				)
			}

			var secrets int64

			err = orm.Model(&model.Secret{}).
				Where("environment_id = ?", environmentID).
				Count(&secrets).Error
			if err != nil {
				return fmt.Errorf(
					"check environment secret dependencies: %w",
					err,
				)
			}

			if secrets > 0 {
				return fmt.Errorf(
					"%w: environment contains secrets",
					ErrConflict,
				)
			}

			deletion := orm.
				Where(
					"id = ? AND project_id = ? AND slug = ? AND archived_at = ? AND updated_at = ?",
					environmentID, projectID, record.Slug, *record.ArchivedAt, record.UpdatedAt,
				).
				Delete(&model.Environment{})

			err = deletion.Error
			if database.IsConstraintError(err) {
				return fmt.Errorf(
					"%w: database constraint violated",
					ErrConflict,
				)
			}

			if err != nil {
				return fmt.Errorf(
					"delete environment: %w",
					err,
				)
			}

			if deletion.RowsAffected != 1 {
				return fmt.Errorf(
					"%w: environment changed concurrently",
					ErrConflict,
				)
			}

			err = recordAudit(
				ctx,
				tx.Session,
				workspaceID,
				caller,
				environmentID,
				audit.ActionEnvironmentDeleted,
			)
			if err != nil {
				return err
			}

			result = DeleteResult{
				WorkspaceID:   workspaceID.String(),
				ProjectID:     projectID.String(),
				EnvironmentID: environmentID.String(),
			}

			return nil
		},
	)
	if err != nil {
		return DeleteResult{}, err
	}

	logMutation(
		ctx,
		audit.ActionEnvironmentDeleted,
		workspaceID,
		projectID,
		environmentID.String(),
		caller,
	)

	return result, nil
}
