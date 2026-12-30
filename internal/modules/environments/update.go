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

func (s *Service) Update(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	environmentID uuid.UUID,
	input UpdateInput,
) (UpdateResult, error) {
	if environmentID == uuid.Nil {
		return UpdateResult{}, ErrInvalidInput
	}

	var result UpdateResult

	err := s.withMutation(
		ctx,
		caller,
		workspaceID,
		projectID,
		[]model.Role{
			model.RoleOwner,
			model.RoleAdmin,
			model.RoleMember,
		},
		func(tx database.Tx) error {
			orm := tx.ORM.WithContext(ctx)

			record, err := findEnvironmentForMutation(ctx, orm, projectID, environmentID)
			if err != nil {
				return err
			}

			if record.ArchivedAt != nil {
				return fmt.Errorf(
					"%w: environment is archived",
					ErrConflict,
				)
			}

			validated, err := validateCreateInput(
				CreateInput(input),
			)
			if err != nil {
				return err
			}

			if record.Name == validated.Name &&
				record.Slug == validated.Slug &&
				record.Description == validated.Description {
				result = UpdateResult{
					Environment: toSummary(
						workspaceID,
						record,
					),
					Changed: false,
				}

				return nil
			}

			updated, err := updateEnvironment(ctx, orm, record, map[string]any{
				"name":        validated.Name,
				"slug":        validated.Slug,
				"description": validated.Description,
			})
			if err != nil {
				return err
			}

			err = recordAudit(
				ctx,
				tx.Session,
				workspaceID,
				caller,
				environmentID,
				audit.ActionEnvironmentUpdated,
			)
			if err != nil {
				return err
			}

			result = UpdateResult{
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
		return UpdateResult{}, err
	}

	if result.Changed {
		logMutation(
			ctx,
			audit.ActionEnvironmentUpdated,
			workspaceID,
			projectID,
			environmentID.String(),
			caller,
		)
	}

	return result, nil
}
