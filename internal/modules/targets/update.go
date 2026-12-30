package targets

import (
	"context"
	"fmt"

	"gorm.io/gorm/clause"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

func (s *Service) Update(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
	input UpdateInput,
) (UpdateResult, error) {
	if targetID == uuid.Nil {
		return UpdateResult{}, ErrInvalidInput
	}

	var result UpdateResult

	err := s.withMutation(
		ctx,
		caller,
		workspaceID,
		func(tx database.Tx) error {
			orm := tx.ORM.WithContext(ctx)

			record, err := findTarget(
				ctx, orm, workspaceID, targetID, true,
			)
			if err != nil {
				return err
			}

			if record.ArchivedAt != nil {
				return fmt.Errorf("%w: target is archived", ErrConflict)
			}

			validated, err := validateUpdateInput(input)
			if err != nil {
				return err
			}

			if record.Name == validated.Name &&
				record.Slug == validated.Slug &&
				record.Description == validated.Description {
				result = UpdateResult{
					Target: toSummary(record),
				}
				return nil
			}

			// RETURNING reads the times back as the database stores them.
			update := orm.Model(&record).Clauses(clause.Returning{}).Updates(map[string]any{
				"name":        validated.Name,
				"slug":        validated.Slug,
				"description": validated.Description,
			})

			if database.IsConstraintError(update.Error) {
				return fmt.Errorf("%w: database constraint violated", ErrConflict)
			}

			if update.Error != nil {
				return fmt.Errorf("update deployment target: %w", update.Error)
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
				audit.ActionTargetUpdated,
			); err != nil {
				return err
			}

			result = UpdateResult{
				Target:  toSummary(record),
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
			audit.ActionTargetUpdated,
			workspaceID,
			result.Target.ID,
			caller,
		)
	}

	return result, nil
}
