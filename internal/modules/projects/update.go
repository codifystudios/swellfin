package projects

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

func (s *Service) Update(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	input UpdateInput,
) (UpdateResult, error) {
	if workspaceID == uuid.Nil || projectID == uuid.Nil {
		return UpdateResult{}, ErrInvalidInput
	}

	var result UpdateResult

	err := s.store.InTx(ctx, nil, func(tx database.Tx) error {
		orm := tx.ORM.WithContext(ctx)

		workspaceService := workspaces.NewService(tx.Session)

		err := workspaceService.RequireRole(
			ctx,
			caller,
			workspaceID,
			model.RoleOwner,
			model.RoleAdmin,
			model.RoleMember,
		)
		if err != nil {
			return err
		}

		record, err := findProject(orm, workspaceID, projectID)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}

		if err != nil {
			return fmt.Errorf(
				"query project for update: %w",
				err,
			)
		}

		if record.ArchivedAt != nil {
			return fmt.Errorf(
				"%w: project is archived",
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
				Project: toSummary(record),
				Changed: false,
			}

			return nil
		}

		// The row is not locked: it changes only if it is still as read above.
		var updated model.Project

		update := orm.Model(&updated).
			Clauses(clause.Returning{}).
			Where(
				"id = ? AND workspace_id = ? AND archived_at IS NULL AND updated_at = ?",
				projectID, workspaceID, record.UpdatedAt,
			).
			Where("name = ? AND slug = ? AND description = ?", record.Name, record.Slug, record.Description).
			Updates(map[string]any{
				"name":        validated.Name,
				"slug":        validated.Slug,
				"description": validated.Description,
			})

		if database.IsConstraintError(update.Error) {
			return fmt.Errorf(
				"%w: database constraint violated",
				ErrConflict,
			)
		}

		if update.Error != nil {
			return fmt.Errorf(
				"update project: %w",
				update.Error,
			)
		}

		if update.RowsAffected != 1 {
			return fmt.Errorf(
				"%w: project changed concurrently",
				ErrConflict,
			)
		}

		auditService := audit.NewService(tx.Session)

		err = auditService.Record(ctx, audit.Event{
			WorkspaceID:  workspaceID,
			ActorType:    caller.ActorType(),
			ActorID:      caller.ID,
			Action:       audit.ActionProjectUpdated,
			ResourceType: audit.ResourceProject,
			ResourceID:   projectID,
			Outcome:      model.OutcomeSuccess,
		})
		if err != nil {
			return fmt.Errorf(
				"audit project update: %w",
				err,
			)
		}

		result = UpdateResult{
			Project: toSummary(updated),
			Changed: true,
		}

		return nil
	},
	)
	if err != nil {
		return UpdateResult{}, err
	}

	if result.Changed {
		slog.InfoContext(
			ctx,
			"project updated",
			"project_id", projectID.String(),
			"workspace_id", workspaceID.String(),
			"actor_id", caller.ID.String(),
		)
	}

	return result, nil
}
