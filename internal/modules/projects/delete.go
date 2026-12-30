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

func (s *Service) Delete(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	input DeleteInput,
) (DeleteResult, error) {
	if workspaceID == uuid.Nil ||
		projectID == uuid.Nil ||
		input.ConfirmationSlug == "" {
		return DeleteResult{}, ErrInvalidInput
	}

	var result DeleteResult

	err := s.store.InTx(ctx, nil, func(tx database.Tx) error {
		orm := tx.ORM.WithContext(ctx)

		workspaceService := workspaces.NewService(tx.Session)

		err := workspaceService.RequireRole(
			ctx,
			caller,
			workspaceID,
			model.RoleOwner,
		)
		if err != nil {
			return err
		}

		record, err := findProject(
			orm.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}),
			workspaceID, projectID,
		)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}

		if err != nil {
			return fmt.Errorf(
				"query project for deletion: %w",
				err,
			)
		}

		if record.ArchivedAt == nil {
			return fmt.Errorf(
				"%w: project must be archived before deletion",
				ErrConflict,
			)
		}

		if input.ConfirmationSlug != record.Slug {
			return fmt.Errorf(
				"%w: project slug confirmation does not match",
				ErrInvalidInput,
			)
		}

		var environments int64

		err = orm.Model(&model.Environment{}).
			Where("project_id = ?", projectID).
			Count(&environments).Error
		if err != nil {
			return fmt.Errorf(
				"check project environments: %w",
				err,
			)
		}

		if environments > 0 {
			return fmt.Errorf(
				"%w: project still contains environments",
				ErrConflict,
			)
		}

		var secrets int64

		err = orm.Model(&model.Secret{}).
			Where("project_id = ?", projectID).
			Count(&secrets).Error
		if err != nil {
			return fmt.Errorf(
				"check project secrets: %w",
				err,
			)
		}

		if secrets > 0 {
			return fmt.Errorf(
				"%w: project still contains secrets",
				ErrConflict,
			)
		}

		deletion := orm.
			Where(
				"id = ? AND workspace_id = ? AND slug = ? AND updated_at = ? AND archived_at = ?",
				projectID, workspaceID, record.Slug, record.UpdatedAt, *record.ArchivedAt,
			).
			Delete(&model.Project{})

		err = deletion.Error
		if database.IsConstraintError(err) {
			return fmt.Errorf(
				"%w: database constraint violated",
				ErrConflict,
			)
		}

		if err != nil {
			return fmt.Errorf(
				"delete project: %w",
				err,
			)
		}

		if deletion.RowsAffected != 1 {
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
			Action:       audit.ActionProjectDeleted,
			ResourceType: audit.ResourceProject,
			ResourceID:   projectID,
			Outcome:      model.OutcomeSuccess,
		})
		if err != nil {
			return fmt.Errorf(
				"audit project deletion: %w",
				err,
			)
		}

		result = DeleteResult{
			WorkspaceID: workspaceID.String(),
			ProjectID:   projectID.String(),
		}

		return nil
	},
	)
	if err != nil {
		return DeleteResult{}, err
	}

	slog.InfoContext(
		ctx,
		"project deleted",
		"project_id", result.ProjectID,
		"workspace_id", result.WorkspaceID,
		"actor_id", caller.ID.String(),
	)

	return result, nil
}
