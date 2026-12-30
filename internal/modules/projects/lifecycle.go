package projects

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

func (s *Service) Archive(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
) (LifecycleResult, error) {
	return s.setArchived(
		ctx,
		caller,
		workspaceID,
		projectID,
		true,
	)
}

func (s *Service) Restore(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
) (LifecycleResult, error) {
	return s.setArchived(
		ctx,
		caller,
		workspaceID,
		projectID,
		false,
	)
}

func (s *Service) setArchived(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	archived bool,
) (LifecycleResult, error) {
	if workspaceID == uuid.Nil || projectID == uuid.Nil {
		return LifecycleResult{}, ErrInvalidInput
	}

	action := audit.ActionProjectRestored
	logMessage := "project restored"

	if archived {
		action = audit.ActionProjectArchived
		logMessage = "project archived"
	}

	var result LifecycleResult

	err := s.store.InTx(ctx, nil, func(tx database.Tx) error {
		orm := tx.ORM.WithContext(ctx)

		workspaceService := workspaces.NewService(tx.Session)

		err := workspaceService.RequireRole(
			ctx,
			caller,
			workspaceID,
			model.RoleOwner,
			model.RoleAdmin,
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
				"query project for lifecycle operation: %w",
				err,
			)
		}

		currentlyArchived := record.ArchivedAt != nil

		if currentlyArchived == archived {
			result = LifecycleResult{
				Project: toSummary(record),
				Changed: false,
			}

			return nil
		}

		// The row is not locked: it changes only if it is still as read above.
		var updated model.Project

		mutation := orm.Model(&updated).
			Clauses(clause.Returning{}).
			Where("id = ? AND workspace_id = ? AND updated_at = ?", projectID, workspaceID, record.UpdatedAt)

		var archivedAt *time.Time

		if archived {
			mutation = mutation.Where("archived_at IS NULL")
			now := time.Now().UTC()
			archivedAt = &now
		} else {
			mutation = mutation.Where("archived_at = ?", *record.ArchivedAt)
		}

		update := mutation.Updates(map[string]any{"archived_at": archivedAt})

		if database.IsConstraintError(update.Error) {
			return fmt.Errorf(
				"%w: database constraint violated",
				ErrConflict,
			)
		}

		if update.Error != nil {
			return fmt.Errorf(
				"update project lifecycle: %w",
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
			Action:       action,
			ResourceType: audit.ResourceProject,
			ResourceID:   projectID,
			Outcome:      model.OutcomeSuccess,
		})
		if err != nil {
			return fmt.Errorf(
				"audit project lifecycle operation: %w",
				err,
			)
		}

		result = LifecycleResult{
			Project: toSummary(updated),
			Changed: true,
		}

		return nil
	},
	)
	if err != nil {
		return LifecycleResult{}, err
	}

	if result.Changed {
		slog.InfoContext(
			ctx,
			logMessage,
			"project_id", projectID.String(),
			"workspace_id", workspaceID.String(),
			"actor_id", caller.ID.String(),
		)
	}

	return result, nil
}
