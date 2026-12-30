package projects

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"gorm.io/gorm"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
)

var (
	ErrInvalidInput = errors.New("invalid project input")
	ErrConflict     = errors.New("project conflict")
	ErrNotFound     = errors.New("project not found")
)

type Service struct {
	store      *database.Store
	workspaces *workspaces.Service
}

func NewService(
	store *database.Store,
	workspaceService *workspaces.Service,
) *Service {
	return &Service{
		store:      store,
		workspaces: workspaceService,
	}
}

func (s *Service) List(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
) ([]Summary, error) {
	return s.listByArchivalState(
		ctx,
		caller,
		workspaceID,
		false,
	)
}

func (s *Service) ListArchived(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
) ([]Summary, error) {
	return s.listByArchivalState(
		ctx,
		caller,
		workspaceID,
		true,
	)
}

func (s *Service) listByArchivalState(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	archived bool,
) ([]Summary, error) {
	err := s.workspaces.RequireRole(
		ctx,
		caller,
		workspaceID,
		model.RoleOwner,
		model.RoleAdmin,
		model.RoleMember,
		model.RoleViewer,
	)
	if err != nil {
		return nil, err
	}

	query := s.store.Session().ORM.WithContext(ctx).Where("workspace_id = ?", workspaceID)

	if archived {
		query = query.Where("archived_at IS NOT NULL")
	} else {
		query = query.Where("archived_at IS NULL")
	}

	var records []model.Project
	if err := query.Order("slug").Find(&records).Error; err != nil {
		return nil, fmt.Errorf(
			"query projects: %w",
			err,
		)
	}

	result := make([]Summary, 0, len(records))

	for _, record := range records {
		result = append(result, toSummary(record))
	}

	return result, nil
}

func (s *Service) Get(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
) (Summary, error) {
	if workspaceID == uuid.Nil || projectID == uuid.Nil {
		return Summary{}, ErrInvalidInput
	}

	err := s.workspaces.RequireRole(
		ctx,
		caller,
		workspaceID,
		model.RoleOwner,
		model.RoleAdmin,
		model.RoleMember,
		model.RoleViewer,
	)
	if err != nil {
		return Summary{}, err
	}

	record, err := findProject(s.store.Session().ORM.WithContext(ctx), workspaceID, projectID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Summary{}, ErrNotFound
	}

	if err != nil {
		return Summary{}, fmt.Errorf(
			"query project: %w",
			err,
		)
	}

	return toSummary(record), nil
}

func (s *Service) Create(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	input CreateInput,
) (Summary, error) {
	var result Summary

	err := s.store.InTx(ctx, nil, func(tx database.Tx) error {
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

		validated, err := validateCreateInput(input)
		if err != nil {
			return err
		}

		record := model.Project{
			ID:          uuid.New(),
			WorkspaceID: workspaceID,
			Name:        validated.Name,
			Slug:        validated.Slug,
			Description: validated.Description,
		}

		err = tx.ORM.WithContext(ctx).Create(&record).Error
		if database.IsConstraintError(err) {
			return fmt.Errorf(
				"%w: database constraint violated",
				ErrConflict,
			)
		}

		if err != nil {
			return fmt.Errorf(
				"create project: %w",
				err,
			)
		}

		auditService := audit.NewService(tx.Session)

		err = auditService.Record(ctx, audit.Event{
			WorkspaceID:  workspaceID,
			ActorType:    caller.ActorType(),
			ActorID:      caller.ID,
			Action:       audit.ActionProjectCreated,
			ResourceType: audit.ResourceProject,
			ResourceID:   record.ID,
			Outcome:      model.OutcomeSuccess,
		})
		if err != nil {
			return fmt.Errorf(
				"audit project creation: %w",
				err,
			)
		}

		result = toSummary(record)

		return nil
	},
	)
	if err != nil {
		return Summary{}, err
	}

	slog.InfoContext(
		ctx,
		"project created",
		"project_id", result.ID,
		"workspace_id", workspaceID.String(),
		"actor_id", caller.ID.String(),
	)

	return result, nil
}

// findProject returns gorm.ErrRecordNotFound for a project that is not in the
// workspace.
func findProject(db *gorm.DB, workspaceID, projectID uuid.UUID) (model.Project, error) {
	var record model.Project

	err := db.Where("id = ? AND workspace_id = ?", projectID, workspaceID).Take(&record).Error

	return record, err
}

func toSummary(record model.Project) Summary {
	return Summary{
		ID:          record.ID.String(),
		WorkspaceID: record.WorkspaceID.String(),
		Name:        record.Name,
		Slug:        record.Slug,
		Description: record.Description,
		CreatedAt:   record.CreatedAt,
		UpdatedAt:   record.UpdatedAt,
		ArchivedAt:  record.ArchivedAt,
	}
}
