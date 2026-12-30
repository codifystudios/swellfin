package environments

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

var (
	ErrInvalidInput = errors.New("invalid environment input")
	ErrConflict     = errors.New("environment conflict")
	ErrNotFound     = errors.New("environment not found")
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
	projectID uuid.UUID,
) ([]Summary, error) {
	return s.listByArchivalState(
		ctx,
		caller,
		workspaceID,
		projectID,
		false,
	)
}

func (s *Service) ListArchived(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
) ([]Summary, error) {
	return s.listByArchivalState(
		ctx,
		caller,
		workspaceID,
		projectID,
		true,
	)
}

func (s *Service) listByArchivalState(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	archived bool,
) ([]Summary, error) {
	if err := s.authorizeRead(
		ctx,
		caller,
		workspaceID,
		projectID,
	); err != nil {
		return nil, err
	}

	query := inProject(s.store.Session().ORM.WithContext(ctx), workspaceID, projectID)

	if archived {
		query = query.Where("archived_at IS NOT NULL")
	} else {
		query = query.Where("archived_at IS NULL")
	}

	var records []model.Environment
	if err := query.Order("slug").Find(&records).Error; err != nil {
		return nil, fmt.Errorf(
			"query environments: %w",
			err,
		)
	}

	result := make([]Summary, 0, len(records))

	for _, record := range records {
		result = append(
			result,
			toSummary(workspaceID, record),
		)
	}

	return result, nil
}

func (s *Service) Get(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	environmentID uuid.UUID,
) (Summary, error) {
	if environmentID == uuid.Nil {
		return Summary{}, ErrInvalidInput
	}

	if err := s.authorizeRead(
		ctx,
		caller,
		workspaceID,
		projectID,
	); err != nil {
		return Summary{}, err
	}

	var record model.Environment

	err := inProject(s.store.Session().ORM.WithContext(ctx), workspaceID, projectID).
		Where("id = ?", environmentID).
		Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Summary{}, ErrNotFound
	}

	if err != nil {
		return Summary{}, fmt.Errorf(
			"query environment: %w",
			err,
		)
	}

	return toSummary(workspaceID, record), nil
}

func (s *Service) Create(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	input CreateInput,
) (Summary, error) {
	var result Summary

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
			validated, err := validateCreateInput(input)
			if err != nil {
				return err
			}

			record := model.Environment{
				ID:          uuid.New(),
				ProjectID:   projectID,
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
					"create environment: %w",
					err,
				)
			}

			err = recordAudit(
				ctx,
				tx.Session,
				workspaceID,
				caller,
				record.ID,
				audit.ActionEnvironmentCreated,
			)
			if err != nil {
				return err
			}

			result = toSummary(workspaceID, record)

			return nil
		},
	)
	if err != nil {
		return Summary{}, err
	}

	logMutation(
		ctx,
		audit.ActionEnvironmentCreated,
		workspaceID,
		projectID,
		result.ID,
		caller,
	)

	return result, nil
}

func (s *Service) authorizeRead(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
) error {
	if !caller.Valid() ||
		workspaceID == uuid.Nil ||
		projectID == uuid.Nil {
		return ErrInvalidInput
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
		return err
	}

	_, err = findProject(
		ctx,
		s.store.Session().ORM.WithContext(ctx),
		workspaceID,
		projectID,
		false,
	)

	return err
}

func (s *Service) withMutation(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	roles []model.Role,
	fn func(database.Tx) error,
) error {
	if !caller.Valid() ||
		workspaceID == uuid.Nil ||
		projectID == uuid.Nil {
		return ErrInvalidInput
	}

	return s.store.InTx(ctx, nil, func(tx database.Tx) error {
		workspaceService := workspaces.NewService(tx.Session)

		err := workspaceService.RequireRole(
			ctx,
			caller,
			workspaceID,
			roles...,
		)
		if err != nil {
			return err
		}

		record, err := findProject(
			ctx,
			tx.ORM.WithContext(ctx),
			workspaceID,
			projectID,
			true,
		)
		if err != nil {
			return err
		}

		if record.ArchivedAt != nil {
			return fmt.Errorf(
				"%w: project is archived",
				ErrConflict,
			)
		}

		return fn(tx)
	},
	)
}

// inProject narrows a query to the environments of a project of the workspace.
func inProject(db *gorm.DB, workspaceID, projectID uuid.UUID) *gorm.DB {
	return db.
		Where("project_id = ?", projectID).
		Where("EXISTS (SELECT 1 FROM projects p WHERE p.id = environments.project_id AND p.workspace_id = ?)", workspaceID)
}

func findProject(
	ctx context.Context,
	db *gorm.DB,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	lock bool,
) (model.Project, error) {
	query := db.WithContext(ctx).Where("id = ? AND workspace_id = ?", projectID, workspaceID)

	if lock {
		query = query.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate})
	}

	var record model.Project

	err := query.Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return model.Project{}, ErrNotFound
	}

	if err != nil {
		return model.Project{}, fmt.Errorf(
			"query environment project: %w",
			err,
		)
	}

	return record, nil
}

func findEnvironmentForMutation(
	ctx context.Context,
	db *gorm.DB,
	projectID uuid.UUID,
	environmentID uuid.UUID,
) (model.Environment, error) {
	var record model.Environment

	err := db.WithContext(ctx).
		Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
		Where("id = ? AND project_id = ?", environmentID, projectID).
		Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return model.Environment{}, ErrNotFound
	}

	if err != nil {
		return model.Environment{}, fmt.Errorf(
			"query environment for mutation: %w",
			err,
		)
	}

	return record, nil
}

// updateEnvironment changes the columns and returns the row as stored. It reads
// into a new value: a column set to NULL must not keep what was loaded before.
func updateEnvironment(
	ctx context.Context,
	db *gorm.DB,
	record model.Environment,
	columns map[string]any,
) (model.Environment, error) {
	var updated model.Environment

	update := db.WithContext(ctx).
		Model(&updated).
		Clauses(clause.Returning{}).
		Where("id = ? AND project_id = ?", record.ID, record.ProjectID).
		Updates(columns)

	if database.IsConstraintError(update.Error) {
		return model.Environment{}, fmt.Errorf("%w: database constraint violated", ErrConflict)
	}

	if update.Error != nil {
		return model.Environment{}, fmt.Errorf("update environment: %w", update.Error)
	}

	if update.RowsAffected == 0 {
		return model.Environment{}, ErrNotFound
	}

	return updated, nil
}

func recordAudit(
	ctx context.Context,
	db database.Session,
	workspaceID uuid.UUID,
	caller principal.Principal,
	environmentID uuid.UUID,
	action audit.Action,
) error {
	auditService := audit.NewService(db)

	err := auditService.Record(ctx, audit.Event{
		WorkspaceID:  workspaceID,
		ActorType:    caller.ActorType(),
		ActorID:      caller.ID,
		Action:       action,
		ResourceType: audit.ResourceEnvironment,
		ResourceID:   environmentID,
		Outcome:      model.OutcomeSuccess,
	})
	if err != nil {
		return fmt.Errorf(
			"audit environment mutation: %w",
			err,
		)
	}

	return nil
}

func logMutation(
	ctx context.Context,
	action audit.Action,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	environmentID string,
	caller principal.Principal,
) {
	slog.InfoContext(
		ctx,
		"environment mutation committed",
		"action", string(action),
		"workspace_id", workspaceID.String(),
		"project_id", projectID.String(),
		"environment_id", environmentID,
		"actor_id", caller.ID.String(),
	)
}

func toSummary(
	workspaceID uuid.UUID,
	record model.Environment,
) Summary {
	var targetID *string

	if record.DeploymentTargetID != nil {
		id := record.DeploymentTargetID.String()
		targetID = &id
	}

	return Summary{
		ID:                 record.ID.String(),
		WorkspaceID:        workspaceID.String(),
		ProjectID:          record.ProjectID.String(),
		DeploymentTargetID: targetID,
		Name:               record.Name,
		Slug:               record.Slug,
		Description:        record.Description,
		CreatedAt:          record.CreatedAt,
		UpdatedAt:          record.UpdatedAt,
		ArchivedAt:         record.ArchivedAt,
	}
}
