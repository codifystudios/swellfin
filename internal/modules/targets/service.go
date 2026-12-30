package targets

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
	ErrInvalidInput = errors.New("invalid deployment target input")
	ErrConflict     = errors.New("deployment target conflict")
	ErrNotFound     = errors.New("deployment target not found")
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
	return s.listByArchivalState(ctx, caller, workspaceID, false)
}

func (s *Service) ListArchived(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
) ([]Summary, error) {
	return s.listByArchivalState(ctx, caller, workspaceID, true)
}

func (s *Service) listByArchivalState(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	archived bool,
) ([]Summary, error) {
	if err := s.authorizeRead(ctx, caller, workspaceID); err != nil {
		return nil, err
	}

	query := s.store.Session().ORM.WithContext(ctx).Where("workspace_id = ?", workspaceID)

	if archived {
		query = query.Where("archived_at IS NOT NULL")
	} else {
		query = query.Where("archived_at IS NULL")
	}

	var records []model.DeploymentTarget
	if err := query.Order("slug").Find(&records).Error; err != nil {
		return nil, fmt.Errorf("query deployment targets: %w", err)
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
	targetID uuid.UUID,
) (Summary, error) {
	if targetID == uuid.Nil {
		return Summary{}, ErrInvalidInput
	}

	if err := s.authorizeRead(ctx, caller, workspaceID); err != nil {
		return Summary{}, err
	}

	record, err := findTarget(ctx, s.store.Session().ORM.WithContext(ctx), workspaceID, targetID, false)
	if err != nil {
		return Summary{}, err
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

	err := s.withMutation(
		ctx,
		caller,
		workspaceID,
		func(tx database.Tx) error {
			validated, err := validateCreateInput(input)
			if err != nil {
				return err
			}

			record := model.DeploymentTarget{
				ID:          uuid.New(),
				WorkspaceID: workspaceID,
				Name:        validated.Name,
				Slug:        validated.Slug,
				Description: validated.Description,
				Provider:    model.Provider(validated.Provider),
			}

			err = tx.ORM.WithContext(ctx).Create(&record).Error
			if database.IsConstraintError(err) {
				return fmt.Errorf("%w: database constraint violated", ErrConflict)
			}
			if err != nil {
				return fmt.Errorf("create deployment target: %w", err)
			}

			if err := recordAudit(
				ctx,
				tx.Session,
				workspaceID,
				caller,
				record.ID,
				audit.ActionTargetCreated,
			); err != nil {
				return err
			}

			result = toSummary(record)

			return nil
		},
	)
	if err != nil {
		return Summary{}, err
	}

	logMutation(ctx, audit.ActionTargetCreated, workspaceID, result.ID, caller)

	return result, nil
}

func (s *Service) authorizeRead(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
) error {
	if !caller.Valid() || workspaceID == uuid.Nil {
		return ErrInvalidInput
	}

	return s.workspaces.RequireRole(
		ctx,
		caller,
		workspaceID,
		model.RoleOwner,
		model.RoleAdmin,
		model.RoleMember,
		model.RoleViewer,
	)
}

func (s *Service) withMutation(
	ctx context.Context,
	caller principal.Principal,
	workspaceID uuid.UUID,
	fn func(database.Tx) error,
) error {
	if !caller.Valid() || workspaceID == uuid.Nil {
		return ErrInvalidInput
	}

	return s.store.InTx(ctx, nil, func(tx database.Tx) error {
		if err := workspaces.NewService(tx.Session).RequireRole(
			ctx,
			caller,
			workspaceID,
			model.RoleOwner,
			model.RoleAdmin,
		); err != nil {
			return err
		}

		return fn(tx)
	},
	)
}

func findTarget(
	ctx context.Context,
	db *gorm.DB,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
	lock bool,
) (model.DeploymentTarget, error) {
	query := db.WithContext(ctx).Where("id = ? AND workspace_id = ?", targetID, workspaceID)

	if lock {
		query = query.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate})
	}

	var record model.DeploymentTarget

	err := query.Take(&record).Error

	if errors.Is(err, gorm.ErrRecordNotFound) {
		return model.DeploymentTarget{}, ErrNotFound
	}

	if err != nil {
		return model.DeploymentTarget{}, fmt.Errorf("query deployment target: %w", err)
	}

	return record, nil
}

func recordAudit(
	ctx context.Context,
	db database.Session,
	workspaceID uuid.UUID,
	caller principal.Principal,
	targetID uuid.UUID,
	action audit.Action,
) error {
	err := audit.NewService(db).Record(ctx, audit.Event{
		WorkspaceID:  workspaceID,
		ActorType:    caller.ActorType(),
		ActorID:      caller.ID,
		Action:       action,
		ResourceType: audit.ResourceTarget,
		ResourceID:   targetID,
		Outcome:      model.OutcomeSuccess,
	})
	if err != nil {
		return fmt.Errorf("audit deployment target mutation: %w", err)
	}

	return nil
}

func logMutation(
	ctx context.Context,
	action audit.Action,
	workspaceID uuid.UUID,
	targetID string,
	caller principal.Principal,
) {
	slog.InfoContext(
		ctx,
		"deployment target mutation committed",
		"action", string(action),
		"workspace_id", workspaceID.String(),
		"deployment_target_id", targetID,
		"actor_id", caller.ID.String(),
	)
}

func toSummary(record model.DeploymentTarget) Summary {
	return Summary{
		ID:          record.ID.String(),
		WorkspaceID: record.WorkspaceID.String(),
		Name:        record.Name,
		Slug:        record.Slug,
		Description: record.Description,
		Provider:    Provider(record.Provider),
		CreatedAt:   record.CreatedAt,
		UpdatedAt:   record.UpdatedAt,
		ArchivedAt:  record.ArchivedAt,
	}
}
