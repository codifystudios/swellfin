package environments

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/environment"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/project"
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

	query := s.store.Client.Environment.
		Query().
		Where(
			environment.ProjectIDEQ(projectID),
			environment.HasProjectWith(
				project.WorkspaceIDEQ(workspaceID),
			),
		)

	if archived {
		query.Where(
			environment.ArchivedAtNotNil(),
		)
	} else {
		query.Where(
			environment.ArchivedAtIsNil(),
		)
	}

	records, err := query.
		Order(environment.BySlug()).
		All(ctx)
	if err != nil {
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

	record, err := s.store.Client.Environment.
		Query().
		Where(
			environment.IDEQ(environmentID),
			environment.ProjectIDEQ(projectID),
			environment.HasProjectWith(
				project.WorkspaceIDEQ(workspaceID),
			),
		).
		Only(ctx)

	if ent.IsNotFound(err) {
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
			txClient := tx.Ent

			validated, err := validateCreateInput(input)
			if err != nil {
				return err
			}

			record, err := txClient.Environment.
				Create().
				SetProjectID(projectID).
				SetName(validated.Name).
				SetSlug(validated.Slug).
				SetDescription(validated.Description).
				Save(ctx)

			if ent.IsConstraintError(err) {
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
		s.store.Client,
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
		txClient := tx.Ent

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
			txClient,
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

func findProject(
	ctx context.Context,
	client *ent.Client,
	workspaceID uuid.UUID,
	projectID uuid.UUID,
	lock bool,
) (*ent.Project, error) {
	query := client.Project.
		Query().
		Where(
			project.IDEQ(projectID),
			project.WorkspaceIDEQ(workspaceID),
		)

	if lock {
		query = query.ForUpdate()
	}

	record, err := query.Only(ctx)

	if ent.IsNotFound(err) {
		return nil, ErrNotFound
	}

	if err != nil {
		return nil, fmt.Errorf(
			"query environment project: %w",
			err,
		)
	}

	return record, nil
}

func findEnvironmentForMutation(
	ctx context.Context,
	client *ent.Client,
	projectID uuid.UUID,
	environmentID uuid.UUID,
) (*ent.Environment, error) {
	record, err := client.Environment.
		Query().
		Where(
			environment.IDEQ(environmentID),
			environment.ProjectIDEQ(projectID),
		).
		ForUpdate().
		Only(ctx)

	if ent.IsNotFound(err) {
		return nil, ErrNotFound
	}

	if err != nil {
		return nil, fmt.Errorf(
			"query environment for mutation: %w",
			err,
		)
	}

	return record, nil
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
	record *ent.Environment,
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
