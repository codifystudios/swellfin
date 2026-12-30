package secrets

import (
	"context"
	"errors"
	"log/slog"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/logging"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/principal"
	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

type Service struct {
	store      *database.Store
	encryption *encryption.Service
}

func NewService(
	store *database.Store,
	encryptionService *encryption.Service,
) *Service {
	return &Service{
		store:      store,
		encryption: encryptionService,
	}
}

func (s *Service) List(
	ctx context.Context,
	caller principal.Principal,
	scope Scope,
) ([]Summary, error) {
	result := make([]Summary, 0)

	err := s.withScope(
		ctx,
		caller,
		scope,
		readAccess,
		func(tx database.Tx) error {
			orm := tx.ORM.WithContext(ctx)

			var records []model.Secret

			err := scopedQuery(orm, scope).Order("name").Find(&records).Error
			if err != nil {
				return err
			}

			result, err = buildSummaries(
				ctx,
				orm,
				scope,
				records,
			)

			return err
		},
	)
	if err != nil {
		return nil, err
	}

	return result, nil
}

func (s *Service) Get(
	ctx context.Context,
	caller principal.Principal,
	scope Scope,
	secretID uuid.UUID,
) (Summary, error) {
	if secretID == uuid.Nil {
		return Summary{}, ErrInvalidInput
	}

	var result Summary

	err := s.withScope(
		ctx,
		caller,
		scope,
		readAccess,
		func(tx database.Tx) error {
			orm := tx.ORM.WithContext(ctx)

			record, err := findSecret(
				ctx,
				orm,
				scope,
				secretID,
				false,
			)
			if err != nil {
				return err
			}

			summaries, err := buildSummaries(
				ctx,
				orm,
				scope,
				[]model.Secret{record},
			)
			if err != nil {
				return err
			}

			result = summaries[0]

			return nil
		},
	)
	if err != nil {
		return Summary{}, err
	}

	return result, nil
}

// scopedQuery must only be used after successful scope authorization.
func scopedQuery(db *gorm.DB, scope Scope) *gorm.DB {
	query := db.Where("workspace_id = ?", scope.WorkspaceID)

	switch scope.Type() {
	case ScopeProject:
		return query.Where("project_id = ? AND environment_id IS NULL", scope.ProjectID)

	case ScopeEnvironment:
		return query.Where("project_id IS NULL AND environment_id = ?", scope.EnvironmentID)

	default:
		return query.Where("project_id IS NULL AND environment_id IS NULL")
	}
}

func findSecret(
	ctx context.Context,
	db *gorm.DB,
	scope Scope,
	secretID uuid.UUID,
	lock bool,
) (model.Secret, error) {
	query := scopedQuery(db.WithContext(ctx), scope).Where("id = ?", secretID)

	if lock {
		query = query.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate})
	}

	var record model.Secret

	err := query.Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return model.Secret{}, ErrNotFound
	}

	if err != nil {
		return model.Secret{}, err
	}

	return record, nil
}

// updateSecret changes the columns of a locked secret and returns it as stored.
// It reads into a new value: a column set to NULL must not keep what was loaded
// before.
func updateSecret(ctx context.Context, db *gorm.DB, secretID uuid.UUID, columns map[string]any) (model.Secret, error) {
	var updated model.Secret

	update := db.WithContext(ctx).
		Model(&updated).
		Clauses(clause.Returning{}).
		Where("id = ?", secretID).
		Updates(columns)
	if update.Error != nil {
		return model.Secret{}, update.Error
	}

	if update.RowsAffected != 1 {
		return model.Secret{}, ErrInternal
	}

	return updated, nil
}

func buildSummaries(
	ctx context.Context,
	db *gorm.DB,
	scope Scope,
	records []model.Secret,
) ([]Summary, error) {
	result := make([]Summary, 0, len(records))

	if len(records) == 0 {
		return result, nil
	}

	ids := make([]uuid.UUID, 0, len(records))

	for _, record := range records {
		ids = append(ids, record.ID)
	}

	versions, err := latestVersions(
		ctx,
		db,
		ids,
	)
	if err != nil {
		return nil, err
	}

	for _, record := range records {
		version, exists := versions[record.ID]

		if !exists || version <= 0 {
			return nil, ErrInternal
		}

		result = append(
			result,
			toSummary(scope, record, version),
		)
	}

	return result, nil
}

func latestVersions(
	ctx context.Context,
	db *gorm.DB,
	secretIDs []uuid.UUID,
) (map[uuid.UUID]int64, error) {
	result := make(map[uuid.UUID]int64)

	if len(secretIDs) == 0 {
		return result, nil
	}

	var rows []struct {
		SecretID uuid.UUID
		Max      int64
	}

	err := db.WithContext(ctx).
		Model(&model.SecretVersion{}).
		Select("secret_id, MAX(version) AS max").
		Where("secret_id IN ?", secretIDs).
		Group("secret_id").
		Scan(&rows).Error
	if err != nil {
		return nil, err
	}

	for _, row := range rows {
		result[row.SecretID] = row.Max
	}

	return result, nil
}

func toSummary(
	scope Scope,
	record model.Secret,
	version int64,
) Summary {
	var projectID *string
	var environmentID *string

	if record.ProjectID != nil {
		projectValue := record.ProjectID.String()
		projectID = &projectValue
	}

	if record.EnvironmentID != nil {
		projectValue := scope.ProjectID.String()
		environmentValue := record.EnvironmentID.String()

		projectID = &projectValue
		environmentID = &environmentValue
	}

	return Summary{
		ID:            record.ID.String(),
		WorkspaceID:   record.WorkspaceID.String(),
		ProjectID:     projectID,
		EnvironmentID: environmentID,
		Scope:         scope.Type(),
		Name:          record.Name,
		LatestVersion: version,
		CreatedAt:     record.CreatedAt,
		UpdatedAt:     record.UpdatedAt,
		DisabledAt:    record.DisabledAt,
	}
}

func ensureRequestID(ctx context.Context) context.Context {
	if logging.RequestID(ctx) == uuid.Nil {
		return logging.WithRequestID(ctx, uuid.New())
	}

	return ctx
}

func recordAudit(
	ctx context.Context,
	db database.Session,
	caller principal.Principal,
	scope Scope,
	resourceID uuid.UUID,
	action audit.Action,
) error {
	resourceType := audit.ResourceSecret

	if action == audit.ActionSecretKeyRewrapped {
		resourceType = audit.ResourceSecretVersion
	}

	return audit.NewService(db).Record(
		ctx,
		audit.Event{
			WorkspaceID:  scope.WorkspaceID,
			ActorType:    caller.ActorType(),
			ActorID:      caller.ID,
			Action:       action,
			ResourceType: resourceType,
			ResourceID:   resourceID,
			Outcome:      model.OutcomeSuccess,
		},
	)
}

func logMutation(
	ctx context.Context,
	caller principal.Principal,
	scope Scope,
	secretID string,
	action audit.Action,
) {
	slog.InfoContext(
		ctx,
		"secret mutation committed",
		"action", string(action),
		"workspace_id", scope.WorkspaceID.String(),
		"scope", string(scope.Type()),
		"secret_id", secretID,
		"actor_id", caller.ID.String(),
	)
}
