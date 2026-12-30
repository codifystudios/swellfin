package secrets

import (
	"context"
	"log/slog"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/secret"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/secretversion"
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
			txClient := tx.Ent

			records, err := scopedQuery(
				txClient,
				scope,
			).
				Order(secret.ByName()).
				All(ctx)
			if err != nil {
				return err
			}

			result, err = buildSummaries(
				ctx,
				txClient,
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
			txClient := tx.Ent

			record, err := findSecret(
				ctx,
				txClient,
				scope,
				secretID,
				false,
			)
			if err != nil {
				return err
			}

			summaries, err := buildSummaries(
				ctx,
				txClient,
				scope,
				[]*ent.Secret{record},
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
func scopedQuery(
	client *ent.Client,
	scope Scope,
) *ent.SecretQuery {
	query := client.Secret.
		Query().
		Where(
			secret.WorkspaceIDEQ(scope.WorkspaceID),
		)

	switch scope.Type() {
	case ScopeProject:
		return query.Where(
			secret.ProjectIDEQ(scope.ProjectID),
			secret.EnvironmentIDIsNil(),
		)

	case ScopeEnvironment:
		return query.Where(
			secret.ProjectIDIsNil(),
			secret.EnvironmentIDEQ(scope.EnvironmentID),
		)

	default:
		return query.Where(
			secret.ProjectIDIsNil(),
			secret.EnvironmentIDIsNil(),
		)
	}
}

func findSecret(
	ctx context.Context,
	client *ent.Client,
	scope Scope,
	secretID uuid.UUID,
	lock bool,
) (*ent.Secret, error) {
	query := scopedQuery(
		client,
		scope,
	).
		Where(secret.IDEQ(secretID))

	if lock {
		query = query.ForUpdate()
	}

	record, err := query.Only(ctx)

	if ent.IsNotFound(err) {
		return nil, ErrNotFound
	}

	if err != nil {
		return nil, err
	}

	return record, nil
}

func buildSummaries(
	ctx context.Context,
	client *ent.Client,
	scope Scope,
	records []*ent.Secret,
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
		client,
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
	client *ent.Client,
	secretIDs []uuid.UUID,
) (map[uuid.UUID]int64, error) {
	result := make(map[uuid.UUID]int64)

	if len(secretIDs) == 0 {
		return result, nil
	}

	var rows []struct {
		SecretID uuid.UUID `json:"secret_id"`
		Max      int64     `json:"max"`
	}

	err := client.SecretVersion.
		Query().
		Where(
			secretversion.SecretIDIn(secretIDs...),
		).
		GroupBy(secretversion.FieldSecretID).
		Aggregate(
			ent.Max(secretversion.FieldVersion),
		).
		Scan(ctx, &rows)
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
	record *ent.Secret,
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
