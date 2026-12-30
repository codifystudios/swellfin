package operations

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

type operationEnqueuer interface {
	EnqueueOperationTx(
		ctx context.Context,
		tx *sql.Tx,
		operationID uuid.UUID,
	) (int64, error)
}

type Service struct {
	store    *database.Store
	producer operationEnqueuer
}

func NewService(
	store *database.Store,
	producer operationEnqueuer,
) (*Service, error) {
	if store == nil ||
		store.SQLDB() == nil {
		return nil, ErrOperationFailed
	}

	if producer == nil {
		return nil, ErrQueueUnavailable
	}

	return &Service{
		store:    store,
		producer: producer,
	}, nil
}

func (s *Service) Get(
	ctx context.Context,
	actorID uuid.UUID,
	workspaceID uuid.UUID,
	operationID uuid.UUID,
) (Summary, error) {
	if operationID == uuid.Nil {
		return Summary{}, ErrInvalidInput
	}

	if err := requireOperator(
		ctx,
		s.store.Session(),
		actorID,
		workspaceID,
		false,
	); err != nil {
		return Summary{}, sanitizeOperationError(err)
	}

	var record model.Operation

	err := s.store.Session().ORM.WithContext(ctx).
		Where("id = ? AND workspace_id = ?", operationID, workspaceID).
		Take(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Summary{}, ErrNotFound
	}

	if err != nil {
		return Summary{}, sanitizeOperationError(err)
	}

	return toSummary(record), nil
}

func requireOperator(
	ctx context.Context,
	db database.Session,
	actorID uuid.UUID,
	workspaceID uuid.UUID,
	lock bool,
) error {
	if actorID == uuid.Nil || workspaceID == uuid.Nil {
		return workspaces.ErrAccessDenied
	}

	query := db.ORM.WithContext(ctx).Where("user_id = ? AND workspace_id = ?", actorID, workspaceID)

	if lock {
		query = query.Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate})
	}

	var membership model.WorkspaceMembership

	err := query.Take(&membership).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return workspaces.ErrAccessDenied
	}

	if err != nil {
		return err
	}

	switch membership.Role {
	case model.RoleOwner,
		model.RoleAdmin:
		return nil

	default:
		return workspaces.ErrAccessDenied
	}
}

// updateOperation changes the columns of a locked operation and returns it as
// stored. It reads into a new value: a column set to NULL must not keep what was
// loaded before.
func updateOperation(db *gorm.DB, operationID uuid.UUID, columns map[string]any) (model.Operation, error) {
	var updated model.Operation

	update := db.Model(&updated).
		Clauses(clause.Returning{}).
		Where("id = ?", operationID).
		Updates(columns)
	if update.Error != nil {
		return model.Operation{}, update.Error
	}

	if update.RowsAffected != 1 {
		return model.Operation{}, ErrOperationFailed
	}

	return updated, nil
}

func toSummary(record model.Operation) Summary {
	var requestedBy *string

	if record.RequestedBy != nil {
		value := record.RequestedBy.String()
		requestedBy = &value
	}

	return Summary{
		ID:                record.ID.String(),
		WorkspaceID:       record.WorkspaceID.String(),
		RequestedBy:       requestedBy,
		Kind:              Kind(record.Kind),
		Status:            Status(record.Status),
		AttemptCount:      record.AttemptCount,
		MaxAttempts:       record.MaxAttempts,
		TimeoutSeconds:    record.TimeoutSeconds,
		ErrorCode:         record.ErrorCode,
		CreatedAt:         record.CreatedAt,
		UpdatedAt:         record.UpdatedAt,
		StartedAt:         record.StartedAt,
		FinishedAt:        record.FinishedAt,
		CancelRequestedAt: record.CancelRequestedAt,
	}
}

func sanitizeOperationError(err error) error {
	if err == nil {
		return nil
	}

	for _, known := range []error{
		ErrInvalidInput,
		ErrNotFound,
		ErrConflict,
		ErrQueueUnavailable,
		ErrStaleExecution,
		ErrOperationFailed,
		workspaces.ErrAccessDenied,
		context.Canceled,
		context.DeadlineExceeded,
	} {
		if errors.Is(err, known) {
			return known
		}
	}

	return ErrOperationFailed
}
