package operations

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river/rivertype"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/jobs"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

type operationCanceler interface {
	CancelOperationTx(
		ctx context.Context,
		tx *sql.Tx,
		operationID uuid.UUID,
		jobID int64,
	) (rivertype.JobState, error)
}

func (s *Service) Cancel(
	ctx context.Context,
	actorID uuid.UUID,
	workspaceID uuid.UUID,
	operationID uuid.UUID,
) (CancellationResult, error) {
	if operationID == uuid.Nil {
		return CancellationResult{}, ErrInvalidInput
	}

	var result CancellationResult

	err := s.store.InTx(ctx, nil, func(tx database.Tx) error {
		orm := tx.ORM.WithContext(ctx)

		if err := requireOperator(
			ctx,
			tx.Session,
			actorID,
			workspaceID,
			true,
		); err != nil {
			return err
		}

		var record model.Operation

		err := orm.
			Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
			Where("id = ? AND workspace_id = ?", operationID, workspaceID).
			Take(&record).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}

		if err != nil {
			return err
		}

		status := Status(record.Status)

		if status.IsTerminal() ||
			status == StatusCancelRequested {
			result = CancellationResult{
				Operation: toSummary(record),
				Changed:   false,
			}

			return nil
		}

		switch status {
		case StatusQueued, StatusRunning, StatusRetrying:
		default:
			return ErrConflict
		}

		canceler, ok := s.producer.(operationCanceler)
		if !ok {
			return ErrQueueUnavailable
		}

		jobState, err := canceler.CancelOperationTx(
			ctx,
			tx.SQL,
			record.ID,
			record.RiverJobID,
		)
		if err != nil {
			switch {
			case errors.Is(
				err,
				rivertype.ErrNotFound,
			):
				return ErrConflict

			case errors.Is(
				err,
				jobs.ErrOperationJobMismatch,
			):
				return ErrConflict

			case ctx.Err() != nil:
				return ctx.Err()

			default:
				return ErrQueueUnavailable
			}
		}

		now := time.Now().UTC()

		columns := map[string]any{"cancel_requested_at": now}

		switch jobState {
		case rivertype.JobStateCancelled:
			columns["status"] = model.OperationStatusCanceled
			columns["finished_at"] = now
			columns["error_code"] = ""
			columns["run_token"] = nil

		case rivertype.JobStateRunning:
			columns["status"] = model.OperationStatusCancelRequested

		default:
			return ErrConflict
		}

		updated, err := updateOperation(orm, record.ID, columns)
		if err != nil {
			return err
		}

		result = CancellationResult{
			Operation: toSummary(updated),
			Changed:   true,
		}

		return nil
	},
	)
	if err != nil {
		return CancellationResult{}, sanitizeOperationError(err)
	}

	if result.Changed {
		slog.InfoContext(
			ctx,
			"operation cancellation committed",
			"operation_id", operationID.String(),
			"workspace_id", workspaceID.String(),
			"actor_id", actorID.String(),
			"status", result.Operation.Status,
		)
	}

	return result, nil
}
