package operations

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/codify-studios/swellfin/internal/modules/workspaces"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/jobs"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func (s *Service) Create(
	ctx context.Context,
	actorID uuid.UUID,
	workspaceID uuid.UUID,
	input CreateInput,
) (CreateResult, error) {
	policy, err := input.Validate(workspaceID)
	if err != nil {
		return CreateResult{}, sanitizeOperationError(err)
	}

	var result CreateResult

	err = s.store.InTx(ctx, nil, func(tx database.Tx) error {
		orm := tx.ORM.WithContext(ctx)

		if err := requireOperator(
			ctx,
			tx.Session,
			actorID,
			workspaceID,
			false,
		); err != nil {
			return err
		}

		var owner model.Workspace

		err := orm.
			Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
			Select("id").Where("id = ?", workspaceID).
			Take(&owner).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return workspaces.ErrAccessDenied
		}

		if err != nil {
			return err
		}

		if err := requireOperator(
			ctx,
			tx.Session,
			actorID,
			workspaceID,
			true,
		); err != nil {
			return err
		}

		var existing model.Operation

		err = orm.
			Where("workspace_id = ? AND kind = ? AND idempotency_key = ?",
				workspaceID, string(input.Kind), input.IdempotencyKey).
			Take(&existing).Error
		if err == nil {
			if existing.RequestedBy == nil ||
				*existing.RequestedBy != actorID {
				return ErrConflict
			}

			result = CreateResult{
				Operation: toSummary(existing),
				Created:   false,
			}

			return nil
		}

		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}

		operationID := uuid.New()

		jobID, err := s.producer.EnqueueOperationTx(
			ctx,
			tx.SQL,
			operationID,
		)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}

			return ErrQueueUnavailable
		}

		record := model.Operation{
			ID:             operationID,
			WorkspaceID:    workspaceID,
			RequestedBy:    &actorID,
			Kind:           string(input.Kind),
			IdempotencyKey: input.IdempotencyKey,
			Status:         model.OperationStatusQueued,
			RiverJobID:     jobID,
			MaxAttempts:    policy.MaxAttempts,
			TimeoutSeconds: int(policy.Timeout / time.Second),
		}

		err = orm.Create(&record).Error
		if database.IsConstraintError(err) {
			return ErrConflict
		}

		if err != nil {
			return err
		}

		result = CreateResult{
			Operation: toSummary(record),
			Created:   true,
		}

		return nil
	},
	)
	if err != nil {
		return CreateResult{}, sanitizeOperationError(err)
	}

	if result.Created {
		slog.InfoContext(
			ctx,
			"operation queued",
			"operation_id", result.Operation.ID,
			"workspace_id", workspaceID.String(),
			"kind", input.Kind,
			"actor_id", actorID.String(),
		)
	}

	return result, nil
}

var idempotencyKeyPattern = regexp.MustCompile(
	`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`,
)

// ExecutionPolicy limits how an operation of a kind is run.
type ExecutionPolicy struct {
	MaxAttempts int
	Timeout     time.Duration
}

func policyForKind(
	kind Kind,
) (ExecutionPolicy, error) {
	switch kind {
	case KindNoop:
		return ExecutionPolicy{
			MaxAttempts: jobs.OperationMaxAttempts,
			Timeout:     30 * time.Second,
		}, nil

	default:
		return ExecutionPolicy{}, fmt.Errorf(
			"%w: unsupported operation kind",
			ErrInvalidInput,
		)
	}
}

// Validate checks a new operation and returns the policy of its kind.
func (input CreateInput) Validate(workspaceID uuid.UUID) (ExecutionPolicy, error) {
	if workspaceID == uuid.Nil {
		return ExecutionPolicy{}, fmt.Errorf(
			"%w: workspace ID is required",
			ErrInvalidInput,
		)
	}

	if !idempotencyKeyPattern.MatchString(input.IdempotencyKey) {
		return ExecutionPolicy{}, fmt.Errorf(
			"%w: invalid idempotency key",
			ErrInvalidInput,
		)
	}

	return policyForKind(input.Kind)
}
