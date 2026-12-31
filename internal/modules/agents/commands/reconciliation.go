package commands

import (
	"context"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm/clause"

	"github.com/codify-studios/swellfin/internal/modules/agents/internal/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

// Reconcile requires the caller to hold the target
// and agent row locks within the current transaction.
func Reconcile(
	ctx context.Context,
	db database.Session,
	workspaceID uuid.UUID,
	agentID uuid.UUID,
	now time.Time,
	requestID uuid.UUID,
) ([]audit.Event, error) {
	orm := db.ORM.WithContext(ctx)

	var records []model.AgentCommand

	err := orm.
		Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
		Where("agent_id = ? AND state IN ?", agentID, openStates()).
		Find(&records).Error
	if err != nil {
		return nil, access.ErrUnavailable
	}

	events := make([]audit.Event, 0)

	for _, record := range records {
		var state model.CommandState
		var errorCode string
		var action audit.Action

		switch {
		case !now.Before(record.ExpiresAt):
			state = model.CommandStateExpired
			errorCode = string(protocol.CommandErrorExpired)
			action = audit.ActionAgentCommandExpired

		case record.State == model.CommandStateLeased &&
			record.LeaseExpiresAt != nil &&
			!now.Before(*record.LeaseExpiresAt) &&
			record.AttemptCount >= record.MaxAttempts:

			state = model.CommandStateFailed
			errorCode = CommandErrorDeliveryExhausted
			action = audit.ActionAgentCommandFailed

		default:
			continue
		}

		_, err := updateCommand(orm, record.ID, map[string]any{
			"state":       state,
			"error_code":  errorCode,
			"finished_at": now,
			"updated_at":  now,
		})
		if err != nil {
			return nil, err
		}

		event := access.SystemAuditEvent(
			action,
			audit.ResourceAgentCommand,
			workspaceID,
			record.ID,
			requestID,
		)

		if err := access.RecordAudit(
			ctx,
			db,
			event,
		); err != nil {
			return nil, err
		}

		events = append(events, event)
	}

	return events, nil
}

// Cancel closes every open command of a revoked agent. The caller
// holds the target and agent row locks and has reconciled the commands.
func Cancel(
	ctx context.Context,
	db database.Session,
	workspaceID uuid.UUID,
	agentID uuid.UUID,
	userID uuid.UUID,
	now time.Time,
	requestID uuid.UUID,
) ([]audit.Event, error) {
	orm := db.ORM.WithContext(ctx)

	var records []model.AgentCommand

	err := orm.
		Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
		Where("agent_id = ? AND state IN ?", agentID, openStates()).
		Find(&records).Error
	if err != nil {
		return nil, access.ErrUnavailable
	}

	events := make([]audit.Event, 0, len(records))

	for _, record := range records {
		// Clock skew between instances must not block a revocation.
		finishedAt := now
		if finishedAt.Before(record.CreatedAt) {
			finishedAt = record.CreatedAt
		}

		_, err := updateCommand(orm, record.ID, map[string]any{
			"state":       model.CommandStateCanceled,
			"error_code":  CommandErrorAgentRevoked,
			"finished_at": finishedAt,
			"updated_at":  finishedAt,
		})
		if err != nil {
			return nil, err
		}

		event := access.UserAuditEvent(
			audit.ActionAgentCommandCanceled,
			audit.ResourceAgentCommand,
			workspaceID,
			record.ID,
			userID,
			requestID,
		)

		if err := access.RecordAudit(ctx, db, event); err != nil {
			return nil, err
		}

		events = append(events, event)
	}

	return events, nil
}

const (
	CommandReconciliationInterval = 30 * time.Second
	CommandReconciliationBatch    = 50
	MaxCommandReconciliationBatch = 100
)

// Reconciler finishes commands of agents that no longer reach the
// queue. It needs no certificate authority, so the worker can run it.
type Reconciler struct {
	store *database.Store
	Now   func() time.Time
}

// NewReconciler returns a reconciler on the given database.
func NewReconciler(store *database.Store) *Reconciler {
	return &Reconciler{
		store: store,
		Now:   time.Now,
	}
}

// ReconciliationResult describes one batch of agents.
type ReconciliationResult struct {
	Scanned    int
	Changed    int
	NextCursor uuid.UUID
	HasMore    bool
}

// ReconcileBatch processes agents with due commands, ordered by ID after the
// cursor. A failing agent is reported but does not hold back the others.
func (r *Reconciler) ReconcileBatch(
	ctx context.Context,
	afterID uuid.UUID,
	limit int,
) (ReconciliationResult, error) {
	if limit < 1 || limit > MaxCommandReconciliationBatch {
		return ReconciliationResult{}, access.ErrInvalidInput
	}

	now := r.Now().UTC().Truncate(time.Microsecond)

	var records []dueAgent

	// An agent counts once, however many of its commands are due.
	err := r.store.Session().ORM.WithContext(ctx).
		Table("agents").
		Select("agents.id AS agent_id, agents.target_id, deployment_targets.workspace_id").
		Joins("JOIN deployment_targets ON deployment_targets.id = agents.target_id").
		Where("agents.id > ?", afterID).
		Where(dueAgentCondition, openStates(), now, model.CommandStateLeased, now).
		Order("agents.id").
		Limit(limit).
		Scan(&records).Error
	if err != nil {
		return ReconciliationResult{}, access.ErrUnavailable
	}

	result := ReconciliationResult{
		NextCursor: afterID,
		HasMore:    len(records) == limit,
	}

	var failure error

	for _, record := range records {
		changed, err := r.reconcileAgent(ctx, record)
		if ctx.Err() != nil {
			return result, ctx.Err()
		}

		result.Scanned++
		result.NextCursor = record.AgentID
		result.Changed += changed

		if err != nil && failure == nil {
			failure = err
		}
	}

	return result, failure
}

func (r *Reconciler) reconcileAgent(
	ctx context.Context,
	record dueAgent,
) (int, error) {
	var events []audit.Event

	err := r.store.InTx(ctx, nil, func(tx database.Tx) error {
		if _, err := access.LockTarget(
			ctx,
			tx.Session,
			record.WorkspaceID,
			record.TargetID,
		); err != nil {
			return err
		}

		var agent model.Agent

		err := tx.ORM.WithContext(ctx).
			Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
			Where("id = ?", record.AgentID).
			Take(&agent).Error
		if err != nil {
			return access.ErrUnavailable
		}

		reconciled, err := Reconcile(
			ctx,
			tx.Session,
			record.WorkspaceID,
			record.AgentID,
			r.Now().UTC().Truncate(time.Microsecond),
			uuid.New(),
		)
		events = reconciled

		return err
	},
	)
	if err != nil {
		return 0, access.SanitizeError(err)
	}

	for _, event := range events {
		access.LogCommittedMutation(ctx, event)
	}

	return len(events), nil
}

// dueAgent is an agent with commands to finish.
type dueAgent struct {
	AgentID     uuid.UUID
	TargetID    uuid.UUID
	WorkspaceID uuid.UUID
}

// dueAgentCondition matches what Reconcile would finish.
const dueAgentCondition = `EXISTS (
	SELECT 1 FROM agent_commands
	WHERE agent_commands.agent_id = agents.id
		AND agent_commands.state IN ?
		AND (
			agent_commands.expires_at <= ?
			OR (
				agent_commands.state = ?
				AND agent_commands.lease_expires_at <= ?
				AND agent_commands.attempt_count >= agent_commands.max_attempts
			)
		)
)`
