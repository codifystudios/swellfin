package commands

import (
	"context"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/agents/internal/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcommand"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/predicate"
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
	client := db.Ent

	records, err := client.AgentCommand.
		Query().
		Where(
			agentcommand.AgentIDEQ(agentID),
			agentcommand.StateIn(
				model.CommandStateQueued,
				model.CommandStateLeased,
			),
		).
		ForUpdate().
		All(ctx)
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

		if err := client.AgentCommand.
			UpdateOne(record).
			SetState(state).
			SetErrorCode(errorCode).
			SetFinishedAt(now).
			SetUpdatedAt(now).
			Exec(ctx); err != nil {
			return nil, access.ErrUnavailable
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
	client := db.Ent

	records, err := client.AgentCommand.
		Query().
		Where(
			agentcommand.AgentIDEQ(agentID),
			agentcommand.StateIn(
				model.CommandStateQueued,
				model.CommandStateLeased,
			),
		).
		ForUpdate().
		All(ctx)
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

		if err := client.AgentCommand.
			UpdateOne(record).
			SetState(model.CommandStateCanceled).
			SetErrorCode(CommandErrorAgentRevoked).
			SetFinishedAt(finishedAt).
			SetUpdatedAt(finishedAt).
			Exec(ctx); err != nil {
			return nil, access.ErrUnavailable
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

	records, err := r.store.Client.Agent.
		Query().
		Where(
			agent.IDGT(afterID),
			agent.HasCommandsWith(dueCommands(now)),
		).
		Order(agent.ByID()).
		Limit(limit).
		WithTarget().
		All(ctx)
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
		result.NextCursor = record.ID
		result.Changed += changed

		if err != nil && failure == nil {
			failure = err
		}
	}

	return result, failure
}

func (r *Reconciler) reconcileAgent(
	ctx context.Context,
	record *ent.Agent,
) (int, error) {
	target := record.Edges.Target
	if target == nil {
		return 0, access.ErrUnavailable
	}

	var events []audit.Event

	err := r.store.InTx(ctx, nil, func(tx database.Tx) error {
		client := tx.Ent

		if _, err := access.LockTarget(
			ctx,
			tx.Session,
			target.WorkspaceID,
			target.ID,
		); err != nil {
			return err
		}

		if _, err := client.Agent.
			Query().
			Where(agent.IDEQ(record.ID)).
			ForUpdate().
			Only(ctx); err != nil {
			return access.ErrUnavailable
		}

		reconciled, err := Reconcile(
			ctx,
			tx.Session,
			target.WorkspaceID,
			record.ID,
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

// dueCommands matches what Reconcile would finish.
func dueCommands(now time.Time) predicate.AgentCommand {
	return agentcommand.And(
		agentcommand.StateIn(
			model.CommandStateQueued,
			model.CommandStateLeased,
		),
		agentcommand.Or(
			agentcommand.ExpiresAtLTE(now),
			agentcommand.And(
				agentcommand.StateEQ(model.CommandStateLeased),
				agentcommand.LeaseExpiresAtLTE(now),
				func(selector *sql.Selector) {
					selector.Where(sql.ColumnsGTE(
						selector.C(agentcommand.FieldAttemptCount),
						selector.C(agentcommand.FieldMaxAttempts),
					))
				},
			),
		),
	)
}
