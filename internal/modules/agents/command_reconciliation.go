package agents

import (
	"context"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcommand"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/predicate"
)

// reconcileAgentCommands requires the caller to hold the target
// and agent row locks within the current transaction.
func reconcileAgentCommands(
	ctx context.Context,
	client *ent.Client,
	workspaceID uuid.UUID,
	agentID uuid.UUID,
	now time.Time,
	requestID uuid.UUID,
) ([]audit.Event, error) {
	records, err := client.AgentCommand.
		Query().
		Where(
			agentcommand.AgentIDEQ(agentID),
			agentcommand.StateIn(
				agentcommand.StateQueued,
				agentcommand.StateLeased,
			),
		).
		ForUpdate().
		All(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}

	events := make([]audit.Event, 0)

	for _, record := range records {
		var state agentcommand.State
		var errorCode string
		var action audit.Action

		switch {
		case !now.Before(record.ExpiresAt):
			state = agentcommand.StateExpired
			errorCode = string(protocol.CommandErrorExpired)
			action = audit.ActionAgentCommandExpired

		case record.State == agentcommand.StateLeased &&
			record.LeaseExpiresAt != nil &&
			!now.Before(*record.LeaseExpiresAt) &&
			record.AttemptCount >= record.MaxAttempts:

			state = agentcommand.StateFailed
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
			return nil, ErrUnavailable
		}

		event := systemAgentAuditEvent(
			action,
			audit.ResourceAgentCommand,
			workspaceID,
			record.ID,
			requestID,
		)

		if err := recordAudit(
			ctx,
			client,
			event,
		); err != nil {
			return nil, err
		}

		events = append(events, event)
	}

	return events, nil
}

// cancelAgentCommands closes every open command of a revoked agent. The caller
// holds the target and agent row locks and has reconciled the commands.
func cancelAgentCommands(
	ctx context.Context,
	client *ent.Client,
	workspaceID uuid.UUID,
	agentID uuid.UUID,
	userID uuid.UUID,
	now time.Time,
	requestID uuid.UUID,
) ([]audit.Event, error) {
	records, err := client.AgentCommand.
		Query().
		Where(
			agentcommand.AgentIDEQ(agentID),
			agentcommand.StateIn(
				agentcommand.StateQueued,
				agentcommand.StateLeased,
			),
		).
		ForUpdate().
		All(ctx)
	if err != nil {
		return nil, ErrUnavailable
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
			SetState(agentcommand.StateCanceled).
			SetErrorCode(CommandErrorAgentRevoked).
			SetFinishedAt(finishedAt).
			SetUpdatedAt(finishedAt).
			Exec(ctx); err != nil {
			return nil, ErrUnavailable
		}

		event := userAgentAuditEvent(
			audit.ActionAgentCommandCanceled,
			audit.ResourceAgentCommand,
			workspaceID,
			record.ID,
			userID,
			requestID,
		)

		if err := recordAudit(ctx, client, event); err != nil {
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

// CommandReconciler finishes commands of agents that no longer reach the
// queue. It needs no certificate authority, so the worker can run it.
type CommandReconciler struct {
	client *ent.Client
	now    func() time.Time
}

// NewCommandReconciler returns a reconciler on the given database.
func NewCommandReconciler(client *ent.Client) *CommandReconciler {
	return &CommandReconciler{
		client: client,
		now:    time.Now,
	}
}

// CommandReconciliationResult describes one batch of agents.
type CommandReconciliationResult struct {
	Scanned    int
	Changed    int
	NextCursor uuid.UUID
	HasMore    bool
}

// ReconcileBatch processes agents with due commands, ordered by ID after the
// cursor. A failing agent is reported but does not hold back the others.
func (r *CommandReconciler) ReconcileBatch(
	ctx context.Context,
	afterID uuid.UUID,
	limit int,
) (CommandReconciliationResult, error) {
	if limit < 1 || limit > MaxCommandReconciliationBatch {
		return CommandReconciliationResult{}, ErrInvalidInput
	}

	now := r.now().UTC().Truncate(time.Microsecond)

	records, err := r.client.Agent.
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
		return CommandReconciliationResult{}, ErrUnavailable
	}

	result := CommandReconciliationResult{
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

func (r *CommandReconciler) reconcileAgent(
	ctx context.Context,
	record *ent.Agent,
) (int, error) {
	target := record.Edges.Target
	if target == nil {
		return 0, ErrUnavailable
	}

	var events []audit.Event

	err := database.WithTx(
		ctx,
		r.client,
		func(client *ent.Client) error {
			if _, err := lockTarget(
				ctx,
				client,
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
				return ErrUnavailable
			}

			reconciled, err := reconcileAgentCommands(
				ctx,
				client,
				target.WorkspaceID,
				record.ID,
				r.now().UTC().Truncate(time.Microsecond),
				uuid.New(),
			)
			events = reconciled

			return err
		},
	)
	if err != nil {
		return 0, sanitizeError(err)
	}

	for _, event := range events {
		logCommittedMutation(ctx, event)
	}

	return len(events), nil
}

// dueCommands matches what reconcileAgentCommands would finish.
func dueCommands(now time.Time) predicate.AgentCommand {
	return agentcommand.And(
		agentcommand.StateIn(
			agentcommand.StateQueued,
			agentcommand.StateLeased,
		),
		agentcommand.Or(
			agentcommand.ExpiresAtLTE(now),
			agentcommand.And(
				agentcommand.StateEQ(agentcommand.StateLeased),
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
