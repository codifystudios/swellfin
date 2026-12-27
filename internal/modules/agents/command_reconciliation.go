package agents

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcommand"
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
