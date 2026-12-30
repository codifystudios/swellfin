package commands

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/agents/internal/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcommand"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func (s *Service) EnqueueCommand(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
	agentID uuid.UUID,
	input EnqueueCommandInput,
) (CommandSummary, error) {
	if agentID == uuid.Nil {
		return CommandSummary{}, access.ErrInvalidInput
	}

	validated, err := normalizeCommandInput(input)
	if err != nil {
		return CommandSummary{}, err
	}

	requestID := access.AuditRequestID(ctx)

	var result CommandSummary
	var events []audit.Event

	err = s.g().WithTargetMutation(
		ctx,
		userID,
		workspaceID,
		targetID,
		func(
			tx database.Tx,
			target *model.DeploymentTarget,
		) error {
			txClient := tx.Ent

			record, err := txClient.Agent.
				Query().
				Where(
					agent.IDEQ(agentID),
					agent.TargetIDEQ(target.ID),
				).
				ForUpdate().
				Only(ctx)

			if ent.IsNotFound(err) {
				return access.ErrAgentNotFound
			}

			if err != nil {
				return access.ErrUnavailable
			}

			if record.RevokedAt != nil {
				return access.ErrAgentRevoked
			}

			now := s.g().Now().UTC().Truncate(time.Microsecond)

			reconciled, err := Reconcile(
				ctx,
				tx.Session,
				workspaceID,
				record.ID,
				now,
				requestID,
			)
			if err != nil {
				return err
			}

			events = append(events, reconciled...)

			count, err := txClient.AgentCommand.
				Query().
				Where(
					agentcommand.AgentIDEQ(record.ID),
					agentcommand.StateIn(
						model.CommandStateQueued,
						model.CommandStateLeased,
					),
				).
				Count(ctx)
			if err != nil {
				return access.ErrUnavailable
			}

			if count >= MaxPendingCommandsPerAgent {
				return access.ErrCommandQueueFull
			}

			command, err := txClient.AgentCommand.
				Create().
				SetAgentID(record.ID).
				SetRequestedBy(userID).
				SetKind(model.CommandKind(validated.Kind)).
				SetState(model.CommandStateQueued).
				SetAttemptCount(0).
				SetMaxAttempts(validated.MaxAttempts).
				SetCreatedAt(now).
				SetUpdatedAt(now).
				SetExpiresAt(
					now.Add(validated.TTL).
						Truncate(time.Microsecond),
				).
				Save(ctx)
			if err != nil {
				return access.ErrUnavailable
			}

			event := access.UserAuditEvent(
				audit.ActionAgentCommandQueued,
				audit.ResourceAgentCommand,
				workspaceID,
				command.ID,
				userID,
				requestID,
			)

			if err := access.RecordAudit(
				ctx,
				tx.Session,
				event,
			); err != nil {
				return err
			}

			events = append(events, event)

			result = summarizeCommand(target, command)

			return nil
		},
	)
	if err != nil {
		return CommandSummary{}, err
	}

	for _, event := range events {
		access.LogCommittedMutation(ctx, event)
	}

	return result, nil
}

func summarizeCommand(
	target *model.DeploymentTarget,
	record *ent.AgentCommand,
) CommandSummary {
	return CommandSummary{
		ID: record.ID,

		Identity: protocol.Identity{
			AgentID:     record.AgentID,
			WorkspaceID: target.WorkspaceID,
			TargetID:    target.ID,
		},

		RequestedBy:    record.RequestedBy,
		Kind:           protocol.CommandKind(record.Kind),
		State:          CommandState(record.State),
		AttemptCount:   record.AttemptCount,
		MaxAttempts:    record.MaxAttempts,
		ErrorCode:      record.ErrorCode,
		CreatedAt:      record.CreatedAt,
		UpdatedAt:      record.UpdatedAt,
		ExpiresAt:      record.ExpiresAt,
		LeaseExpiresAt: record.LeaseExpiresAt,
		FinishedAt:     record.FinishedAt,
	}
}
