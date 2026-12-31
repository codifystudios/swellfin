package commands

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/codify-studios/swellfin/internal/modules/agents/internal/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/database"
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
			orm := tx.ORM.WithContext(ctx)

			var record model.Agent

			err := orm.
				Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
				Where("id = ? AND target_id = ?", agentID, target.ID).
				Take(&record).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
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

			var count int64

			err = orm.Model(&model.AgentCommand{}).
				Where("agent_id = ? AND state IN ?", record.ID, openStates()).
				Count(&count).Error
			if err != nil {
				return access.ErrUnavailable
			}

			if count >= MaxPendingCommandsPerAgent {
				return access.ErrCommandQueueFull
			}

			command := &model.AgentCommand{
				ID:          uuid.New(),
				AgentID:     record.ID,
				RequestedBy: userID,
				Kind:        model.CommandKind(validated.Kind),
				State:       model.CommandStateQueued,
				MaxAttempts: validated.MaxAttempts,
				CreatedAt:   now,
				UpdatedAt:   now,
				ExpiresAt:   now.Add(validated.TTL).Truncate(time.Microsecond),
			}
			if err := orm.Create(command).Error; err != nil {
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
	record *model.AgentCommand,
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

// openStates are the states of commands that can still change.
func openStates() []model.CommandState {
	return []model.CommandState{model.CommandStateQueued, model.CommandStateLeased}
}

// updateCommand changes the columns of a locked command and returns it as
// stored.
func updateCommand(orm *gorm.DB, commandID uuid.UUID, columns map[string]any) (*model.AgentCommand, error) {
	var updated model.AgentCommand

	update := orm.Model(&updated).
		Clauses(clause.Returning{}).
		Where("id = ?", commandID).
		Updates(columns)
	if update.Error != nil || update.RowsAffected != 1 {
		return nil, access.ErrUnavailable
	}

	return &updated, nil
}
