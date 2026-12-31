package agents

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/codify-studios/swellfin/internal/modules/agents/commands"
	"github.com/codify-studios/swellfin/internal/modules/agents/internal/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func (s *Service) RevokeAgent(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
	agentID uuid.UUID,
) (AgentSummary, error) {
	if agentID == uuid.Nil {
		return AgentSummary{}, ErrInvalidInput
	}

	var result AgentSummary
	var events []audit.Event

	requestID := access.AuditRequestID(ctx)

	err := s.g().WithTargetMutation(
		ctx,
		userID,
		workspaceID,
		targetID,
		func(
			tx database.Tx,
			target *model.DeploymentTarget,
		) error {
			orm := tx.ORM.WithContext(ctx)

			record := &model.Agent{}

			err := orm.
				Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
				Where("id = ? AND target_id = ?", agentID, target.ID).
				Take(record).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrAgentNotFound
			}
			if err != nil {
				return ErrUnavailable
			}

			if record.RevokedAt != nil {
				result = summarizeAgent(target, record)
				return nil
			}

			now := s.guard.Now().UTC().Truncate(time.Microsecond)

			var credentials []model.AgentCredential

			err = orm.
				Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
				Where("agent_id = ? AND state IN ?", record.ID,
					[]model.CredentialState{model.CredentialStateActive, model.CredentialStatePending}).
				Find(&credentials).Error
			if err != nil {
				return ErrUnavailable
			}

			for _, credential := range credentials {
				if err := revokeCredential(orm, credential.ID, now); err != nil {
					return err
				}

				event := access.UserAuditEvent(
					audit.ActionAgentCredentialRevoked,
					audit.ResourceAgentCredential,
					workspaceID,
					credential.ID,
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
			}

			var tokens []model.AgentEnrollmentToken

			err = orm.
				Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
				Where("target_id = ? AND consumed_at IS NULL AND revoked_at IS NULL", target.ID).
				Find(&tokens).Error
			if err != nil {
				return ErrUnavailable
			}

			for _, token := range tokens {
				if _, err := revokeToken(orm, &token, now); err != nil {
					return err
				}

				event := access.UserAuditEvent(
					audit.ActionAgentEnrollmentTokenRevoked,
					audit.ResourceAgentEnrollmentToken,
					workspaceID,
					token.ID,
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
			}

			// Commands that already ran out keep their own final state.
			reconciled, err := commands.Reconcile(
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

			canceled, err := commands.Cancel(
				ctx,
				tx.Session,
				workspaceID,
				record.ID,
				userID,
				now,
				requestID,
			)
			if err != nil {
				return err
			}

			events = append(events, reconciled...)
			events = append(events, canceled...)

			revoked := &model.Agent{}

			update := orm.Model(revoked).
				Clauses(clause.Returning{}).
				Where("id = ?", record.ID).
				Updates(map[string]any{
					"revoked_at":         now,
					"updated_at":         now,
					"session_id":         nil,
					"protocol_version":   nil,
					"session_started_at": nil,
				})
			if update.Error != nil || update.RowsAffected != 1 {
				return ErrUnavailable
			}

			record = revoked

			event := access.UserAuditEvent(
				audit.ActionAgentRevoked,
				audit.ResourceAgent,
				workspaceID,
				record.ID,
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

			result = summarizeAgent(target, record)

			return nil
		},
	)
	if err != nil {
		return AgentSummary{}, err
	}

	for _, event := range events {
		access.LogCommittedMutation(ctx, event)
	}

	return result, nil
}

func summarizeAgent(
	target *model.DeploymentTarget,
	record *model.Agent,
) AgentSummary {
	var version *protocol.Version

	if record.ProtocolVersion != nil {
		value := protocol.Version(*record.ProtocolVersion)
		version = &value
	}

	return AgentSummary{
		Identity: protocol.Identity{
			AgentID:     record.ID,
			WorkspaceID: target.WorkspaceID,
			TargetID:    target.ID,
		},
		ProtocolVersion:  version,
		AgentVersion:     record.AgentVersion,
		SessionStartedAt: record.SessionStartedAt,
		LastSeenAt:       record.LastSeenAt,
		CreatedAt:        record.CreatedAt,
		UpdatedAt:        record.UpdatedAt,
		RevokedAt:        record.RevokedAt,
	}
}
