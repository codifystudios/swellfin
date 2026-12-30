package agents

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/codify-studios/swellfin/internal/modules/agents/internal/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security"
)

func (s *Service) CreateEnrollmentToken(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
	ttl time.Duration,
) (CreateEnrollmentTokenResult, error) {
	if ttl == 0 {
		ttl = DefaultEnrollmentTokenTTL
	}

	if ttl < time.Second || ttl > MaxEnrollmentTokenTTL {
		return CreateEnrollmentTokenResult{}, ErrInvalidInput
	}

	var result CreateEnrollmentTokenResult

	events := make([]audit.Event, 0, 2)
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

			enrolled, err := targetEnrolled(orm, target.ID)
			if err != nil {
				return ErrUnavailable
			}

			if enrolled {
				return ErrAgentAlreadyEnrolled
			}

			now := s.guard.Now().UTC().Truncate(time.Microsecond)

			var previous model.AgentEnrollmentToken

			err = orm.
				Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
				Where("target_id = ? AND consumed_at IS NULL AND revoked_at IS NULL", target.ID).
				Take(&previous).Error
			if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrUnavailable
			}

			if err == nil {
				if _, err := revokeToken(orm, &previous, now); err != nil {
					return err
				}

				event := enrollmentTokenAuditEvent(
					audit.ActionAgentEnrollmentTokenRevoked,
					target,
					previous.ID,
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

			token, digest := security.GenerateEnrollmentToken()

			record := &model.AgentEnrollmentToken{
				ID:        uuid.New(),
				TargetID:  target.ID,
				CreatedBy: userID,
				TokenHash: digest[:],
				CreatedAt: now,
				ExpiresAt: now.Add(ttl),
			}
			if err := orm.Create(record).Error; err != nil {
				return ErrUnavailable
			}

			event := enrollmentTokenAuditEvent(
				audit.ActionAgentEnrollmentTokenCreated,
				target,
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

			result = CreateEnrollmentTokenResult{
				Metadata: enrollmentTokenSummary(
					target,
					record,
				),
				Token: token,
			}

			return nil
		},
	)
	if err != nil {
		return CreateEnrollmentTokenResult{}, err
	}

	for _, event := range events {
		access.LogCommittedMutation(ctx, event)
	}

	return result, nil
}

func (s *Service) RevokeEnrollmentToken(
	ctx context.Context,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
	tokenID uuid.UUID,
) (EnrollmentTokenSummary, error) {
	if tokenID == uuid.Nil {
		return EnrollmentTokenSummary{}, ErrInvalidInput
	}

	var result EnrollmentTokenSummary
	var event *audit.Event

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

			record := &model.AgentEnrollmentToken{}

			err := orm.
				Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
				Where("id = ? AND target_id = ?", tokenID, target.ID).
				Take(record).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrInvalidEnrollmentToken
			}

			if err != nil {
				return ErrUnavailable
			}

			if record.ConsumedAt != nil {
				return ErrInvalidEnrollmentToken
			}

			if record.RevokedAt != nil {
				result = enrollmentTokenSummary(
					target,
					record,
				)

				return nil
			}

			now := s.guard.Now().UTC().Truncate(time.Microsecond)

			record, err = revokeToken(orm, record, now)
			if err != nil {
				return err
			}

			auditEvent := enrollmentTokenAuditEvent(
				audit.ActionAgentEnrollmentTokenRevoked,
				target,
				record.ID,
				userID,
				requestID,
			)

			if err := access.RecordAudit(
				ctx,
				tx.Session,
				auditEvent,
			); err != nil {
				return err
			}

			event = &auditEvent

			result = enrollmentTokenSummary(
				target,
				record,
			)

			return nil
		},
	)
	if err != nil {
		return EnrollmentTokenSummary{}, err
	}

	if event != nil {
		access.LogCommittedMutation(ctx, *event)
	}

	return result, nil
}

func revokeToken(
	orm *gorm.DB,
	record *model.AgentEnrollmentToken,
	now time.Time,
) (*model.AgentEnrollmentToken, error) {
	if record.ConsumedAt != nil {
		return nil, ErrInvalidEnrollmentToken
	}

	if record.RevokedAt != nil {
		return record, nil
	}

	if now.Before(record.CreatedAt) {
		return nil, ErrUnavailable
	}

	var updated model.AgentEnrollmentToken

	update := orm.Model(&updated).
		Clauses(clause.Returning{}).
		Where("id = ?", record.ID).
		Updates(map[string]any{"revoked_at": now})
	if update.Error != nil || update.RowsAffected != 1 {
		return nil, ErrUnavailable
	}

	return &updated, nil
}

// targetEnrolled reports whether the target has an agent that is not revoked.
func targetEnrolled(orm *gorm.DB, targetID uuid.UUID) (bool, error) {
	var count int64

	err := orm.Model(&model.Agent{}).Where("target_id = ? AND revoked_at IS NULL", targetID).Count(&count).Error

	return count > 0, err
}

func enrollmentTokenSummary(
	target *model.DeploymentTarget,
	record *model.AgentEnrollmentToken,
) EnrollmentTokenSummary {
	return EnrollmentTokenSummary{
		ID:          record.ID,
		WorkspaceID: target.WorkspaceID,
		TargetID:    record.TargetID,
		CreatedBy:   record.CreatedBy,
		CreatedAt:   record.CreatedAt,
		ExpiresAt:   record.ExpiresAt,
		ConsumedAt:  record.ConsumedAt,
		RevokedAt:   record.RevokedAt,
	}
}

func enrollmentTokenAuditEvent(
	action audit.Action,
	target *model.DeploymentTarget,
	tokenID uuid.UUID,
	userID uuid.UUID,
	requestID uuid.UUID,
) audit.Event {
	return audit.Event{
		WorkspaceID:  target.WorkspaceID,
		ActorType:    model.ActorTypeUser,
		ActorID:      userID,
		Action:       action,
		ResourceType: audit.ResourceAgentEnrollmentToken,
		ResourceID:   tokenID,
		Outcome:      model.OutcomeSuccess,
		RequestID:    requestID,
	}
}
