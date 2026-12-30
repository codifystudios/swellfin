package agents

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents/internal/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentenrollmenttoken"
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
			target *ent.DeploymentTarget,
		) error {
			txClient := tx.Ent

			enrolled, err := txClient.Agent.
				Query().
				Where(
					agent.TargetIDEQ(target.ID),
					agent.RevokedAtIsNil(),
				).
				Exist(ctx)
			if err != nil {
				return ErrUnavailable
			}

			if enrolled {
				return ErrAgentAlreadyEnrolled
			}

			now := s.guard.Now().UTC().Truncate(time.Microsecond)

			previous, err := txClient.AgentEnrollmentToken.
				Query().
				Where(
					agentenrollmenttoken.TargetIDEQ(target.ID),
					agentenrollmenttoken.ConsumedAtIsNil(),
					agentenrollmenttoken.RevokedAtIsNil(),
				).
				ForUpdate().
				Only(ctx)

			if err != nil && !ent.IsNotFound(err) {
				return ErrUnavailable
			}

			if previous != nil {
				if _, err := revokeToken(
					ctx,
					txClient,
					previous,
					now,
				); err != nil {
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

			record, err := txClient.AgentEnrollmentToken.
				Create().
				SetTargetID(target.ID).
				SetCreatedBy(userID).
				SetTokenHash(digest[:]).
				SetCreatedAt(now).
				SetExpiresAt(now.Add(ttl)).
				Save(ctx)
			if err != nil {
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
			target *ent.DeploymentTarget,
		) error {
			txClient := tx.Ent

			record, err := txClient.AgentEnrollmentToken.
				Query().
				Where(
					agentenrollmenttoken.IDEQ(tokenID),
					agentenrollmenttoken.TargetIDEQ(target.ID),
				).
				ForUpdate().
				Only(ctx)

			if ent.IsNotFound(err) {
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

			record, err = revokeToken(
				ctx,
				txClient,
				record,
				now,
			)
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
	ctx context.Context,
	txClient *ent.Client,
	record *ent.AgentEnrollmentToken,
	now time.Time,
) (*ent.AgentEnrollmentToken, error) {
	if record.ConsumedAt != nil {
		return nil, ErrInvalidEnrollmentToken
	}

	if record.RevokedAt != nil {
		return record, nil
	}

	if now.Before(record.CreatedAt) {
		return nil, ErrUnavailable
	}

	updated, err := txClient.AgentEnrollmentToken.
		UpdateOneID(record.ID).
		SetRevokedAt(now).
		Save(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}

	return updated, nil
}

func enrollmentTokenSummary(
	target *ent.DeploymentTarget,
	record *ent.AgentEnrollmentToken,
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
	target *ent.DeploymentTarget,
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
