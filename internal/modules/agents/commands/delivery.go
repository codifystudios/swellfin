package commands

import (
	"context"
	"crypto/tls"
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

func (s *Service) Poll(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.PollRequest,
) (protocol.PollResponse, error) {
	if err := request.Validate(); err != nil {
		return protocol.PollResponse{}, access.ErrInvalidInput
	}

	pollCtx, cancel := context.WithTimeout(
		ctx,
		protocol.MaxPollWait,
	)
	defer cancel()

	for {
		response, err := s.PollOnce(
			pollCtx,
			connection,
			request.Session,
		)
		if err != nil {
			if ctx.Err() != nil {
				return protocol.PollResponse{}, ctx.Err()
			}

			return protocol.PollResponse{}, err
		}

		if response.Command != nil {
			return response, nil
		}

		timer := time.NewTimer(CommandPollInterval)

		select {
		case <-pollCtx.Done():
			timer.Stop()

			if ctx.Err() != nil {
				return protocol.PollResponse{}, ctx.Err()
			}

			return protocol.PollResponse{}, nil

		case <-timer.C:
			if ctx.Err() != nil {
				return protocol.PollResponse{}, ctx.Err()
			}

			if pollCtx.Err() != nil {
				return protocol.PollResponse{}, nil
			}
		}
	}
}

// PollOnce makes one delivery attempt without waiting for a command.
func (s *Service) PollOnce(
	ctx context.Context,
	connection *tls.ConnectionState,
	session protocol.SessionRef,
) (protocol.PollResponse, error) {
	if err := session.Validate(); err != nil {
		return protocol.PollResponse{}, access.ErrInvalidInput
	}

	requestID := access.AuditRequestID(ctx)

	var result protocol.PollResponse
	var events []audit.Event

	err := s.g().WithAuthenticatedAgent(
		ctx,
		connection,
		false,
		func(
			tx database.Tx,
			auth access.Authenticated,
		) error {
			orm := tx.ORM.WithContext(ctx)

			if err := access.RequireSession(
				auth,
				session,
			); err != nil {
				return err
			}

			reconciled, err := Reconcile(
				ctx,
				tx.Session,
				auth.Target.WorkspaceID,
				auth.Agent.ID,
				auth.Now,
				requestID,
			)
			if err != nil {
				return err
			}

			events = append(events, reconciled...)

			var leased model.AgentCommand

			err = orm.
				Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
				Where("agent_id = ? AND state = ?", auth.Agent.ID, model.CommandStateLeased).
				Take(&leased).Error

			switch {
			case err == nil:
				if leased.LeaseExpiresAt == nil ||
					leased.DeliveryID == nil ||
					leased.DeliverySessionID == nil {
					return access.ErrUnavailable
				}

				if auth.Now.Before(*leased.LeaseExpiresAt) {
					if *leased.DeliverySessionID != session.SessionID {
						// Another session still owns this lease.
						return nil
					}

					command, err := deliveryCommand(&leased)
					if err != nil {
						return err
					}

					result.Command = command

					return nil
				}

				// Retry an expired lease before taking another command.
				command, err := leaseAgentCommand(
					orm,
					auth,
					session.SessionID,
					&leased,
				)
				if err != nil {
					return err
				}

				result.Command = command

				return nil

			case !errors.Is(err, gorm.ErrRecordNotFound):
				return access.ErrUnavailable
			}

			var queued model.AgentCommand

			err = orm.
				Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
				Where("agent_id = ? AND state = ? AND created_at <= ?",
					auth.Agent.ID, model.CommandStateQueued, auth.Now).
				Order("created_at, id").
				Take(&queued).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}

			if err != nil {
				return access.ErrUnavailable
			}

			command, err := leaseAgentCommand(
				orm,
				auth,
				session.SessionID,
				&queued,
			)
			if err != nil {
				return err
			}

			result.Command = command

			return nil
		},
	)
	if err != nil {
		return protocol.PollResponse{}, err
	}

	for _, event := range events {
		access.LogCommittedMutation(ctx, event)
	}

	return result, nil
}

func leaseAgentCommand(
	orm *gorm.DB,
	auth access.Authenticated,
	sessionID uuid.UUID,
	record *model.AgentCommand,
) (*protocol.Command, error) {
	if record == nil ||
		record.AgentID != auth.Agent.ID ||
		sessionID == uuid.Nil ||
		auth.Now.Before(record.CreatedAt) ||
		!auth.Now.Before(record.ExpiresAt) ||
		record.AttemptCount >= record.MaxAttempts {
		return nil, access.ErrCommandConflict
	}

	switch record.State {
	case model.CommandStateQueued:
		if record.AttemptCount != 0 {
			return nil, access.ErrUnavailable
		}

	case model.CommandStateLeased:
		if record.LeaseExpiresAt == nil ||
			auth.Now.Before(*record.LeaseExpiresAt) {
			return nil, access.ErrCommandConflict
		}

	default:
		return nil, access.ErrCommandConflict
	}

	leaseExpiresAt := auth.Now.Add(
		protocol.CommandLease,
	)

	if record.ExpiresAt.Before(leaseExpiresAt) {
		leaseExpiresAt = record.ExpiresAt
	}

	updated, err := updateCommand(orm, record.ID, map[string]any{
		"state":               model.CommandStateLeased,
		"attempt_count":       record.AttemptCount + 1,
		"delivery_id":         uuid.New(),
		"delivery_session_id": sessionID,
		"lease_expires_at":    leaseExpiresAt,
		"updated_at":          auth.Now,
	})
	if err != nil {
		return nil, err
	}

	return deliveryCommand(updated)
}

func deliveryCommand(
	record *model.AgentCommand,
) (*protocol.Command, error) {
	if record == nil ||
		record.State != model.CommandStateLeased ||
		record.DeliveryID == nil ||
		record.LeaseExpiresAt == nil {
		return nil, access.ErrUnavailable
	}

	command := &protocol.Command{
		ID:             record.ID,
		DeliveryID:     *record.DeliveryID,
		Kind:           protocol.CommandKind(record.Kind),
		LeaseExpiresAt: *record.LeaseExpiresAt,
	}

	if err := command.Validate(); err != nil {
		return nil, access.ErrUnavailable
	}

	return command, nil
}
