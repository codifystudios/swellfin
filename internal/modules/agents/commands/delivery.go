package commands

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/agents/internal/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcommand"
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
			txClient := tx.Ent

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

			leased, err := txClient.AgentCommand.
				Query().
				Where(
					agentcommand.AgentIDEQ(auth.Agent.ID),
					agentcommand.StateEQ(model.CommandStateLeased),
				).
				ForUpdate().
				Only(ctx)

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

					command, err := deliveryCommand(leased)
					if err != nil {
						return err
					}

					result.Command = command

					return nil
				}

				// Retry an expired lease before taking another command.
				command, err := leaseAgentCommand(
					ctx,
					txClient,
					auth,
					session.SessionID,
					leased,
				)
				if err != nil {
					return err
				}

				result.Command = command

				return nil

			case !ent.IsNotFound(err):
				return access.ErrUnavailable
			}

			queued, err := txClient.AgentCommand.
				Query().
				Where(
					agentcommand.AgentIDEQ(auth.Agent.ID),
					agentcommand.StateEQ(model.CommandStateQueued),
					agentcommand.CreatedAtLTE(auth.Now),
				).
				Order(
					agentcommand.ByCreatedAt(),
					agentcommand.ByID(),
				).
				ForUpdate().
				First(ctx)

			if ent.IsNotFound(err) {
				return nil
			}

			if err != nil {
				return access.ErrUnavailable
			}

			command, err := leaseAgentCommand(
				ctx,
				txClient,
				auth,
				session.SessionID,
				queued,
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
	ctx context.Context,
	client *ent.Client,
	auth access.Authenticated,
	sessionID uuid.UUID,
	record *ent.AgentCommand,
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

	updated, err := client.AgentCommand.
		UpdateOne(record).
		SetState(model.CommandStateLeased).
		SetAttemptCount(record.AttemptCount + 1).
		SetDeliveryID(uuid.New()).
		SetDeliverySessionID(sessionID).
		SetLeaseExpiresAt(leaseExpiresAt).
		SetUpdatedAt(auth.Now).
		Save(ctx)
	if err != nil {
		return nil, access.ErrUnavailable
	}

	return deliveryCommand(updated)
}

func deliveryCommand(
	record *ent.AgentCommand,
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
