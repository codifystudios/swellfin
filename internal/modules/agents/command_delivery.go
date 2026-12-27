package agents

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcommand"
)

func (s *Service) Poll(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.PollRequest,
) (protocol.PollResponse, error) {
	if err := request.Validate(); err != nil {
		return protocol.PollResponse{}, ErrInvalidInput
	}

	pollCtx, cancel := context.WithTimeout(
		ctx,
		protocol.MaxPollWait,
	)
	defer cancel()

	for {
		response, err := s.pollCommandOnce(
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

func (s *Service) pollCommandOnce(
	ctx context.Context,
	connection *tls.ConnectionState,
	session protocol.SessionRef,
) (protocol.PollResponse, error) {
	if err := session.Validate(); err != nil {
		return protocol.PollResponse{}, ErrInvalidInput
	}

	requestID := auditRequestID(ctx)

	var result protocol.PollResponse
	var events []audit.Event

	err := s.withAuthenticatedAgent(
		ctx,
		connection,
		false,
		func(
			txClient *ent.Client,
			auth authenticatedAgent,
		) error {
			if err := requireSession(
				auth,
				session,
			); err != nil {
				return err
			}

			reconciled, err := reconcileAgentCommands(
				ctx,
				txClient,
				auth.target.WorkspaceID,
				auth.agent.ID,
				auth.now,
				requestID,
			)
			if err != nil {
				return err
			}

			events = append(events, reconciled...)

			leased, err := txClient.AgentCommand.
				Query().
				Where(
					agentcommand.AgentIDEQ(auth.agent.ID),
					agentcommand.StateEQ(agentcommand.StateLeased),
				).
				ForUpdate().
				Only(ctx)

			switch {
			case err == nil:
				if leased.LeaseExpiresAt == nil ||
					leased.DeliveryID == nil ||
					leased.DeliverySessionID == nil {
					return ErrUnavailable
				}

				if auth.now.Before(*leased.LeaseExpiresAt) {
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
				return ErrUnavailable
			}

			queued, err := txClient.AgentCommand.
				Query().
				Where(
					agentcommand.AgentIDEQ(auth.agent.ID),
					agentcommand.StateEQ(agentcommand.StateQueued),
					agentcommand.CreatedAtLTE(auth.now),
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
				return ErrUnavailable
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
		logCommittedMutation(ctx, event)
	}

	return result, nil
}

func leaseAgentCommand(
	ctx context.Context,
	client *ent.Client,
	auth authenticatedAgent,
	sessionID uuid.UUID,
	record *ent.AgentCommand,
) (*protocol.Command, error) {
	if record == nil ||
		record.AgentID != auth.agent.ID ||
		sessionID == uuid.Nil ||
		auth.now.Before(record.CreatedAt) ||
		!auth.now.Before(record.ExpiresAt) ||
		record.AttemptCount >= record.MaxAttempts {
		return nil, ErrCommandConflict
	}

	switch record.State {
	case agentcommand.StateQueued:
		if record.AttemptCount != 0 {
			return nil, ErrUnavailable
		}

	case agentcommand.StateLeased:
		if record.LeaseExpiresAt == nil ||
			auth.now.Before(*record.LeaseExpiresAt) {
			return nil, ErrCommandConflict
		}

	default:
		return nil, ErrCommandConflict
	}

	leaseExpiresAt := auth.now.Add(
		protocol.CommandLease,
	)

	if record.ExpiresAt.Before(leaseExpiresAt) {
		leaseExpiresAt = record.ExpiresAt
	}

	updated, err := client.AgentCommand.
		UpdateOne(record).
		SetState(agentcommand.StateLeased).
		SetAttemptCount(record.AttemptCount + 1).
		SetDeliveryID(uuid.New()).
		SetDeliverySessionID(sessionID).
		SetLeaseExpiresAt(leaseExpiresAt).
		SetUpdatedAt(auth.now).
		Save(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}

	return deliveryCommand(updated)
}

func deliveryCommand(
	record *ent.AgentCommand,
) (*protocol.Command, error) {
	if record == nil ||
		record.State != agentcommand.StateLeased ||
		record.DeliveryID == nil ||
		record.LeaseExpiresAt == nil {
		return nil, ErrUnavailable
	}

	command := &protocol.Command{
		ID:             record.ID,
		DeliveryID:     *record.DeliveryID,
		Kind:           protocol.CommandKind(record.Kind),
		LeaseExpiresAt: *record.LeaseExpiresAt,
	}

	if err := command.Validate(); err != nil {
		return nil, ErrUnavailable
	}

	return command, nil
}
