package commands

import (
	"context"
	"crypto/tls"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/agents/internal/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcommand"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

// SubmitCommandResult records the outcome of a leased command. Repeating an
// accepted result is acknowledged without changing anything.
func (s *Service) SubmitCommandResult(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.CommandResultRequest,
) (protocol.CommandResultResponse, error) {
	if err := request.Validate(); err != nil {
		return protocol.CommandResultResponse{}, access.ErrInvalidInput
	}

	requestID := access.AuditRequestID(ctx)

	var committed *audit.Event

	err := s.g().WithAuthenticatedAgent(
		ctx,
		connection,
		false,
		func(
			tx database.Tx,
			auth access.Authenticated,
		) error {
			txClient := tx.Ent

			if err := access.RequireSession(auth, request.Session); err != nil {
				return err
			}

			record, err := txClient.AgentCommand.
				Query().
				Where(
					agentcommand.IDEQ(request.CommandID),
					agentcommand.AgentIDEQ(auth.Agent.ID),
				).
				ForUpdate().
				Only(ctx)

			if ent.IsNotFound(err) {
				return access.ErrCommandNotFound
			}

			if err != nil {
				return access.ErrUnavailable
			}

			if record.DeliveryID == nil ||
				*record.DeliveryID != request.DeliveryID {
				return access.ErrCommandConflict
			}

			state, action := commandResultTransition(request.Outcome)

			// A replay is checked before the lease and session, because an
			// agent that lost the response may retry after reconnecting.
			if CommandState(record.State).IsTerminal() {
				if record.State != state ||
					record.ErrorCode != string(request.ErrorCode) {
					return access.ErrCommandConflict
				}

				return nil
			}

			if record.State != model.CommandStateLeased {
				return access.ErrCommandConflict
			}

			if record.DeliverySessionID == nil ||
				record.LeaseExpiresAt == nil {
				return access.ErrUnavailable
			}

			// The lease never outlives the command, so this also rejects
			// results for expired commands.
			if *record.DeliverySessionID != request.Session.SessionID ||
				auth.Now.Before(record.CreatedAt) ||
				!auth.Now.Before(*record.LeaseExpiresAt) {
				return access.ErrCommandConflict
			}

			if err := txClient.AgentCommand.
				UpdateOne(record).
				SetState(state).
				SetErrorCode(string(request.ErrorCode)).
				SetFinishedAt(auth.Now).
				SetUpdatedAt(auth.Now).
				Exec(ctx); err != nil {
				return access.ErrUnavailable
			}

			event := access.SystemAuditEvent(
				action,
				audit.ResourceAgentCommand,
				auth.Target.WorkspaceID,
				record.ID,
				requestID,
			)

			if err := access.RecordAudit(ctx, tx.Session, event); err != nil {
				return err
			}

			committed = &event

			return nil
		},
	)
	if err != nil {
		return protocol.CommandResultResponse{}, err
	}

	if committed != nil {
		access.LogCommittedMutation(ctx, *committed)
	}

	return protocol.CommandResultResponse{Accepted: true}, nil
}

// commandResultTransition expects a validated outcome.
func commandResultTransition(
	outcome protocol.CommandOutcome,
) (model.CommandState, audit.Action) {
	if outcome == protocol.CommandSucceeded {
		return model.CommandStateSucceeded, audit.ActionAgentCommandSucceeded
	}

	return model.CommandStateFailed, audit.ActionAgentCommandFailed
}
