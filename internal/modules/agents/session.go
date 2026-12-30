package agents

import (
	"context"
	"crypto/tls"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/agents/internal/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcredential"
	"github.com/codify-studios/swellfin/internal/platform/model"
)

func (s *Service) Hello(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.HelloRequest,
) (protocol.HelloResponse, error) {
	if err := request.Validate(); err != nil {
		return protocol.HelloResponse{}, ErrInvalidInput
	}

	version, err := protocol.NegotiateVersion(
		request.SupportedVersions,
	)
	if err != nil {
		return protocol.HelloResponse{}, ErrInvalidInput
	}

	var result protocol.HelloResponse
	var events []audit.Event

	requestID := access.AuditRequestID(ctx)

	err = s.g().WithAuthenticatedAgent(
		ctx,
		connection,
		true,
		func(
			tx database.Tx,
			auth access.Authenticated,
		) error {
			client := tx.Ent

			if auth.Agent.LastSeenAt != nil &&
				auth.Now.Before(*auth.Agent.LastSeenAt) {
				return ErrUnavailable
			}

			if auth.Credential.State ==
				model.CredentialStatePending {
				activationEvents, err := activatePendingCredential(
					ctx,
					tx.Session,
					auth,
					requestID,
				)
				if err != nil {
					return err
				}

				events = append(events, activationEvents...)
			}

			sessionID := uuid.New()

			err := client.Agent.
				UpdateOneID(auth.Agent.ID).
				SetSessionID(sessionID).
				SetProtocolVersion(int(version)).
				SetAgentVersion(request.AgentVersion).
				SetSessionStartedAt(auth.Now).
				SetLastSeenAt(auth.Now).
				SetUpdatedAt(auth.Now).
				Exec(ctx)
			if err != nil {
				return ErrUnavailable
			}

			result = protocol.HelloResponse{
				Version:   version,
				SessionID: sessionID,
				Identity:  auth.Certificate.Identity.Identity,
				HeartbeatIntervalSeconds: int(
					protocol.HeartbeatInterval.Seconds(),
				),
				Transport: transportInfo(connection),
			}

			if err := result.Validate(); err != nil {
				return ErrUnavailable
			}

			return nil
		},
	)
	if err != nil {
		return protocol.HelloResponse{}, err
	}

	for _, event := range events {
		access.LogCommittedMutation(ctx, event)
	}

	return result, nil
}

func (s *Service) Heartbeat(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.HeartbeatRequest,
) (protocol.HeartbeatResponse, error) {
	if err := request.Validate(); err != nil {
		return protocol.HeartbeatResponse{}, ErrInvalidInput
	}

	var result protocol.HeartbeatResponse

	err := s.g().WithAuthenticatedAgent(
		ctx,
		connection,
		false,
		func(
			tx database.Tx,
			auth access.Authenticated,
		) error {
			client := tx.Ent

			if err := access.RequireSession(
				auth,
				request.Session,
			); err != nil {
				return err
			}

			err := client.Agent.
				UpdateOneID(auth.Agent.ID).
				SetLastSeenAt(auth.Now).
				SetUpdatedAt(auth.Now).
				Exec(ctx)
			if err != nil {
				return ErrUnavailable
			}

			result = protocol.HeartbeatResponse{
				ServerTime: auth.Now,
				Transport:  transportInfo(connection),
			}

			return nil
		},
	)
	if err != nil {
		return protocol.HeartbeatResponse{}, err
	}

	return result, nil
}

func activatePendingCredential(
	ctx context.Context,
	db database.Session,
	auth access.Authenticated,
	requestID uuid.UUID,
) ([]audit.Event, error) {
	client := db.Ent

	if auth.Credential.State != model.CredentialStatePending {
		return nil, ErrInvalidCredential
	}

	active, err := client.AgentCredential.
		Query().
		Where(
			agentcredential.AgentIDEQ(auth.Agent.ID),
			agentcredential.StateEQ(model.CredentialStateActive),
		).
		ForUpdate().
		Only(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}

	err = client.AgentCredential.
		UpdateOneID(active.ID).
		SetState(model.CredentialStateRevoked).
		SetRevokedAt(auth.Now).
		Exec(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}

	err = client.AgentCredential.
		UpdateOneID(auth.Credential.ID).
		SetState(model.CredentialStateActive).
		SetActivatedAt(auth.Now).
		Exec(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}

	events := []audit.Event{
		access.SystemAuditEvent(
			audit.ActionAgentCredentialRevoked,
			audit.ResourceAgentCredential,
			auth.Target.WorkspaceID,
			active.ID,
			requestID,
		),
		access.SystemAuditEvent(
			audit.ActionAgentCredentialActivated,
			audit.ResourceAgentCredential,
			auth.Target.WorkspaceID,
			auth.Credential.ID,
			requestID,
		),
	}

	for _, event := range events {
		if err := access.RecordAudit(
			ctx,
			db,
			event,
		); err != nil {
			return nil, err
		}
	}

	return events, nil
}

func transportInfo(
	connection *tls.ConnectionState,
) protocol.TransportInfo {
	if connection == nil {
		return protocol.TransportInfo{}
	}

	hybrid := false

	switch connection.CurveID {
	case tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024:
		hybrid = true
	}

	return protocol.TransportInfo{
		TLSVersion:        connection.Version,
		KeyExchangeGroup:  uint16(connection.CurveID),
		HybridKeyExchange: hybrid,
	}
}
