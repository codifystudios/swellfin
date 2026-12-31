package agents

import (
	"context"
	"crypto/tls"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/codify-studios/swellfin/internal/modules/agents/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/database"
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
			orm := tx.ORM.WithContext(ctx)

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

			err := updateAgent(orm, auth.Agent.ID, map[string]any{
				"session_id":         sessionID,
				"protocol_version":   int(version),
				"agent_version":      request.AgentVersion,
				"session_started_at": auth.Now,
				"last_seen_at":       auth.Now,
				"updated_at":         auth.Now,
			})
			if err != nil {
				return err
			}

			result = protocol.HelloResponse{
				Version:   version,
				SessionID: sessionID,
				Identity:  auth.Certificate.Identity.Identity,
				HeartbeatIntervalSeconds: int(
					protocol.HeartbeatInterval.Seconds(),
				),
				Transport: TransportInfo(connection),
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
			orm := tx.ORM.WithContext(ctx)

			if err := access.RequireSession(
				auth,
				request.Session,
			); err != nil {
				return err
			}

			err := updateAgent(orm, auth.Agent.ID, map[string]any{
				"last_seen_at": auth.Now,
				"updated_at":   auth.Now,
			})
			if err != nil {
				return err
			}

			result = protocol.HeartbeatResponse{
				ServerTime: auth.Now,
				Transport:  TransportInfo(connection),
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
	orm := db.ORM.WithContext(ctx)

	if auth.Credential.State != model.CredentialStatePending {
		return nil, ErrInvalidCredential
	}

	var active model.AgentCredential

	err := orm.
		Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
		Where("agent_id = ? AND state = ?", auth.Agent.ID, model.CredentialStateActive).
		Take(&active).Error
	if err != nil {
		return nil, ErrUnavailable
	}

	if err := revokeCredential(orm, active.ID, auth.Now); err != nil {
		return nil, err
	}

	activated := orm.Model(&model.AgentCredential{}).
		Where("id = ?", auth.Credential.ID).
		Updates(map[string]any{"state": model.CredentialStateActive, "activated_at": auth.Now})
	if activated.Error != nil || activated.RowsAffected != 1 {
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

// updateAgent changes the columns of a locked agent.
func updateAgent(orm *gorm.DB, agentID uuid.UUID, columns map[string]any) error {
	update := orm.Model(&model.Agent{}).Where("id = ?", agentID).Updates(columns)
	if update.Error != nil || update.RowsAffected != 1 {
		return ErrUnavailable
	}

	return nil
}

// TransportInfo reports how a connection protects its keys.
func TransportInfo(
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
