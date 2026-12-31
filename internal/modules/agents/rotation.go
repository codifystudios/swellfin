package agents

import (
	"bytes"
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
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

func (s *Service) RotateCredential(
	ctx context.Context,
	connection *tls.ConnectionState,
	request protocol.RotateCredentialRequest,
) (protocol.RotateCredentialResponse, error) {
	if err := request.Validate(); err != nil {
		return protocol.RotateCredentialResponse{}, ErrInvalidInput
	}

	fingerprint, err := csrPublicKeyFingerprint(request.CSR)
	if err != nil {
		return protocol.RotateCredentialResponse{}, err
	}

	var result protocol.RotateCredentialResponse
	var events []audit.Event

	requestID := access.AuditRequestID(ctx)

	err = s.g().WithAuthenticatedAgent(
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

			if bytes.Equal(
				auth.Credential.PublicKeyFingerprint,
				fingerprint[:],
			) {
				return ErrInvalidCredential
			}

			var pending *model.AgentCredential

			var found model.AgentCredential

			err := orm.
				Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
				Where("agent_id = ? AND state = ?", auth.Agent.ID, model.CredentialStatePending).
				Take(&found).Error
			switch {
			case err == nil:
				pending = &found
			case !errors.Is(err, gorm.ErrRecordNotFound):
				return ErrUnavailable
			}

			if pending != nil {
				if auth.Now.Before(pending.ExpiresAt) {
					if !bytes.Equal(
						pending.PublicKeyFingerprint,
						fingerprint[:],
					) {
						return ErrCredentialRotationPending
					}

					result, err = s.pendingCredentialResponse(
						auth,
						pending,
					)

					return err
				}
			}

			keyExists, err := publicKeyKnown(orm, fingerprint[:])
			if err != nil {
				return ErrUnavailable
			}

			if keyExists {
				return ErrInvalidCredential
			}

			if pending != nil {
				if err := revokeCredential(orm, pending.ID, auth.Now); err != nil {
					return err
				}

				event := access.SystemAuditEvent(
					audit.ActionAgentCredentialRevoked,
					audit.ResourceAgentCredential,
					auth.Target.WorkspaceID,
					pending.ID,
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

			credentialID := uuid.New()

			identity := agentpki.CertificateIdentity{
				Identity:     auth.Certificate.Identity.Identity,
				CredentialID: credentialID,
			}

			issued, err := s.guard.Authority.Issue(
				request.CSR,
				identity,
				auth.Now,
			)
			if err != nil {
				return ErrUnavailable
			}

			if issued.PublicKeyFingerprint != fingerprint {
				return ErrUnavailable
			}

			err = orm.Create(&model.AgentCredential{
				ID:                   credentialID,
				AgentID:              auth.Agent.ID,
				State:                model.CredentialStatePending,
				CertificateDER:       issued.CertificateDER,
				Fingerprint:          issued.Fingerprint[:],
				PublicKeyFingerprint: issued.PublicKeyFingerprint[:],
				IssuerFingerprint:    issued.IssuerFingerprint[:],
				NotBefore:            issued.NotBefore,
				ExpiresAt:            issued.ExpiresAt,
				CreatedAt:            auth.Now,
			}).Error
			if err != nil {
				return ErrUnavailable
			}

			event := access.SystemAuditEvent(
				audit.ActionAgentCredentialIssued,
				audit.ResourceAgentCredential,
				auth.Target.WorkspaceID,
				credentialID,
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

			result = protocol.RotateCredentialResponse{
				Credential: protocol.Credential{
					ID: credentialID,
					CertificateChain: [][]byte{
						issued.CertificateDER,
						s.guard.Authority.CertificateDER(),
					},
					ExpiresAt: issued.ExpiresAt,
				},
			}

			if err := result.Validate(); err != nil {
				return ErrUnavailable
			}

			return nil
		},
	)
	if err != nil {
		return protocol.RotateCredentialResponse{}, err
	}

	for _, event := range events {
		access.LogCommittedMutation(ctx, event)
	}

	return result, nil
}

func (s *Service) pendingCredentialResponse(
	auth access.Authenticated,
	pending *model.AgentCredential,
) (protocol.RotateCredentialResponse, error) {
	verified, err := s.guard.Authority.VerifyClientCertificate(
		pending.CertificateDER,
		auth.Now,
	)
	if err != nil {
		return protocol.RotateCredentialResponse{}, ErrUnavailable
	}

	if verified.Identity.Identity !=
		auth.Certificate.Identity.Identity {
		return protocol.RotateCredentialResponse{}, ErrUnavailable
	}

	if !access.ValidStoredCredential(
		pending,
		verified,
		pending.CertificateDER,
		auth.Now,
		true,
	) {
		return protocol.RotateCredentialResponse{}, ErrUnavailable
	}

	result := protocol.RotateCredentialResponse{
		Credential: protocol.Credential{
			ID: pending.ID,
			CertificateChain: [][]byte{
				bytes.Clone(pending.CertificateDER),
				s.guard.Authority.CertificateDER(),
			},
			ExpiresAt: pending.ExpiresAt,
		},
	}

	if err := result.Validate(); err != nil {
		return protocol.RotateCredentialResponse{}, ErrUnavailable
	}

	return result, nil
}

// revokeCredential revokes a locked credential.
func revokeCredential(orm *gorm.DB, credentialID uuid.UUID, now time.Time) error {
	update := orm.Model(&model.AgentCredential{}).
		Where("id = ?", credentialID).
		Updates(map[string]any{"state": model.CredentialStateRevoked, "revoked_at": now})
	if update.Error != nil || update.RowsAffected != 1 {
		return ErrUnavailable
	}

	return nil
}
