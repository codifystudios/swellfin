package agents

import (
	"bytes"
	"context"
	"crypto/tls"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
	"github.com/codify-studios/swellfin/internal/modules/agents/internal/access"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/database/ent"
	"github.com/codify-studios/swellfin/internal/platform/database/ent/agentcredential"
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
			client := tx.Ent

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

			pending, err := client.AgentCredential.
				Query().
				Where(
					agentcredential.AgentIDEQ(auth.Agent.ID),
					agentcredential.StateEQ(
						model.CredentialStatePending,
					),
				).
				ForUpdate().
				Only(ctx)

			if err != nil && !ent.IsNotFound(err) {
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

			keyExists, err := client.AgentCredential.
				Query().
				Where(
					func(selector *sql.Selector) {
						selector.Where(
							sql.EQ(
								selector.C(
									agentcredential.
										FieldPublicKeyFingerprint,
								),
								fingerprint[:],
							),
						)
					},
				).
				Exist(ctx)
			if err != nil {
				return ErrUnavailable
			}

			if keyExists {
				return ErrInvalidCredential
			}

			if pending != nil {
				err := client.AgentCredential.
					UpdateOneID(pending.ID).
					SetState(model.CredentialStateRevoked).
					SetRevokedAt(auth.Now).
					Exec(ctx)
				if err != nil {
					return ErrUnavailable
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

			err = client.AgentCredential.
				Create().
				SetID(credentialID).
				SetAgentID(auth.Agent.ID).
				SetState(model.CredentialStatePending).
				SetCertificateDer(issued.CertificateDER).
				SetFingerprint(issued.Fingerprint[:]).
				SetPublicKeyFingerprint(
					issued.PublicKeyFingerprint[:],
				).
				SetIssuerFingerprint(
					issued.IssuerFingerprint[:],
				).
				SetNotBefore(issued.NotBefore).
				SetExpiresAt(issued.ExpiresAt).
				SetCreatedAt(auth.Now).
				Exec(ctx)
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
	pending *ent.AgentCredential,
) (protocol.RotateCredentialResponse, error) {
	verified, err := s.guard.Authority.VerifyClientCertificate(
		pending.CertificateDer,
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
		pending.CertificateDer,
		auth.Now,
		true,
	) {
		return protocol.RotateCredentialResponse{}, ErrUnavailable
	}

	result := protocol.RotateCredentialResponse{
		Credential: protocol.Credential{
			ID: pending.ID,
			CertificateChain: [][]byte{
				bytes.Clone(pending.CertificateDer),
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
