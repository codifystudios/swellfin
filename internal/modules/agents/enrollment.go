package agents

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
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
	"github.com/codify-studios/swellfin/internal/platform/security"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

func (s *Service) Enroll(
	ctx context.Context,
	rawToken string,
	request protocol.EnrollmentRequest,
) (protocol.EnrollmentResponse, error) {
	if s.g() == nil || s.guard.Store == nil || s.guard.Store.SQLDB() == nil || s.guard.Authority == nil {
		return protocol.EnrollmentResponse{}, ErrUnavailable
	}

	tokenHash, err := security.HashEnrollmentToken(rawToken)
	if err != nil {
		return protocol.EnrollmentResponse{}, ErrInvalidEnrollmentToken
	}

	if err := request.Validate(); err != nil {
		return protocol.EnrollmentResponse{}, ErrInvalidInput
	}

	version, err := protocol.NegotiateVersion(
		request.SupportedVersions,
	)
	if err != nil {
		return protocol.EnrollmentResponse{}, ErrInvalidInput
	}

	keyFingerprint, err := csrPublicKeyFingerprint(
		request.CSR,
	)
	if err != nil {
		return protocol.EnrollmentResponse{}, err
	}

	var result protocol.EnrollmentResponse
	var events []audit.Event

	requestID := access.AuditRequestID(ctx)

	err = s.guard.Store.InTx(ctx, nil, func(tx database.Tx) error {
		orm := tx.ORM.WithContext(ctx)

		var candidate model.AgentEnrollmentToken

		err := orm.Where("token_hash = ?", tokenHash[:]).Take(&candidate).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrInvalidEnrollmentToken
		}

		if err != nil {
			return ErrUnavailable
		}

		if !usableEnrollmentToken(&candidate, s.guard.Now().UTC()) {
			return ErrInvalidEnrollmentToken
		}

		// The workspace to lock the target in; nothing is decided on this read.
		var owner model.DeploymentTarget

		err = orm.Select("workspace_id").Where("id = ?", candidate.TargetID).Take(&owner).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrInvalidEnrollmentToken
		}

		if err != nil {
			return ErrUnavailable
		}

		target, err := access.LockTarget(
			ctx,
			tx.Session,
			owner.WorkspaceID,
			candidate.TargetID,
		)

		if err == ErrTargetNotFound {
			return ErrInvalidEnrollmentToken
		}

		if err != nil {
			return err
		}

		if target.ArchivedAt != nil {
			return ErrInvalidEnrollmentToken
		}

		if err := access.RequireAdmin(
			ctx,
			tx.Session,
			candidate.CreatedBy,
			target.WorkspaceID,
			true,
		); err != nil {
			if err == ErrAccessDenied {
				return ErrInvalidEnrollmentToken
			}

			return err
		}

		var token model.AgentEnrollmentToken

		err = orm.
			Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
			Where("id = ? AND target_id = ? AND token_hash = ?", candidate.ID, target.ID, tokenHash[:]).
			Take(&token).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrInvalidEnrollmentToken
		}

		if err != nil {
			return ErrUnavailable
		}

		now := s.guard.Now().UTC().Truncate(time.Microsecond)

		if !usableEnrollmentToken(&token, now) {
			return ErrInvalidEnrollmentToken
		}

		enrolled, err := targetEnrolled(orm, target.ID)
		if err != nil {
			return ErrUnavailable
		}

		if enrolled {
			return ErrInvalidEnrollmentToken
		}

		keyExists, err := publicKeyKnown(orm, keyFingerprint[:])
		if err != nil {
			return ErrUnavailable
		}

		if keyExists {
			return ErrInvalidCredential
		}

		identity := protocol.Identity{
			AgentID:     uuid.New(),
			WorkspaceID: target.WorkspaceID,
			TargetID:    target.ID,
		}

		credentialID := uuid.New()

		issued, err := s.guard.Authority.Issue(
			request.CSR,
			agentpki.CertificateIdentity{
				Identity:     identity,
				CredentialID: credentialID,
			},
			now,
		)

		if err != nil ||
			issued.PublicKeyFingerprint != keyFingerprint {
			return ErrUnavailable
		}

		err = orm.Create(&model.Agent{
			ID:        identity.AgentID,
			TargetID:  target.ID,
			CreatedAt: now,
			UpdatedAt: now,
		}).Error
		if err != nil {
			return ErrUnavailable
		}

		err = orm.Create(&model.AgentCredential{
			ID:                   credentialID,
			AgentID:              identity.AgentID,
			CertificateDER:       issued.CertificateDER,
			Fingerprint:          issued.Fingerprint[:],
			PublicKeyFingerprint: issued.PublicKeyFingerprint[:],
			IssuerFingerprint:    issued.IssuerFingerprint[:],
			State:                model.CredentialStateActive,
			NotBefore:            issued.NotBefore,
			ExpiresAt:            issued.ExpiresAt,
			CreatedAt:            now,
			ActivatedAt:          &now,
		}).Error
		if err != nil {
			return ErrUnavailable
		}

		// The token is checked again and consumed in one statement.
		consumed := orm.Model(&model.AgentEnrollmentToken{}).
			Where("id = ? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > ?", token.ID, now).
			Updates(map[string]any{"consumed_at": now})
		if consumed.Error != nil {
			return ErrUnavailable
		}

		if consumed.RowsAffected != 1 {
			return ErrInvalidEnrollmentToken
		}

		events = []audit.Event{
			access.SystemAuditEvent(
				audit.ActionAgentEnrollmentTokenConsumed,
				audit.ResourceAgentEnrollmentToken,
				target.WorkspaceID,
				token.ID,
				requestID,
			),
			access.SystemAuditEvent(
				audit.ActionAgentEnrolled,
				audit.ResourceAgent,
				target.WorkspaceID,
				identity.AgentID,
				requestID,
			),
			access.SystemAuditEvent(
				audit.ActionAgentCredentialIssued,
				audit.ResourceAgentCredential,
				target.WorkspaceID,
				credentialID,
				requestID,
			),
			access.SystemAuditEvent(
				audit.ActionAgentCredentialActivated,
				audit.ResourceAgentCredential,
				target.WorkspaceID,
				credentialID,
				requestID,
			),
		}

		for _, event := range events {
			if err := access.RecordAudit(
				ctx,
				tx.Session,
				event,
			); err != nil {
				return err
			}
		}

		result = protocol.EnrollmentResponse{
			Version:  version,
			Identity: identity,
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
		return protocol.EnrollmentResponse{}, access.SanitizeError(err)
	}

	for _, event := range events {
		access.LogCommittedMutation(ctx, event)
	}

	return result, nil
}

func usableEnrollmentToken(
	token *model.AgentEnrollmentToken,
	now time.Time,
) bool {
	return token != nil &&
		token.ConsumedAt == nil &&
		token.RevokedAt == nil &&
		!now.Before(token.CreatedAt) &&
		now.Before(token.ExpiresAt)
}

// publicKeyKnown reports whether a certificate was ever issued for the key.
func publicKeyKnown(orm *gorm.DB, fingerprint []byte) (bool, error) {
	var count int64

	err := orm.Model(&model.AgentCredential{}).Where("public_key_fingerprint = ?", fingerprint).Count(&count).Error

	return count > 0, err
}

func csrPublicKeyFingerprint(
	csr []byte,
) ([sha256.Size]byte, error) {
	publicKey, err := agentpki.ParseCSR(csr)
	if err != nil {
		return [sha256.Size]byte{}, ErrInvalidCredential
	}

	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return [sha256.Size]byte{}, ErrInvalidCredential
	}

	return sha256.Sum256(der), nil
}
