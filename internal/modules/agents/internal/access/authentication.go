package access

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

// Authenticated is the locked state of an agent that proved its identity.
type Authenticated struct {
	Target      *model.DeploymentTarget
	Agent       *model.Agent
	Credential  *model.AgentCredential
	Certificate agentpki.VerifiedCredential
	Now         time.Time
}

// WithAuthenticatedAgent must only receive connection state
// originating from the server's trusted TLS transport.
func (s *Guard) WithAuthenticatedAgent(
	ctx context.Context,
	connection *tls.ConnectionState,
	allowPending bool,
	fn func(database.Tx, Authenticated) error,
) error {
	if s == nil ||
		s.Store == nil || s.Store.SQLDB() == nil ||
		s.Authority == nil ||
		s.Now == nil {
		return ErrUnavailable
	}

	if fn == nil {
		return ErrInvalidInput
	}

	verified, err := s.verifyTLSConnection(
		connection,
		s.Now().UTC(),
	)
	if err != nil {
		return err
	}

	identity := verified.Identity

	err = s.Store.InTx(ctx, nil, func(tx database.Tx) error {
		orm := tx.ORM.WithContext(ctx)

		target, err := LockTarget(
			ctx,
			tx.Session,
			identity.Identity.WorkspaceID,
			identity.Identity.TargetID,
		)
		if err == ErrTargetNotFound {
			return ErrInvalidCredential
		}
		if err != nil {
			return err
		}

		if target.ArchivedAt != nil {
			return ErrInvalidCredential
		}

		var record model.Agent

		err = orm.
			Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
			Where("id = ? AND target_id = ?", identity.Identity.AgentID, target.ID).
			Take(&record).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrInvalidCredential
		}
		if err != nil {
			return ErrUnavailable
		}

		if record.RevokedAt != nil {
			return ErrAgentRevoked
		}

		var credential model.AgentCredential

		err = orm.
			Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
			Where("id = ? AND agent_id = ?", identity.CredentialID, record.ID).
			Take(&credential).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrInvalidCredential
		}
		if err != nil {
			return ErrUnavailable
		}

		now := s.Now().UTC().Truncate(time.Microsecond)

		verified, err := s.verifyTLSConnection(
			connection,
			now,
		)
		if err != nil {
			return err
		}

		if !ValidStoredCredential(
			&credential,
			verified,
			connection.PeerCertificates[0].Raw,
			now,
			allowPending,
		) {
			return ErrInvalidCredential
		}

		return fn(
			tx,
			Authenticated{
				Target:      target,
				Agent:       &record,
				Credential:  &credential,
				Certificate: verified,
				Now:         now,
			},
		)
	},
	)

	return SanitizeError(err)
}

func (s *Guard) verifyTLSConnection(
	connection *tls.ConnectionState,
	now time.Time,
) (agentpki.VerifiedCredential, error) {
	if connection == nil ||
		!connection.HandshakeComplete ||
		connection.Version != tls.VersionTLS13 ||
		connection.DidResume ||
		len(connection.PeerCertificates) == 0 ||
		connection.PeerCertificates[0] == nil {
		return agentpki.VerifiedCredential{}, ErrInvalidCredential
	}

	certificate := connection.PeerCertificates[0]
	authorityDER := s.Authority.CertificateDER()

	trusted := false

	for _, chain := range connection.VerifiedChains {
		if len(chain) == 2 &&
			chain[0] != nil &&
			chain[1] != nil &&
			bytes.Equal(chain[0].Raw, certificate.Raw) &&
			bytes.Equal(chain[1].Raw, authorityDER) {
			trusted = true
			break
		}
	}

	if !trusted {
		return agentpki.VerifiedCredential{}, ErrInvalidCredential
	}

	verified, err := s.Authority.VerifyClientCertificate(
		certificate.Raw,
		now,
	)
	if err != nil {
		return agentpki.VerifiedCredential{}, ErrInvalidCredential
	}

	return verified, nil
}

// ValidStoredCredential checks a stored credential against the presented one.
func ValidStoredCredential(
	credential *model.AgentCredential,
	verified agentpki.VerifiedCredential,
	certificateDER []byte,
	now time.Time,
	allowPending bool,
) bool {
	if credential == nil ||
		credential.RevokedAt != nil ||
		credential.ID != verified.Identity.CredentialID ||
		credential.AgentID != verified.Identity.Identity.AgentID {
		return false
	}

	if now.Before(credential.CreatedAt) ||
		now.Before(credential.NotBefore) ||
		!now.Before(credential.ExpiresAt) {
		return false
	}

	switch credential.State {
	case model.CredentialStateActive:
		if credential.ActivatedAt == nil ||
			now.Before(*credential.ActivatedAt) {
			return false
		}

	case model.CredentialStatePending:
		if !allowPending ||
			credential.ActivatedAt != nil {
			return false
		}

	default:
		return false
	}

	return bytes.Equal(
		credential.CertificateDER,
		certificateDER,
	) && bytes.Equal(
		credential.Fingerprint,
		verified.Fingerprint[:],
	) && bytes.Equal(
		credential.PublicKeyFingerprint,
		verified.PublicKeyFingerprint[:],
	) && bytes.Equal(
		credential.IssuerFingerprint,
		verified.IssuerFingerprint[:],
	) && credential.NotBefore.Equal(
		verified.NotBefore,
	) && credential.ExpiresAt.Equal(
		verified.ExpiresAt,
	)
}
