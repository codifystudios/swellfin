package agents_test

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/modules/audit"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/model"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
	"github.com/codify-studios/swellfin/tests/dbq"
)

func newEnrollmentRequest(
	t *testing.T,
) (*mldsa.PrivateKey, protocol.EnrollmentRequest) {
	t.Helper()

	privateKey, csr, err := agentpki.GenerateKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}

	return privateKey, protocol.EnrollmentRequest{
		SupportedVersions: protocol.SupportedVersions(),
		CSR:               csr,
	}
}

func createTestEnrollmentToken(
	t *testing.T,
	f agentFixture,
	userID uuid.UUID,
	workspaceID uuid.UUID,
	targetID uuid.UUID,
	ttl time.Duration,
) agents.CreateEnrollmentTokenResult {
	t.Helper()

	result, err := f.service.CreateEnrollmentToken(
		f.ctx,
		userID,
		workspaceID,
		targetID,
		ttl,
	)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func TestAgentEnrollmentIntegration(t *testing.T) {
	f := newAgentFixture(t)

	token := createTestEnrollmentToken(
		t,
		f,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		0,
	)

	privateKey, request := newEnrollmentRequest(t)

	t.Log("enrolling agent with a valid token and CSR")

	response, err := f.service.Enroll(
		f.ctx,
		token.Token.Reveal(),
		request,
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := response.Validate(); err != nil {
		t.Fatal(err)
	}

	if response.Version != protocol.CurrentVersion ||
		response.Identity.WorkspaceID != f.workspaceID ||
		response.Identity.TargetID != f.targetID ||
		response.Identity.AgentID == uuid.Nil {
		t.Fatal("unexpected enrollment identity")
	}

	t.Log("verifying issued client certificate")

	if len(response.Credential.CertificateChain) != 2 {
		t.Fatal("unexpected certificate chain length")
	}

	certificate, err := x509.ParseCertificate(
		response.Credential.CertificateChain[0],
	)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(
		response.Credential.CertificateChain[1],
		f.authority.CertificateDER(),
	) {
		t.Fatal("unexpected issuing CA")
	}

	_, err = certificate.Verify(x509.VerifyOptions{
		Roots:       f.authority.ClientCAPool(),
		CurrentTime: time.Now().UTC(),
		KeyUsages: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	certificateIdentity, err := agentpki.IdentityFromCertificate(
		certificate,
	)
	if err != nil {
		t.Fatal(err)
	}

	if certificateIdentity.Identity != response.Identity ||
		certificateIdentity.CredentialID != response.Credential.ID {
		t.Fatal("certificate identity does not match enrollment")
	}

	publicKey, ok := certificate.PublicKey.(*mldsa.PublicKey)

	if !ok {
		t.Fatal("unexpected public key algorithm")
	}

	if !publicKey.Equal(privateKey.Public()) {
		t.Fatal("certificate public key does not match agent key")
	}

	t.Log("verifying persisted agent and credential")

	record, err := dbq.Get[model.Agent](f.ctx, f.store.Session().ORM, response.Identity.AgentID)
	if err != nil {
		t.Fatal(err)
	}

	if record.TargetID != f.targetID ||
		record.RevokedAt != nil ||
		record.SessionID != nil ||
		record.ProtocolVersion != nil {
		t.Fatal("unexpected initial agent state")
	}

	credential, err := dbq.Get[model.AgentCredential](f.ctx, f.store.Session().ORM, response.Credential.ID)
	if err != nil {
		t.Fatal(err)
	}

	if credential.AgentID != record.ID ||
		credential.State != model.CredentialStateActive ||
		credential.ActivatedAt == nil ||
		credential.RevokedAt != nil {
		t.Fatal("unexpected initial credential state")
	}

	if !bytes.Equal(
		credential.CertificateDER,
		certificate.Raw,
	) {
		t.Fatal("persisted certificate does not match")
	}

	fingerprint := sha256.Sum256(certificate.Raw)

	if !bytes.Equal(
		credential.Fingerprint,
		fingerprint[:],
	) {
		t.Fatal("unexpected certificate fingerprint")
	}

	keyFingerprint := sha256.Sum256(
		certificate.RawSubjectPublicKeyInfo,
	)

	if !bytes.Equal(
		credential.PublicKeyFingerprint,
		keyFingerprint[:],
	) {
		t.Fatal("unexpected public key fingerprint")
	}

	issuerFingerprint := sha256.Sum256(
		f.authority.CertificateDER(),
	)

	if !bytes.Equal(
		credential.IssuerFingerprint,
		issuerFingerprint[:],
	) {
		t.Fatal("unexpected issuer fingerprint")
	}

	if !credential.ExpiresAt.Equal(
		response.Credential.ExpiresAt,
	) || !certificate.NotAfter.Equal(
		credential.ExpiresAt,
	) {
		t.Fatal("credential expiration does not match")
	}

	t.Log("verifying token consumption")

	consumed, err := dbq.Get[model.AgentEnrollmentToken](f.ctx, f.store.Session().ORM, token.Metadata.ID)
	if err != nil {
		t.Fatal(err)
	}

	if consumed.ConsumedAt == nil ||
		consumed.RevokedAt != nil {
		t.Fatal("enrollment token was not consumed")
	}

	t.Log("verifying committed enrollment audit events")

	expectedEvents := []struct {
		action       audit.Action
		resourceType audit.ResourceType
		resourceID   uuid.UUID
	}{
		{
			audit.ActionAgentEnrollmentTokenConsumed,
			audit.ResourceAgentEnrollmentToken,
			token.Metadata.ID,
		},
		{
			audit.ActionAgentEnrolled,
			audit.ResourceAgent,
			response.Identity.AgentID,
		},
		{
			audit.ActionAgentCredentialIssued,
			audit.ResourceAgentCredential,
			response.Credential.ID,
		},
		{
			audit.ActionAgentCredentialActivated,
			audit.ResourceAgentCredential,
			response.Credential.ID,
		},
	}

	var requestID uuid.UUID

	for _, expected := range expectedEvents {
		event, err := dbq.Only[model.AuditEvent](f.store.Session().ORM.WithContext(f.ctx).Where("workspace_id = ? AND action = ? AND resource_type = ? AND resource_id = ?", f.workspaceID, string(expected.action), string(expected.resourceType), expected.resourceID))
		if err != nil {
			t.Fatal(err)
		}

		if event.ActorType != model.ActorTypeSystem ||
			event.ActorID != nil ||
			event.RequestID == nil ||
			*event.RequestID == uuid.Nil {
			t.Fatal("unexpected enrollment audit event")
		}

		if requestID == uuid.Nil {
			requestID = *event.RequestID
		}

		if *event.RequestID != requestID {
			t.Fatal("different enrollment request IDs")
		}
	}

	t.Log("rejecting enrollment token replay")

	requireRejectedEnrollment(
		t,
		f,
		token.Token.Reveal(),
		request,
		agents.ErrInvalidEnrollmentToken,
	)
}
