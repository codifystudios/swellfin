package agents_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/codify-studios/swellfin/internal/modules/agents"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
)

func otherAlgorithmCSRs(t *testing.T) map[string][]byte {
	t.Helper()

	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}

	requests := make(map[string][]byte)

	for name, key := range map[string]crypto.Signer{
		"Ed25519":   ed25519Key,
		"ML-DSA-44": mldsa44Key,
	} {
		der, err := x509.CreateCertificateRequest(
			rand.Reader,
			&x509.CertificateRequest{},
			key,
		)
		if err != nil {
			t.Fatal(err)
		}

		requests[name] = der
	}

	return requests
}

func TestAgentEnrollmentRejectsOtherAlgorithms(t *testing.T) {
	f := newAgentFixture(t)

	token := createTestEnrollmentToken(
		t,
		f,
		f.ownerID,
		f.workspaceID,
		f.targetID,
		agents.DefaultEnrollmentTokenTTL,
	)

	for name, csr := range otherAlgorithmCSRs(t) {
		_, err := f.service.Enroll(
			f.ctx,
			token.Token.Reveal(),
			protocol.EnrollmentRequest{
				SupportedVersions: protocol.SupportedVersions(),
				CSR:               csr,
			},
		)
		if !errors.Is(err, agents.ErrInvalidCredential) {
			t.Errorf("%s: expected invalid credential, got %v", name, err)
		}
	}

	t.Log("accepting an ML-DSA-65 request with the same token")

	_, valid := newEnrollmentRequest(t)

	if _, err := f.service.Enroll(f.ctx, token.Token.Reveal(), valid); err != nil {
		t.Fatal(err)
	}
}

func TestAgentRotationRejectsOtherAlgorithms(t *testing.T) {
	f := newAgentFixture(t)

	_, connection := createAuthenticatedTestAgent(t, f)
	session := testSessionRef(helloTestAgent(t, f, connection))

	for name, csr := range otherAlgorithmCSRs(t) {
		_, err := f.service.RotateCredential(
			f.ctx,
			connection,
			protocol.RotateCredentialRequest{
				Session: session,
				CSR:     csr,
			},
		)
		if !errors.Is(err, agents.ErrInvalidCredential) {
			t.Errorf("%s: expected invalid credential, got %v", name, err)
		}
	}

	t.Log("accepting an ML-DSA-65 request in the same session")

	_, valid := newEnrollmentRequest(t)

	if _, err := f.service.RotateCredential(
		f.ctx,
		connection,
		protocol.RotateCredentialRequest{Session: session, CSR: valid.CSR},
	); err != nil {
		t.Fatal(err)
	}
}
