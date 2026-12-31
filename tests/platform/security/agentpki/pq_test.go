package agentpki_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

func newTestKey(t *testing.T, parameters mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()

	key, err := mldsa.GenerateKey(parameters)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func classicalKeys(t *testing.T) map[string]crypto.Signer {
	t.Helper()

	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return map[string]crypto.Signer{
		"Ed25519":   ed25519Key,
		"ML-DSA-44": newTestKey(t, mldsa.MLDSA44()),
		"ML-DSA-87": newTestKey(t, mldsa.MLDSA87()),
	}
}

func TestParseCSRRejectsOtherAlgorithms(t *testing.T) {
	for name, key := range classicalKeys(t) {
		t.Run(name, func(t *testing.T) {
			der, err := x509.CreateCertificateRequest(
				rand.Reader,
				&x509.CertificateRequest{},
				key,
			)
			if err != nil {
				t.Fatal(err)
			}

			if _, err := agentpki.ParseCSR(der); !errors.Is(err, agentpki.ErrInvalidCSR) {
				t.Fatalf("expected invalid CSR, got %v", err)
			}
		})
	}
}

func TestVerifyClientCertificateRejectsOtherKeys(t *testing.T) {
	authority, caCertificate, caKey := newTestCA(t)
	identity := testCertificateIdentity()

	uri, err := identity.URI()
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)

	sign := func(t *testing.T, key crypto.Signer) []byte {
		t.Helper()

		der, err := x509.CreateCertificate(
			rand.Reader,
			&x509.Certificate{
				SerialNumber:          new(big.Int).SetBytes(identity.CredentialID[:]),
				NotBefore:             now.Add(-time.Minute),
				NotAfter:              now.Add(time.Hour),
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageDigitalSignature,
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				URIs:                  []*url.URL{uri},
			},
			caCertificate,
			key.Public(),
			caKey,
		)
		if err != nil {
			t.Fatal(err)
		}

		return der
	}

	// The same certificate with an ML-DSA-65 key is accepted.
	if _, err := authority.VerifyClientCertificate(sign(t, newTestKey(t, mldsa.MLDSA65())), now); err != nil {
		t.Fatal(err)
	}

	for name, key := range classicalKeys(t) {
		t.Run(name, func(t *testing.T) {
			// Signed by the real CA, so only the client key differs.
			der := sign(t, key)

			_, err = authority.VerifyClientCertificate(der, now)
			if !errors.Is(err, agentpki.ErrInvalidClientCertificate) {
				t.Fatalf("expected invalid certificate, got %v", err)
			}
		})
	}
}

func TestLoadAuthorityFileRejectsEd25519(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "swellfin Agent CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	certificate, err := x509.CreateCertificate(
		rand.Reader, template, template, publicKey, privateKey,
	)
	if err != nil {
		t.Fatal(err)
	}

	key, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}

	data := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})...,
	)

	path := filepath.Join(privateTestDirectory(t), "agent-ca.pem")

	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := agentpki.LoadAuthorityFile(path); !errors.Is(err, agentpki.ErrInvalidAuthority) {
		t.Fatalf("expected invalid authority, got %v", err)
	}
}

func TestSizeLimitsFitMLDSA(t *testing.T) {
	authority := newTestAuthority(t)

	_, csr, err := agentpki.GenerateKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}

	issued, err := authority.Issue(csr, testCertificateIdentity(), time.Now())
	if err != nil {
		t.Fatal(err)
	}

	sizes := map[string][2]int{
		"CSR":         {len(csr), protocol.MaxCSRBytes},
		"certificate": {len(issued.CertificateDER), protocol.MaxCertificateBytes},
		"CA":          {len(authority.CertificateDER()), protocol.MaxCertificateBytes},
	}

	for name, size := range sizes {
		t.Logf("%s: %d of %d bytes", name, size[0], size[1])

		if size[0] > size[1] {
			t.Errorf("%s exceeds its limit", name)
		}
	}
}
