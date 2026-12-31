package agentpki_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net/url"
	"testing"

	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

func TestGenerateKeyAndCSR(t *testing.T) {
	privateKey, der, err := agentpki.GenerateKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}

	publicKey, err := agentpki.ParseCSR(der)
	if err != nil {
		t.Fatal(err)
	}

	expected := privateKey.PublicKey()

	if !publicKey.Equal(expected) {
		t.Fatal("CSR public key does not match private key")
	}

	t.Log("creating a CSR from an existing key")

	secondCSR, err := agentpki.CreateCSR(privateKey)
	if err != nil {
		t.Fatal(err)
	}

	secondPublicKey, err := agentpki.ParseCSR(secondCSR)
	if err != nil {
		t.Fatal(err)
	}

	if !publicKey.Equal(secondPublicKey) {
		t.Fatal("public key changed")
	}

	t.Log("generating a separate machine identity")

	_, newCSR, err := agentpki.GenerateKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}

	newPublicKey, err := agentpki.ParseCSR(newCSR)
	if err != nil {
		t.Fatal(err)
	}

	if publicKey.Equal(newPublicKey) {
		t.Fatal("generated keys must be different")
	}
}

func createTestCSR(
	t *testing.T,
	template *x509.CertificateRequest,
	privateKey any,
) []byte {
	t.Helper()

	der, err := x509.CreateCertificateRequest(
		rand.Reader,
		template,
		privateKey,
	)
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func TestParseCSRValidation(t *testing.T) {
	privateKey, validCSR, err := agentpki.GenerateKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}

	wrongKey, err := ecdsa.GenerateKey(
		elliptic.P256(),
		rand.Reader,
	)
	if err != nil {
		t.Fatal(err)
	}

	foreignAlgorithm := createTestCSR(
		t,
		&x509.CertificateRequest{},
		wrongKey,
	)

	tampered := bytes.Clone(validCSR)
	tampered[len(tampered)-1] ^= 0x01

	withSubject := createTestCSR(
		t,
		&x509.CertificateRequest{
			Subject: pkix.Name{
				CommonName: "unauthorized-agent",
			},
		},
		privateKey,
	)

	withDNS := createTestCSR(
		t,
		&x509.CertificateRequest{
			DNSNames: []string{
				"unauthorized.example.com",
			},
		},
		privateKey,
	)

	withURI := createTestCSR(
		t,
		&x509.CertificateRequest{
			URIs: []*url.URL{
				{
					Scheme: "swellfin",
					Host:   "agent",
					Path:   "/unauthorized",
				},
			},
		},
		privateKey,
	)

	withCAExtension := createTestCSR(
		t,
		&x509.CertificateRequest{
			ExtraExtensions: []pkix.Extension{
				{
					Id:       asn1.ObjectIdentifier{2, 5, 29, 19},
					Critical: true,
					Value: []byte{
						0x30, 0x03, 0x01, 0x01, 0xff,
					},
				},
			},
		},
		privateKey,
	)

	trailingDER := append(
		bytes.Clone(validCSR),
		0x00,
	)

	tests := []struct {
		name string
		der  []byte
	}{
		{
			name: "empty request",
		},
		{
			name: "malformed request",
			der:  []byte{1, 2, 3},
		},
		{
			name: "oversized request",
			der:  make([]byte, protocol.MaxCSRBytes+1),
		},
		{
			name: "tampered signature",
			der:  tampered,
		},
		{
			name: "unsupported key algorithm",
			der:  foreignAlgorithm,
		},
		{
			name: "client supplied subject",
			der:  withSubject,
		},
		{
			name: "client supplied DNS name",
			der:  withDNS,
		},
		{
			name: "client supplied URI identity",
			der:  withURI,
		},
		{
			name: "client requested CA privileges",
			der:  withCAExtension,
		},
		{
			name: "trailing DER data",
			der:  trailingDER,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			publicKey, err := agentpki.ParseCSR(tt.der)

			if !errors.Is(err, agentpki.ErrInvalidCSR) {
				t.Fatalf(
					"expected invalid CSR error, got %v",
					err,
				)
			}

			if publicKey != nil {
				t.Fatal("invalid CSR returned a public key")
			}
		})
	}
}

func TestCreateCSRInvalidKey(t *testing.T) {
	tests := []struct {
		name string
		key  *mldsa.PrivateKey
	}{
		{
			name: "missing private key",
		},
		{
			name: "wrong parameter set",
			key:  newTestKey(t, mldsa.MLDSA44()),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			der, err := agentpki.CreateCSR(tt.key)

			if !errors.Is(err, agentpki.ErrCSRCreation) {
				t.Fatalf(
					"expected CSR creation error, got %v",
					err,
				)
			}

			if der != nil {
				t.Fatal("invalid key returned a CSR")
			}
		})
	}
}
