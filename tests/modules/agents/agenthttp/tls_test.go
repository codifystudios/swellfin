package agenthttp_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/modules/agents/agenthttp"
	"github.com/codify-studios/swellfin/internal/platform/agent/protocol"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

func newTestServerCertificate(
	t *testing.T,
	configure func(*x509.Certificate),
) tls.Certificate {
	t.Helper()

	publicKey, privateKey, err := ed25519.GenerateKey(
		rand.Reader,
	)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "swellfin test server",
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
		DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{
			net.ParseIP("127.0.0.1"),
			net.ParseIP("::1"),
		},
	}

	if configure != nil {
		configure(template)
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		publicKey,
		privateKey,
	)
	if err != nil {
		t.Fatal(err)
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  privateKey,
		Leaf:        leaf,
	}
}

func newTestClientCertificate(
	t *testing.T,
	authority *agentpki.Authority,
) tls.Certificate {
	t.Helper()

	privateKey, csr, err := agentpki.GenerateKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}

	issued, err := authority.Issue(
		csr,
		agentpki.CertificateIdentity{
			Identity: protocol.Identity{
				AgentID:     uuid.New(),
				WorkspaceID: uuid.New(),
				TargetID:    uuid.New(),
			},
			CredentialID: uuid.New(),
		},
		time.Now().UTC(),
	)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{
		Certificate: [][]byte{
			issued.CertificateDER,
			authority.CertificateDER(),
		},
		PrivateKey: privateKey,
	}
}

func TestAgentTLSConfigValidation(t *testing.T) {
	authority, err := agentpki.GenerateAuthority()
	if err != nil {
		t.Fatal(err)
	}

	valid := newTestServerCertificate(t, nil)

	foreignKey := newTestServerCertificate(t, nil)

	wrongKey := valid
	wrongKey.PrivateKey = foreignKey.PrivateKey

	missingKey := valid
	missingKey.PrivateKey = nil

	wrongChain := valid
	wrongChain.Certificate = [][]byte{
		valid.Certificate[0],
		authority.CertificateDER(),
	}

	tests := []struct {
		name        string
		certificate tls.Certificate
		authority   *agentpki.Authority
	}{
		{
			"missing authority",
			valid,
			nil,
		},
		{
			"missing certificate",
			tls.Certificate{},
			authority,
		},
		{
			"malformed certificate",
			tls.Certificate{
				Certificate: [][]byte{
					[]byte("invalid certificate"),
				},
			},
			authority,
		},
		{
			"missing private key",
			missingKey,
			authority,
		},
		{
			"foreign private key",
			wrongKey,
			authority,
		},
		{
			"agent CA in server certificate chain",
			wrongChain,
			authority,
		},
		{
			"agent client certificate as server certificate",
			newTestClientCertificate(t, authority),
			authority,
		},
		{
			"missing server authentication usage",
			newTestServerCertificate(
				t,
				func(cert *x509.Certificate) {
					cert.ExtKeyUsage = nil
				},
			),
			authority,
		},
		{
			"missing server identity",
			newTestServerCertificate(
				t,
				func(cert *x509.Certificate) {
					cert.DNSNames = nil
					cert.IPAddresses = nil
				},
			),
			authority,
		},
		{
			"CA certificate",
			newTestServerCertificate(
				t,
				func(cert *x509.Certificate) {
					cert.IsCA = true
					cert.KeyUsage |= x509.KeyUsageCertSign
				},
			),
			authority,
		},
		{
			"expired certificate",
			newTestServerCertificate(
				t,
				func(cert *x509.Certificate) {
					cert.NotBefore = time.Now().Add(-2 * time.Hour)
					cert.NotAfter = time.Now().Add(-time.Hour)
				},
			),
			authority,
		},
		{
			"not yet valid certificate",
			newTestServerCertificate(
				t,
				func(cert *x509.Certificate) {
					cert.NotBefore = time.Now().Add(time.Hour)
				},
			),
			authority,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config, err := agenthttp.NewTLSConfig(
				test.certificate,
				test.authority,
			)

			if !errors.Is(err, agenthttp.ErrInvalidTLSConfig) {
				t.Fatalf("unexpected error: %v", err)
			}

			if config != nil {
				t.Fatal("invalid configuration returned TLS config")
			}
		})
	}

	t.Log("accepting valid server certificate")

	config, err := agenthttp.NewTLSConfig(valid, authority)
	if err != nil {
		t.Fatal(err)
	}

	if config.MinVersion != tls.VersionTLS13 ||
		config.MaxVersion != tls.VersionTLS13 ||
		config.ClientAuth != tls.VerifyClientCertIfGiven ||
		!config.SessionTicketsDisabled ||
		config.ClientCAs == nil ||
		config.VerifyConnection == nil {
		t.Fatal("unexpected TLS configuration")
	}
}
