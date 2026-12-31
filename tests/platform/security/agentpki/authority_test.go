package agentpki_test

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

func createTestCA(
	t *testing.T,
	configure func(*x509.Certificate),
) ([]byte, *mldsa.PrivateKey) {
	t.Helper()

	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}

	publicKey := privateKey.PublicKey()

	now := time.Now().UTC().Truncate(time.Second)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),

		Subject: pkix.Name{
			CommonName: "swellfin Test Agent CA",
		},

		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(30 * 24 * time.Hour),

		SignatureAlgorithm: x509.MLDSA65,

		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,

		KeyUsage: x509.KeyUsageCertSign |
			x509.KeyUsageCRLSign,

		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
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

	return der, privateKey
}

func newTestAuthority(t *testing.T) *agentpki.Authority {
	t.Helper()

	authority, _, _ := newTestCA(t)

	return authority
}

// newTestCA also returns what a test needs to sign certificates of its own.
func newTestCA(t *testing.T) (*agentpki.Authority, *x509.Certificate, *mldsa.PrivateKey) {
	t.Helper()

	der, privateKey := createTestCA(t, nil)

	authority, err := agentpki.NewAuthority(der, privateKey)
	if err != nil {
		t.Fatal(err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	return authority, certificate, privateKey
}

func TestAuthorityIssue(t *testing.T) {
	authority := newTestAuthority(t)
	identity := testCertificateIdentity()

	privateKey, csr, err := agentpki.GenerateKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)

	t.Log("issuing a scoped agent client certificate")

	issued, err := authority.Issue(
		csr,
		identity,
		now,
	)
	if err != nil {
		t.Fatal(err)
	}

	certificate, err := x509.ParseCertificate(
		issued.CertificateDER,
	)
	if err != nil {
		t.Fatal(err)
	}

	parsedIdentity, err := agentpki.IdentityFromCertificate(
		certificate,
	)
	if err != nil {
		t.Fatal(err)
	}

	if parsedIdentity != identity {
		t.Fatal("issued identity mismatch")
	}

	if certificate.IsCA ||
		!certificate.BasicConstraintsValid {
		t.Fatal("invalid agent certificate constraints")
	}

	if certificate.KeyUsage !=
		x509.KeyUsageDigitalSignature {
		t.Fatal("unexpected certificate key usage")
	}

	if len(certificate.ExtKeyUsage) != 1 ||
		certificate.ExtKeyUsage[0] !=
			x509.ExtKeyUsageClientAuth {
		t.Fatal("unexpected extended key usage")
	}

	publicKey, ok := certificate.PublicKey.(*mldsa.PublicKey)
	if !ok {
		t.Fatal("unexpected public key algorithm")
	}

	if !publicKey.Equal(privateKey.PublicKey()) {
		t.Fatal("certificate public key mismatch")
	}

	expectedSerial := new(big.Int).SetBytes(
		identity.CredentialID[:],
	)

	if certificate.SerialNumber.Cmp(
		expectedSerial,
	) != 0 {
		t.Fatal("certificate serial number mismatch")
	}

	if !issued.NotBefore.Equal(
		now.Add(-agentpki.CredentialClockSkew),
	) {
		t.Fatal("unexpected validity start")
	}

	if issued.ExpiresAt.Sub(
		issued.NotBefore,
	) != agentpki.CredentialLifetime {
		t.Fatal("unexpected certificate lifetime")
	}

	if issued.Fingerprint != sha256.Sum256(
		certificate.Raw,
	) {
		t.Fatal("certificate fingerprint mismatch")
	}

	if issued.PublicKeyFingerprint != sha256.Sum256(
		certificate.RawSubjectPublicKeyInfo,
	) {
		t.Fatal("public key fingerprint mismatch")
	}

	if issued.IssuerFingerprint != sha256.Sum256(
		authority.CertificateDER(),
	) {
		t.Fatal("issuer fingerprint mismatch")
	}

	t.Log("verifying client authentication")

	_, err = certificate.Verify(
		x509.VerifyOptions{
			Roots:       authority.ClientCAPool(),
			CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{
				x509.ExtKeyUsageClientAuth,
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	t.Log("rejecting server authentication")

	_, err = certificate.Verify(
		x509.VerifyOptions{
			Roots:       authority.ClientCAPool(),
			CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{
				x509.ExtKeyUsageServerAuth,
			},
		},
	)
	if err == nil {
		t.Fatal("agent certificate accepted for server authentication")
	}

	t.Log("rejecting a foreign trust anchor")

	foreign := newTestAuthority(t)

	_, err = certificate.Verify(
		x509.VerifyOptions{
			Roots:       foreign.ClientCAPool(),
			CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{
				x509.ExtKeyUsageClientAuth,
			},
		},
	)
	if err == nil {
		t.Fatal("foreign authority accepted")
	}

	t.Log("rejecting an expired certificate")

	_, err = certificate.Verify(
		x509.VerifyOptions{
			Roots: authority.ClientCAPool(),

			CurrentTime: issued.ExpiresAt.Add(time.Second),

			KeyUsages: []x509.ExtKeyUsage{
				x509.ExtKeyUsageClientAuth,
			},
		},
	)
	if err == nil {
		t.Fatal("expired certificate accepted")
	}
}

func TestNewAuthorityValidation(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*x509.Certificate)
		wantErr   error
	}{
		{
			name: "non-CA certificate",
			configure: func(c *x509.Certificate) {
				c.IsCA = false
				c.MaxPathLenZero = false
			},
			wantErr: agentpki.ErrInvalidAuthority,
		},
		{
			name: "missing signing permission",
			configure: func(c *x509.Certificate) {
				c.KeyUsage = x509.KeyUsageDigitalSignature
			},
			wantErr: agentpki.ErrInvalidAuthority,
		},
		{
			name: "unrestricted CA path length",
			configure: func(c *x509.Certificate) {
				c.MaxPathLenZero = false
			},
			wantErr: agentpki.ErrInvalidAuthority,
		},
		{
			name: "missing extended key usage",
			configure: func(c *x509.Certificate) {
				c.ExtKeyUsage = nil
			},
			wantErr: agentpki.ErrInvalidAuthority,
		},
		{
			name: "server authentication authority",
			configure: func(c *x509.Certificate) {
				c.ExtKeyUsage = []x509.ExtKeyUsage{
					x509.ExtKeyUsageServerAuth,
				}
			},
			wantErr: agentpki.ErrInvalidAuthority,
		},
		{
			name: "expired authority",
			configure: func(c *x509.Certificate) {
				c.NotBefore = time.Now().Add(-24 * time.Hour)
				c.NotAfter = time.Now().Add(-time.Hour)
			},
			wantErr: agentpki.ErrAuthorityUnavailable,
		},
		{
			name: "not yet valid authority",
			configure: func(c *x509.Certificate) {
				c.NotBefore = time.Now().Add(time.Hour)
			},
			wantErr: agentpki.ErrAuthorityUnavailable,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			der, privateKey := createTestCA(
				t,
				tt.configure,
			)

			authority, err := agentpki.NewAuthority(
				der,
				privateKey,
			)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf(
					"expected %v, got %v",
					tt.wantErr,
					err,
				)
			}

			if authority != nil {
				t.Fatal("invalid CA was initialized")
			}
		})
	}
}

func TestAuthorityKeyMismatch(t *testing.T) {
	der, privateKey := createTestCA(t, nil)

	foreignKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		der  []byte
		key  *mldsa.PrivateKey
	}{
		{
			name: "foreign private key",
			der:  der,
			key:  foreignKey,
		},
		{
			name: "missing private key",
			der:  der,
		},
		{
			name: "malformed CA certificate",
			der:  []byte{1, 2, 3},
			key:  privateKey,
		},
		{
			name: "wrong parameter set",
			der:  der,
			key:  newTestKey(t, mldsa.MLDSA87()),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authority, err := agentpki.NewAuthority(
				tt.der,
				tt.key,
			)

			if !errors.Is(
				err,
				agentpki.ErrInvalidAuthority,
			) {
				t.Fatal("expected invalid authority error")
			}

			if authority != nil {
				t.Fatal("unexpected authority")
			}
		})
	}
}

func TestAuthorityIssueRejection(t *testing.T) {
	authority, certificate, _ := newTestCA(t)

	_, csr, err := agentpki.GenerateKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()

	identity := testCertificateIdentity()

	tests := []struct {
		name      string
		authority *agentpki.Authority
		csr       []byte
		identity  agentpki.CertificateIdentity
		now       time.Time
		wantErr   error
	}{
		{
			name:     "missing authority",
			csr:      csr,
			identity: identity,
			now:      now,
			wantErr:  agentpki.ErrAuthorityUnavailable,
		},
		{
			name:      "invalid CSR",
			authority: authority,
			csr:       []byte{1, 2, 3},
			identity:  identity,
			now:       now,
			wantErr:   agentpki.ErrInvalidCSR,
		},
		{
			name:      "invalid machine identity",
			authority: authority,
			csr:       csr,
			now:       now,
			wantErr:   agentpki.ErrInvalidCertificateIdentity,
		},
		{
			name:      "missing server time",
			authority: authority,
			csr:       csr,
			identity:  identity,
			wantErr:   agentpki.ErrAuthorityUnavailable,
		},
		{
			name:      "authority expires before credential",
			authority: authority,
			csr:       csr,
			identity:  identity,
			now: certificate.NotAfter.Add(
				-time.Hour,
			),
			wantErr: agentpki.ErrAuthorityUnavailable,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issued, err := tt.authority.Issue(
				tt.csr,
				tt.identity,
				tt.now,
			)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf(
					"expected %v, got %v",
					tt.wantErr,
					err,
				)
			}

			if issued.CertificateDER != nil {
				t.Fatal("invalid request returned a certificate")
			}
		})
	}
}
