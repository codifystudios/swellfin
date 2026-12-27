package agenthttp

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
	"time"

	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

var ErrInvalidTLSConfig = errors.New(
	"invalid agent TLS configuration",
)

func NewTLSConfig(
	serverCertificate tls.Certificate,
	authority *agentpki.Authority,
) (*tls.Config, error) {
	if authority == nil {
		return nil, ErrInvalidTLSConfig
	}

	authorityDER := authority.CertificateDER()

	if len(authorityDER) == 0 {
		return nil, ErrInvalidTLSConfig
	}

	ca, err := x509.ParseCertificate(authorityDER)
	if err != nil {
		return nil, ErrInvalidTLSConfig
	}

	now := time.Now().UTC()

	if now.Before(ca.NotBefore) ||
		!now.Before(ca.NotAfter) {
		return nil, ErrInvalidTLSConfig
	}

	if len(serverCertificate.Certificate) == 0 {
		return nil, ErrInvalidTLSConfig
	}

	leaf, err := x509.ParseCertificate(
		serverCertificate.Certificate[0],
	)
	if err != nil {
		return nil, ErrInvalidTLSConfig
	}

	if leaf.IsCA ||
		now.Before(leaf.NotBefore) ||
		!now.Before(leaf.NotAfter) ||
		len(leaf.UnhandledCriticalExtensions) != 0 {
		return nil, ErrInvalidTLSConfig
	}

	if !slices.Contains(
		leaf.ExtKeyUsage,
		x509.ExtKeyUsageServerAuth,
	) {
		return nil, ErrInvalidTLSConfig
	}

	if len(leaf.DNSNames) == 0 &&
		len(leaf.IPAddresses) == 0 {
		return nil, ErrInvalidTLSConfig
	}

	// Server certificates must not originate from
	// the dedicated agent client certificate authority.
	if leaf.Equal(ca) ||
		leaf.CheckSignatureFrom(ca) == nil {
		return nil, ErrInvalidTLSConfig
	}

	for _, der := range serverCertificate.Certificate {
		if bytes.Equal(der, authorityDER) {
			return nil, ErrInvalidTLSConfig
		}
	}

	signer, ok := serverCertificate.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, ErrInvalidTLSConfig
	}

	publicKeyDER, err := x509.MarshalPKIXPublicKey(
		signer.Public(),
	)
	if err != nil {
		return nil, ErrInvalidTLSConfig
	}

	if !bytes.Equal(
		publicKeyDER,
		leaf.RawSubjectPublicKeyInfo,
	) {
		return nil, ErrInvalidTLSConfig
	}

	serverCertificate.Leaf = leaf

	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,

		Certificates: []tls.Certificate{
			serverCertificate,
		},

		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  authority.ClientCAPool(),

		SessionTicketsDisabled: true,

		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
		},

		VerifyConnection: func(
			connection tls.ConnectionState,
		) error {
			if connection.Version != tls.VersionTLS13 ||
				connection.DidResume {
				return ErrInvalidTLSConfig
			}

			// A client certificate is not available during
			// initial enrollment. The HTTP handler must
			// restrict this case to the enrollment endpoint.
			if len(connection.PeerCertificates) == 0 {
				return nil
			}

			if connection.PeerCertificates[0] == nil ||
				len(connection.VerifiedChains) == 0 {
				return agentpki.ErrInvalidClientCertificate
			}

			_, err := authority.VerifyClientCertificate(
				connection.PeerCertificates[0].Raw,
				time.Now().UTC(),
			)

			return err
		},
	}, nil
}
