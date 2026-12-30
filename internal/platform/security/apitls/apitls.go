// Package apitls holds the TLS of the headless HTTP API: ML-DSA-65
// certificates, TLS 1.3 and X25519MLKEM768, nothing else. It has its own
// certificate authority, apart from the one of the agents.
package apitls

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// Config serves the certificate and key, which have to be ML-DSA-65.
func Config(certFile, keyFile string) (*tls.Config, error) {
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate: %w", err)
	}

	leaf := certificate.Leaf

	key, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || key.Parameters() != mldsa.MLDSA65() || leaf.SignatureAlgorithm != x509.MLDSA65 {
		return nil, errors.New("the TLS certificate and its signature have to be ML-DSA-65")
	}

	if now := time.Now(); now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, errors.New("the TLS certificate is not valid now")
	}

	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{certificate},
	}, nil
}
