package apitls

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

// The files Create writes. Clients need CAFile only.
const (
	CAFile   = "ca.crt"
	CertFile = "server.crt"
	KeyFile  = "server.key"
)

const clockSkew = 5 * time.Minute

// Create writes a new authority certificate and a server certificate for the
// hosts into dir. The key of the authority is not kept: it can sign nothing
// later, and renewing means running Create again. No file is overwritten.
func Create(dir string, hosts []string, lifetime time.Duration) error {
	if len(hosts) == 0 || lifetime <= 0 {
		return errors.New("a host name and a lifetime are required")
	}

	notBefore := time.Now().UTC().Truncate(time.Second).Add(-clockSkew)

	authorityKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return fmt.Errorf("generate authority key: %w", err)
	}

	authority := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "swellfin API CA"},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(lifetime),
		SignatureAlgorithm:    x509.MLDSA65,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	authorityDER, err := x509.CreateCertificate(rand.Reader, authority, authority,
		authorityKey.PublicKey(), authorityKey)
	if err != nil {
		return fmt.Errorf("create authority: %w", err)
	}

	serverKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return fmt.Errorf("generate server key: %w", err)
	}

	server := &x509.Certificate{
		Subject:            pkix.Name{CommonName: hosts[0]},
		NotBefore:          notBefore,
		NotAfter:           authority.NotAfter,
		SignatureAlgorithm: x509.MLDSA65,
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			server.IPAddresses = append(server.IPAddresses, ip)
		} else {
			server.DNSNames = append(server.DNSNames, host)
		}
	}

	serverDER, err := x509.CreateCertificate(rand.Reader, server, authority, serverKey.PublicKey(), authorityKey)
	if err != nil {
		return fmt.Errorf("create server certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		return fmt.Errorf("encode server key: %w", err)
	}
	defer clear(keyDER)

	return writeFiles(dir, []pemFile{
		{CAFile, "CERTIFICATE", authorityDER, 0o644},
		{CertFile, "CERTIFICATE", serverDER, 0o644},
		{KeyFile, "PRIVATE KEY", keyDER, 0o600},
	})
}

type pemFile struct {
	name, block string
	der         []byte
	mode        os.FileMode
}

// writeFiles creates all files or none.
func writeFiles(dir string, files []pemFile) (err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create TLS directory: %w", err)
	}

	var written []string

	defer func() {
		if err != nil {
			for _, path := range written {
				_ = os.Remove(path)
			}
		}
	}()

	for _, file := range files {
		path := filepath.Join(dir, file.name)

		handle, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, file.mode)
		if err != nil {
			return fmt.Errorf("create %s: %w", file.name, err)
		}

		written = append(written, path)
		err = pem.Encode(handle, &pem.Block{Type: file.block, Bytes: file.der})

		if err := errors.Join(err, handle.Close()); err != nil {
			return fmt.Errorf("write %s: %w", file.name, err)
		}
	}

	return nil
}
