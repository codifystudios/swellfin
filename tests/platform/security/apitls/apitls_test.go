package apitls_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/platform/security/apitls"
)

// serve accepts TLS connections with the config and answers one byte.
func serve(t *testing.T, config *tls.Config) string {
	t.Helper()

	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}

			go func() {
				defer func() { _ = connection.Close() }()
				_, _ = connection.Write([]byte{1})
			}()
		}
	}()

	return listener.Addr().String()
}

func dial(t *testing.T, address string, config *tls.Config) (tls.ConnectionState, error) {
	t.Helper()

	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: config}

	connection, err := dialer.DialContext(t.Context(), "tcp", address)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer func() { _ = connection.Close() }()

	_, err = io.ReadFull(connection, make([]byte, 1))

	return connection.(*tls.Conn).ConnectionState(), err
}

func TestPostQuantumOnly(t *testing.T) {
	dir := t.TempDir()
	if err := apitls.Create(dir, []string{"127.0.0.1", "swellfin"}, time.Hour); err != nil {
		t.Fatal(err)
	}

	config, err := apitls.Config(filepath.Join(dir, apitls.CertFile), filepath.Join(dir, apitls.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	address := serve(t, config)

	authority, err := os.ReadFile(filepath.Join(dir, apitls.CAFile))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(authority) {
		t.Fatal("no authority certificate")
	}

	state, err := dial(t, address, &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	if state.CurveID != tls.X25519MLKEM768 || state.Version != tls.VersionTLS13 ||
		state.PeerCertificates[0].SignatureAlgorithm != x509.MLDSA65 {
		t.Fatalf("handshake: %v %v", state.CurveID, state.PeerCertificates[0].SignatureAlgorithm)
	}

	for name, client := range map[string]*tls.Config{
		"classical key exchange": {
			RootCAs: roots, MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		},
		"TLS 1.2": {RootCAs: roots, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
	} {
		if _, err := dial(t, address, client); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	if err := apitls.Create(dir, []string{"swellfin"}, time.Hour); err == nil {
		t.Fatal("overwrote the certificates")
	}
}

func TestClassicalCertificateIsRejected(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	for path, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: certificate},
		keyFile:  {Type: "PRIVATE KEY", Bytes: private},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := apitls.Config(certFile, keyFile); err == nil {
		t.Fatal("an ECDSA certificate was accepted")
	}
}
