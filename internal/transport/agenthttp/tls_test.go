package agenthttp

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/codify-studios/swellfin/internal/agent/protocol"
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

	t.Cleanup(func() {
		clear(privateKey)
	})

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

	t.Cleanup(func() {
		clear(privateKey)
	})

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
			config, err := NewTLSConfig(
				test.certificate,
				test.authority,
			)

			if !errors.Is(err, ErrInvalidTLSConfig) {
				t.Fatalf("unexpected error: %v", err)
			}

			if config != nil {
				t.Fatal("invalid configuration returned TLS config")
			}
		})
	}

	t.Log("accepting valid server certificate")

	config, err := NewTLSConfig(valid, authority)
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

type tlsTestObservation struct {
	Version       uint16
	Group         uint16
	Authenticated bool
	Resumed       bool
}

func TestAgentTLSHandshakes(t *testing.T) {
	authority, err := agentpki.GenerateAuthority()
	if err != nil {
		t.Fatal(err)
	}

	foreignAuthority, err := agentpki.GenerateAuthority()
	if err != nil {
		t.Fatal(err)
	}

	serverCertificate := newTestServerCertificate(t, nil)

	agentCertificate := newTestClientCertificate(
		t,
		authority,
	)

	foreignCertificate := newTestClientCertificate(
		t,
		foreignAuthority,
	)

	config, err := NewTLSConfig(
		serverCertificate,
		authority,
	)
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewUnstartedServer(
		http.HandlerFunc(func(
			w http.ResponseWriter,
			r *http.Request,
		) {
			if r.TLS == nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}

			observation := tlsTestObservation{
				Version: r.TLS.Version,
				Group:   uint16(r.TLS.CurveID),
				Authenticated: len(r.TLS.PeerCertificates) > 0 &&
					len(r.TLS.VerifiedChains) > 0,
				Resumed: r.TLS.DidResume,
			}

			w.Header().Set(
				"Content-Type",
				"application/json",
			)

			_ = json.NewEncoder(w).Encode(observation)
		}),
	)

	server.TLS = config

	server.StartTLS()
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(serverCertificate.Leaf)

	tests := []struct {
		name          string
		configure     func(*tls.Config)
		group         tls.CurveID
		authenticated bool
		rejected      bool
	}{
		{
			name: "enrollment without client certificate",
			configure: func(c *tls.Config) {
				c.CurvePreferences = []tls.CurveID{
					tls.X25519MLKEM768,
				}
			},
			group: tls.X25519MLKEM768,
		},
		{
			name: "hybrid mutual TLS",
			configure: func(c *tls.Config) {
				c.CurvePreferences = []tls.CurveID{
					tls.X25519MLKEM768,
					tls.X25519,
				}
				c.Certificates = []tls.Certificate{
					agentCertificate,
				}
			},
			group:         tls.X25519MLKEM768,
			authenticated: true,
		},
		{
			name: "classical fallback",
			configure: func(c *tls.Config) {
				c.CurvePreferences = []tls.CurveID{
					tls.X25519,
				}
				c.Certificates = []tls.Certificate{
					agentCertificate,
				}
			},
			group:         tls.X25519,
			authenticated: true,
		},
		{
			name: "reject TLS 1.2",
			configure: func(c *tls.Config) {
				c.MinVersion = tls.VersionTLS12
				c.MaxVersion = tls.VersionTLS12
			},
			rejected: true,
		},
		{
			name: "reject unsupported key exchange",
			configure: func(c *tls.Config) {
				c.CurvePreferences = []tls.CurveID{
					tls.CurveP256,
				}
			},
			rejected: true,
		},
		{
			name: "reject foreign agent certificate",
			configure: func(c *tls.Config) {
				c.GetClientCertificate = func(
					_ *tls.CertificateRequestInfo,
				) (*tls.Certificate, error) {
					return &foreignCertificate, nil
				}
			},
			rejected: true,
		},
		{
			name: "reject untrusted server",
			configure: func(c *tls.Config) {
				c.RootCAs = x509.NewCertPool()
			},
			rejected: true,
		},
		{
			name: "reject incorrect server hostname",
			configure: func(c *tls.Config) {
				c.ServerName = "foreign.example.com"
			},
			rejected: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clientTLS := &tls.Config{
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
				RootCAs:    roots,
				CurvePreferences: []tls.CurveID{
					tls.X25519MLKEM768,
					tls.X25519,
				},
			}

			test.configure(clientTLS)

			transport := &http.Transport{
				TLSClientConfig: clientTLS,
			}
			defer transport.CloseIdleConnections()

			client := &http.Client{
				Transport: transport,
				Timeout:   5 * time.Second,
			}

			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}

			response, err := client.Do(request)

			if test.rejected {
				if response != nil {
					response.Body.Close()
				}

				if err == nil {
					t.Fatal("invalid TLS connection succeeded")
				}

				return
			}

			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()

			if response.StatusCode != http.StatusOK {
				t.Fatalf(
					"unexpected HTTP status: %d",
					response.StatusCode,
				)
			}

			var observation tlsTestObservation

			err = json.NewDecoder(response.Body).
				Decode(&observation)
			if err != nil {
				t.Fatal(err)
			}

			if observation.Version != tls.VersionTLS13 ||
				observation.Group != uint16(test.group) ||
				observation.Authenticated != test.authenticated ||
				observation.Resumed {
				t.Fatalf(
					"unexpected TLS observation: %+v",
					observation,
				)
			}
		})
	}
}
