package agenthttp_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codify-studios/swellfin/internal/modules/agents/agenthttp"
	"github.com/codify-studios/swellfin/internal/platform/security/agentpki"
)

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

	config, err := agenthttp.NewTLSConfig(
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
			name: "reject classical key exchange",
			configure: func(c *tls.Config) {
				c.CurvePreferences = []tls.CurveID{
					tls.X25519,
				}
				c.Certificates = []tls.Certificate{
					agentCertificate,
				}
			},
			rejected: true,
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
