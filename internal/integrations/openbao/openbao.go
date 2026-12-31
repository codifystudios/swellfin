// Package openbao wraps data keys with the Transit engine of an OpenBao server.
package openbao

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/codify-studios/swellfin/internal/platform/security/encryption"
)

// ProviderName identifies keys that OpenBao wraps.
const ProviderName = "openbao"

const (
	maxTokenBytes       = 16 * 1024
	maxBaoResponseBytes = 128 * 1024
)

type Config struct {
	Address    string
	InstanceID string
	Mount      string
	KeyName    string
	Namespace  string
	TokenFile  string
	CAFile     string
}

type Provider struct {
	ref       encryption.KeyRef
	base      string
	mount     string
	keyName   string
	namespace string
	tokenFile string
	client    *http.Client
}

var _ encryption.KeyProvider = (*Provider)(nil)

// New requires a verified HTTPS endpoint,
// a private token file and an existing non-exportable,
// derived AES-256-GCM Transit key.
//
// The application does not create, export, delete or
// directly rotate the Transit master key.
func New(
	ctx context.Context,
	cfg Config,
) (*Provider, error) {
	address, err := url.Parse(cfg.Address)

	if err != nil ||
		address.Scheme != "https" ||
		address.Hostname() == "" ||
		address.User != nil ||
		address.RawQuery != "" ||
		address.ForceQuery ||
		address.Fragment != "" ||
		address.RawPath != "" ||
		(address.Path != "" && address.Path != "/") {
		return nil, encryption.ErrInvalidConfiguration
	}

	if !encryption.ValidName(cfg.InstanceID) ||
		!validPath(cfg.Mount) ||
		!encryption.ValidName(cfg.KeyName) ||
		(cfg.Namespace != "" && !validPath(cfg.Namespace)) {
		return nil, encryption.ErrInvalidConfiguration
	}

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
	}

	if cfg.CAFile != "" {
		roots, err := loadRoots(cfg.CAFile)
		if err != nil {
			return nil, err
		}

		tlsConfig.RootCAs = roots
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,

		ForceAttemptHTTP2:      true,
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  8 * time.Second,
		IdleConnTimeout:        30 * time.Second,
		MaxIdleConnsPerHost:    4,
		MaxResponseHeaderBytes: 64 * 1024,
	}

	provider := &Provider{
		ref: encryption.KeyRef{
			Provider: ProviderName,
			KeyID: cfg.InstanceID +
				":" + cfg.Namespace +
				":" + cfg.Mount +
				":" + cfg.KeyName,
		},

		base:      strings.TrimSuffix(address.String(), "/"),
		mount:     cfg.Mount,
		keyName:   cfg.KeyName,
		namespace: cfg.Namespace,
		tokenFile: cfg.TokenFile,

		client: &http.Client{
			Transport: transport,
			Timeout:   15 * time.Second,

			CheckRedirect: func(
				_ *http.Request,
				_ []*http.Request,
			) error {
				return http.ErrUseLastResponse
			},
		},
	}

	if !provider.ref.Valid() {
		transport.CloseIdleConnections()

		return nil, encryption.ErrInvalidConfiguration
	}

	if err := provider.checkKey(ctx); err != nil {
		transport.CloseIdleConnections()

		return nil, err
	}

	return provider, nil
}

func loadRoots(
	path string,
) (*x509.CertPool, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, encryption.ErrInvalidConfiguration
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, encryption.ErrInvalidConfiguration
	}

	const maxCABytes = 1024 * 1024

	pem, err := io.ReadAll(
		io.LimitReader(file, maxCABytes+1),
	)

	if err != nil || len(pem) > maxCABytes {
		return nil, encryption.ErrInvalidConfiguration
	}

	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		return nil, encryption.ErrInvalidConfiguration
	}

	if !roots.AppendCertsFromPEM(pem) {
		return nil, encryption.ErrInvalidConfiguration
	}

	return roots, nil
}

func validPath(path string) bool {
	if len(path) == 0 || len(path) > 200 {
		return false
	}

	for _, segment := range strings.Split(path, "/") {
		if !encryption.ValidName(segment) {
			return false
		}
	}

	return true
}

func (p *Provider) Ref() encryption.KeyRef {
	return p.ref
}

func (p *Provider) Close() {
	p.client.CloseIdleConnections()
}

func (p *Provider) checkKey(
	ctx context.Context,
) error {
	var key struct {
		Type                 string `json:"type"`
		Derived              bool   `json:"derived"`
		ConvergentEncryption bool   `json:"convergent_encryption"`
		Exportable           bool   `json:"exportable"`
		AllowPlaintextBackup bool   `json:"allow_plaintext_backup"`
		LatestVersion        uint32 `json:"latest_version"`
	}

	err := p.call(
		ctx,
		http.MethodGet,
		"keys",
		nil,
		&key,
	)
	if err != nil {
		return err
	}

	if key.Type != "aes256-gcm96" ||
		!key.Derived ||
		key.ConvergentEncryption ||
		key.Exportable ||
		key.AllowPlaintextBackup ||
		key.LatestVersion == 0 {
		return encryption.ErrInvalidConfiguration
	}

	return nil
}
