package cli

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/spf13/cobra"
)

// NewHealthCommand asks a health endpoint, for containers without a shell.
func NewHealthCommand() *cobra.Command {
	var authority string

	cmd := &cobra.Command{
		Use:   "health <url>",
		Short: "Fail unless the health endpoint answers 200",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
			defer transport.CloseIdleConnections()

			if authority != "" {
				data, err := os.ReadFile(authority)
				if err != nil {
					return fmt.Errorf("read authority certificate: %w", err)
				}

				roots := x509.NewCertPool()
				if !roots.AppendCertsFromPEM(data) {
					return errors.New("no certificate in the authority file")
				}

				transport.TLSClientConfig.RootCAs = roots
			}

			request, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, args[0], nil)
			if err != nil {
				return err
			}

			response, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Do(request)
			if err != nil {
				return err
			}
			defer func() { _ = response.Body.Close() }()

			if response.StatusCode != http.StatusOK {
				return fmt.Errorf("unhealthy: HTTP %d", response.StatusCode)
			}

			return nil
		},
	}
	cmd.Flags().StringVar(&authority, "ca", "", "Authority certificate to trust")

	return cmd
}
