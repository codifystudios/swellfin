package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/codify-studios/swellfin/internal/platform/security/apitls"
)

// NewTLSCommand creates the certificates of a headless instance.
func NewTLSCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tls",
		Short: "Manage the TLS certificates of the headless API",
	}

	var (
		dir   string
		hosts []string
		days  int
	)

	create := &cobra.Command{
		Use:   "init",
		Short: "Create an ML-DSA-65 certificate authority and server certificate",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if days < 1 || days > 397 {
				return errors.New("--days has to be between 1 and 397")
			}

			if err := apitls.Create(dir, hosts, time.Duration(days)*24*time.Hour); err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Created %s, %s and %s in %s\nGive clients %s only.\n",
				apitls.CAFile, apitls.CertFile, apitls.KeyFile, dir, apitls.CAFile)

			return nil
		},
	}
	create.Flags().StringVar(&dir, "dir", "", "Directory for the new files")
	create.Flags().StringSliceVar(&hosts, "host", nil, "Name or IP clients use; repeat for more")
	create.Flags().IntVar(&days, "days", 365, "Days until the certificates expire")
	_ = create.MarkFlagRequired("dir")
	_ = create.MarkFlagRequired("host")
	cmd.AddCommand(create)

	return cmd
}
