package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/codify-studios/swellfin/internal/modules/servicetokens"
	"github.com/codify-studios/swellfin/internal/platform/config"
	"github.com/codify-studios/swellfin/internal/platform/database"
)

// tokenFlags describe a token to create and where to put it.
type tokenFlags struct {
	name, role, file string
	days             int
}

func (f *tokenFlags) register(cmd *cobra.Command, prefix string) {
	cmd.Flags().StringVar(&f.name, prefix+"name", "", "What the token is for")
	cmd.Flags().StringVar(&f.role, prefix+"role", "admin", "owner, admin, member or viewer")
	cmd.Flags().IntVar(&f.days, prefix+"days", 90, "Days until the token expires, 365 at most")
	cmd.Flags().StringVar(&f.file, "token-file", "",
		"Write the token to this new file (mode 0600) instead of standard output")
}

// deliver creates the token and hands it over once. The file is opened first,
// so that nothing is created if the token could not be written.
func (f *tokenFlags) deliver(
	out io.Writer,
	create func(servicetokens.CreateInput) (servicetokens.Created, error),
) (summary servicetokens.Summary, err error) {
	var file *os.File

	if f.file != "" {
		file, err = os.OpenFile(f.file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return summary, fmt.Errorf("create token file: %w", err)
		}

		out = file

		defer func() {
			err = errors.Join(err, file.Close())
			if err != nil {
				_ = os.Remove(f.file)
			}
		}()
	}

	created, err := create(servicetokens.CreateInput{Name: f.name, Role: f.role, ExpiresInDays: &f.days})
	if err != nil {
		return summary, err
	}

	_, err = fmt.Fprintln(out, created.Token.Reveal())

	return created.Summary, err
}

// withTokens runs fn with the token service. It needs the database only.
func withTokens(cmd *cobra.Command, fn func(context.Context, *servicetokens.Service) error) error {
	databaseURL, err := config.LoadDatabaseURL()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
	defer cancel()

	store, err := database.Open(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer store.Close()

	return fn(ctx, servicetokens.NewService(store.Client))
}

// NewTokenCommand manages service tokens without a login.
func NewTokenCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Manage service tokens",
	}

	var workspaceSlug string

	cmd.PersistentFlags().StringVar(&workspaceSlug, "workspace", "default", "Workspace slug")
	cmd.AddCommand(
		newTokenCreateCommand(&workspaceSlug),
		newTokenListCommand(&workspaceSlug),
		newTokenRevokeCommand(&workspaceSlug),
	)

	return cmd
}

func newTokenCreateCommand(workspaceSlug *string) *cobra.Command {
	var flags tokenFlags

	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a service token and show it once",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withTokens(cmd, func(ctx context.Context, tokens *servicetokens.Service) error {
				summary, err := flags.deliver(cmd.OutOrStdout(),
					func(input servicetokens.CreateInput) (servicetokens.Created, error) {
						return tokens.OperatorCreate(ctx, *workspaceSlug, input)
					})
				if err != nil {
					return err
				}

				fmt.Fprintf(cmd.ErrOrStderr(), "Created token %s, expires %s\n",
					summary.ID, summary.ExpiresAt.Format(time.RFC3339))

				return nil
			})
		},
	}

	flags.register(cmd, "")
	_ = cmd.MarkFlagRequired("name")

	return cmd
}

func newTokenListCommand(workspaceSlug *string) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the service tokens of a workspace",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withTokens(cmd, func(ctx context.Context, tokens *servicetokens.Service) error {
				items, err := tokens.OperatorList(ctx, *workspaceSlug)
				if err != nil {
					return err
				}

				table := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
				fmt.Fprintln(table, "ID\tNAME\tROLE\tEXPIRES\tREVOKED")

				for _, item := range items {
					revoked := "-"
					if item.RevokedAt != nil {
						revoked = item.RevokedAt.Format(time.RFC3339)
					}

					fmt.Fprintf(table, "%s\t%q\t%s\t%s\t%s\n", item.ID, item.Name, item.Role,
						item.ExpiresAt.Format(time.RFC3339), revoked)
				}

				return table.Flush()
			})
		},
	}
}

func newTokenRevokeCommand(workspaceSlug *string) *cobra.Command {
	return &cobra.Command{
		Use:   "revoke <token-id>",
		Short: "Revoke a service token",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := uuid.Parse(args[0])
			if err != nil {
				return errors.New("invalid token ID")
			}

			return withTokens(cmd, func(ctx context.Context, tokens *servicetokens.Service) error {
				if _, err := tokens.OperatorRevoke(ctx, *workspaceSlug, id); err != nil {
					return err
				}

				fmt.Fprintf(cmd.ErrOrStderr(), "Revoked token %s\n", id)

				return nil
			})
		},
	}
}
