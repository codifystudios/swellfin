package cli

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/codify-studios/swellfin/internal/platform/config"
	"github.com/codify-studios/swellfin/internal/platform/database"
	"github.com/codify-studios/swellfin/internal/platform/jobs"
	"github.com/codify-studios/swellfin/internal/platform/migrations"
)

func NewJobsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "jobs",
		Short: "Manage background job infrastructure",
	}

	cmd.AddCommand(
		newJobsMigrateCommand(),
	)

	return cmd
}

func newJobsMigrateCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "migrate",
		Short: "Apply pending River database migrations",
		Args:  cobra.NoArgs,

		RunE: func(cmd *cobra.Command, _ []string) error {
			databaseURL, err := config.LoadDatabaseURL()
			if err != nil {
				return err
			}

			ctx, cancel := context.WithTimeout(
				cmd.Context(),
				5*time.Minute,
			)
			defer cancel()

			store, err := database.Open(ctx, databaseURL)
			if err != nil {
				return err
			}
			defer store.Close()

			applied, err := jobs.MigrateUp(
				ctx,
				store.SQLDB(),
			)
			if err != nil {
				return err
			}

			fmt.Fprintf(
				cmd.OutOrStdout(),
				"River migrations applied: %d\n",
				applied,
			)

			return nil
		},
	}
}

// NewDatabaseCommand manages the schema of the application.
func NewDatabaseCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "db",
		Short: "Manage the database schema",
	}

	cmd.AddCommand(
		&cobra.Command{
			Use:   "migrate",
			Short: "Apply pending database migrations",
			Args:  cobra.NoArgs,
			RunE:  withDatabase(migrateDatabase),
		},
		&cobra.Command{
			Use:   "status",
			Short: "List the database migrations",
			Args:  cobra.NoArgs,
			RunE:  withDatabase(databaseStatus),
		},
	)

	return cmd
}

// withDatabase runs a command on the configured database.
func withDatabase(run func(context.Context, io.Writer, *sql.DB) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, _ []string) error {
		databaseURL, err := config.LoadDatabaseURL()
		if err != nil {
			return err
		}

		ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
		defer cancel()

		store, err := database.Open(ctx, databaseURL)
		if err != nil {
			return err
		}
		defer store.Close()

		return run(ctx, cmd.OutOrStdout(), store.SQLDB())
	}
}

func migrateDatabase(ctx context.Context, out io.Writer, db *sql.DB) error {
	applied, err := migrations.Up(ctx, db)
	if err != nil {
		return err
	}

	_, err = fmt.Fprintf(out, "Database migrations applied: %d\n", applied)

	return err
}

func databaseStatus(ctx context.Context, out io.Writer, db *sql.DB) error {
	all, err := migrations.Status(ctx, db)
	if err != nil {
		return err
	}

	pending := 0

	for _, migration := range all {
		state := "applied"
		if !migration.Applied {
			state = "pending"
			pending++
		}

		if _, err := fmt.Fprintf(out, "%s  %s\n", state, migration.Name); err != nil {
			return err
		}
	}

	_, err = fmt.Fprintf(out, "Pending: %d\n", pending)

	return err
}
